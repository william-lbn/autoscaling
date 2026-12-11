package qualificationissuer

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type rootReasonTransport func(*http.Request) (*http.Response, error)

func (f rootReasonTransport) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func TestLocalRootFailureReason(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("original Agent socket must be owned by root")
	}
	dir, err := os.MkdirTemp("", "root-read-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	path := filepath.Join(dir, "read.sock")
	listener, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	if err := os.Chmod(path, 0600); err != nil {
		t.Fatal(err)
	}
	root, err := NewLocalRoot(path, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	for _, tc := range []struct {
		name, method, cache, body string
		status                    int
		err                       error
		want                      string
	}{
		{"conflict", "GET", "", "private error details", 409, nil, "root_discovery_owner_unavailable"},
		{"busy", "POST", "", "", 429, nil, "root_resource_busy"},
		{"unavailable", "POST", "", "", 503, nil, "root_resource_service_unavailable"},
		{"other_status", "GET", "", "", 500, nil, "root_discovery_http_status"},
		{"cache", "GET", "", "{}", 200, nil, "root_discovery_cache_policy"},
		{"malformed", "POST", "no-store", "{", 200, nil, "root_resource_wire"},
		{"schema", "POST", "no-store", `{"value":"private value"}`, 200, nil, "root_resource_schema"},
		{"deadline", "POST", "", "", 0, context.DeadlineExceeded, "root_resource_deadline"},
		{"canceled", "POST", "", "", 0, context.Canceled, "root_resource_canceled"},
		{"transport", "GET", "", "", 0, fmt.Errorf("private transport error"), "root_discovery_transport"},
		{"success", "GET", "no-store", `{"value":1}`, 200, nil, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root.client.Transport = rootReasonTransport(func(*http.Request) (*http.Response, error) {
				if tc.err != nil {
					return nil, tc.err
				}
				header := http.Header{}
				header.Set("Cache-Control", tc.cache)
				return &http.Response{StatusCode: tc.status, Header: header, Body: io.NopCloser(strings.NewReader(tc.body))}, nil
			})
			var result struct {
				Value int `json:"value"`
			}
			err := root.call(context.Background(), tc.method, "/some-private-path", nil, &result)
			if tc.want == "" {
				if err != nil || result.Value != 1 {
					t.Fatalf("valid response rejected: %v", err)
				}
				return
			}
			if err == nil || err.Error() != tc.want || RootReadReason(fmt.Errorf("collection: %w", err)) != tc.want {
				t.Fatalf("unexpected root read classification: %v", err)
			}
		})
	}
}
