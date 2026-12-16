package resourceguard

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"
)

const (
	sdkBudgetKey   = "X-Neon-Dsga-Read-Budget-Ms"
	sdkDeadlineKey = "X-Neon-Dsga-Read-Deadline-Ms"
)

func TestSDKReadBudgetRounding(t *testing.T) {
	now := time.UnixMilli(1797300000000).Add(700 * time.Microsecond)
	for _, tc := range []struct{ ms, want int64 }{
		{-1, 0}, {0, 0}, {1, 0}, {2, 1}, {19, 18}, {20, 18}, {499, 450}, {500, 450}, {600, 550}, {120000, 119950},
	} {
		n, end := sdkReadLimit(now, now.Add(time.Duration(tc.ms)*time.Millisecond+999*time.Microsecond))
		if n != tc.want || n == 0 && !end.IsZero() || n > 0 && end.UnixMilli() != now.UnixMilli()+n {
			t.Fatalf("remaining=%d budget=%d", tc.ms, n)
		}
	}
}

// 只替换测试客户端中的传输层，在同一处检查 HTTP 头、子上下文及上游期限。
type sdkReadTrip func(*http.Request) (*http.Response, error)

func (fn sdkReadTrip) RoundTrip(r *http.Request) (*http.Response, error) { return fn(r) }

func sdkReadClient(root context.Context, timeout time.Duration, trip sdkReadTrip) *Client {
	c := &Client{config: ClientConfig{Context: root, Timeout: timeout, BaseURL: "https://read.invalid",
		Token: func(context.Context) (string, error) { return "fixture", nil }}}
	for i := range c.http {
		c.http[i] = &http.Client{Transport: trip, Timeout: timeout}
	}
	return c
}

func sdkReadHeader(t *testing.T, r *http.Request, key string) int64 {
	t.Helper()
	values := r.Header.Values(key)
	if len(values) != 1 {
		t.Fatal("missing or repeated read hint")
	}
	n, err := strconv.ParseInt(values[0], 10, 64)
	if err != nil || n <= 0 || strconv.FormatInt(n, 10) != values[0] {
		t.Fatal("noncanonical read hint")
	}
	return n
}

func TestSDKReadBudgetCallerAndOwner(t *testing.T) {
	for _, resource := range []string{"state", "process"} {
		for _, bound := range []string{"caller", "owner", "sdk"} {
			t.Run(resource+"/"+bound, func(t *testing.T) {
				root, parent := context.Background(), context.Background()
				limit := time.Now().Add(12 * time.Second)
				timeout := 30 * time.Second
				var cancel context.CancelFunc
				switch bound {
				case "owner":
					root, cancel = context.WithDeadline(root, limit)
				case "caller":
					parent, cancel = context.WithDeadline(parent, limit)
				case "sdk":
					timeout = 10 * time.Second
					cancel = func() {}
				}
				defer cancel()
				var tokenDone time.Time
				calls := 0
				c := sdkReadClient(root, timeout, func(r *http.Request) (*http.Response, error) {
					calls++
					n, d := sdkReadHeader(t, r, sdkBudgetKey), sdkReadHeader(t, r, sdkDeadlineKey)
					end, ok := r.Context().Deadline()
					if !ok || d != end.UnixMilli() || end.After(limit.Add(-50*time.Millisecond)) ||
						tokenDone.IsZero() || end.Add(-time.Duration(n)*time.Millisecond).Before(tokenDone) ||
						r.Method != "GET" || r.URL.Path != "/dsg/v1/resource/"+resource ||
						r.Header.Get("Cache-Control") != "no-store" || r.Header.Get("Accept-Encoding") != "identity" ||
						r.Header.Get("Accept") != "application/json" || r.Header.Get("Authorization") != "Bearer fixture" {
						t.Fatal("unexpected observation envelope")
					}
					return &http.Response{StatusCode: 502, Body: http.NoBody}, nil
				})
				c.config.Token = func(ctx context.Context) (string, error) {
					if bound == "sdk" {
						limit, _ = ctx.Deadline()
					}
					tokenDone = time.Now()
					return "fixture", nil
				}
				var err error
				if resource == "state" {
					_, err = c.InspectState(parent)
				} else {
					_, err = c.InspectProcess(parent)
				}
				e, ok := err.(*ClientError)
				if calls != 1 || !ok || e.Code != "response_unconfirmed" || e.HTTPStatus != 502 ||
					e.ResponsePart() != "http_status" || !e.MayHaveExecuted {
					t.Fatal("status contract changed")
				}
			})
		}
	}
}

func TestSDKReadBudgetNoDispatch(t *testing.T) {
	for _, timeout := range []time.Duration{time.Millisecond, time.Second} {
		c := sdkReadClient(context.Background(), timeout, func(*http.Request) (*http.Response, error) {
			t.Fatal("expired read was sent")
			return nil, context.Canceled
		})
		ctx, cancel := context.WithCancel(context.Background())
		if timeout > time.Millisecond {
			c.config.Token = func(context.Context) (string, error) { cancel(); return "fixture", nil }
		}
		_, err := c.InspectState(ctx)
		cancel()
		if e, ok := err.(*ClientError); !ok || e.Code != "context_cancelled" || e.MayHaveExecuted {
			t.Fatal("local stop contract changed")
		}
	}
}

func TestSDKReadBudgetIsolation(t *testing.T) {
	calls := 0
	c := sdkReadClient(context.Background(), time.Minute, func(r *http.Request) (*http.Response, error) {
		calls++
		if len(r.Header.Values(sdkBudgetKey))+len(r.Header.Values(sdkDeadlineKey)) != 0 {
			t.Fatal("hints outside approved GET")
		}
		return nil, errors.New("synthetic")
	})
	for _, tc := range []struct {
		observer bool
		path     string
		body     any
	}{
		{true, "identity", nil}, {true, "fence", struct{}{}}, {false, "apply", struct{}{}},
		{true, "process", struct{}{}}, {false, "state", nil}, {true, "state/extra", nil},
	} {
		err := c.call(context.Background(), tc.observer, tc.path, tc.body, nil)
		if e, ok := err.(*ClientError); !ok || e.Code != "transport_unconfirmed" || !e.MayHaveExecuted {
			t.Fatal("non-read contract changed")
		}
	}
	if calls != 6 {
		t.Fatal("unexpected dispatch count")
	}
}

type sdkReadTimeout struct{}

func (sdkReadTimeout) Error() string   { return "private fixture" }
func (sdkReadTimeout) Timeout() bool   { return true }
func (sdkReadTimeout) Temporary() bool { return false }

type sdkReadBody struct{ err error }

func (b sdkReadBody) Read([]byte) (int, error) { return 0, b.err }
func (sdkReadBody) Close() error               { return nil }

func TestSDKReadBudgetClasses(t *testing.T) {
	for _, tc := range []struct {
		name                     string
		tripErr                  error
		body                     io.ReadCloser
		class, phase, code, part string
	}{
		{"cancel", context.Canceled, nil, "canceled", "round_trip", "transport_unconfirmed", "unknown"},
		{"timeout", context.DeadlineExceeded, nil, "deadline_exceeded", "round_trip", "transport_unconfirmed", "unknown"},
		{"transport timeout", sdkReadTimeout{}, nil, "transport_timeout", "round_trip", "transport_unconfirmed", "unknown"},
		{"transport", errors.New("private fixture"), nil, "transport", "round_trip", "transport_unconfirmed", "unknown"},
		{"read cancelled", nil, sdkReadBody{context.Canceled}, "canceled", "body", "response_unconfirmed", "body_read"},
		{"read timeout", nil, sdkReadBody{context.DeadlineExceeded}, "deadline_exceeded", "body", "response_unconfirmed", "body_read"},
		{"truncated", nil, sdkReadBody{io.ErrUnexpectedEOF}, "transport", "body", "response_unconfirmed", "body_read"},
		{"decode", nil, io.NopCloser(strings.NewReader("{")), "invalid_response", "body_decode", "response_unconfirmed", "body_decode"},
		{"limit", nil, io.NopCloser(strings.NewReader(strings.Repeat("x", 32769))), "invalid_response", "body_limit", "response_unconfirmed", "body_limit"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := sdkReadClient(context.Background(), time.Minute, func(*http.Request) (*http.Response, error) {
				if tc.tripErr != nil {
					return nil, tc.tripErr
				}
				return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"application/json"}, "Cache-Control": {"no-store"}}, Body: tc.body}, nil
			})
			var obs sdkReadObservation
			err := c.callObserved(context.Background(), true, "process", nil, &ProcessIdentity{}, &obs)
			phase, class := obs.outcome(err)
			e, ok := err.(*ClientError)
			if !ok || !e.MayHaveExecuted || e.Code != tc.code || e.ResponsePart() != tc.part ||
				phase != tc.phase || class != tc.class || strings.Contains(err.Error(), "private fixture") {
				t.Fatal("unexpected read diagnostics")
			}
		})
	}
}

// 用已有 TLS 夹具确认经过真实 net/http 传输仍只发送各一个提示，不访问外部地址。
func TestSDKReadBudgetTLS(t *testing.T) {
	_, _, _, _, cmd := resourceHTTPFixture(t)
	got := make(chan http.Header, 1)
	c := resourceClientFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got <- r.Header.Clone()
		w.WriteHeader(http.StatusServiceUnavailable)
	}), cmd, "fixture", nil)
	_, err := c.InspectProcess(context.Background())
	if e, ok := err.(*ClientError); !ok || e.HTTPStatus != 503 {
		t.Fatal("TLS fixture failed")
	}
	r := &http.Request{Header: <-got}
	if sdkReadHeader(t, r, sdkBudgetKey) > 950 || sdkReadHeader(t, r, sdkDeadlineKey) < 1 {
		t.Fatal("unbounded TLS read")
	}
}

// 该传输故意在请求失效后仍交付结构和身份都正确的 200，不能把它计为新鲜证据。
type sdkReadLateBody struct {
	io.Reader
	closeFn func()
}

func (b sdkReadLateBody) Close() error {
	if b.closeFn != nil {
		b.closeFn()
	}
	return nil
}

func sdkReadOK(body io.ReadCloser) *http.Response {
	return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"application/json"}, "Cache-Control": {"no-store"}}, Body: body}
}

func TestSDKReadBudgetLateResponse(t *testing.T) {
	g, _, bootstrap, cmd := freshBootstrapFixture(t)
	if _, err := g.Bootstrap(context.Background(), bootstrap); err != nil {
		t.Fatal("bootstrap fixture")
	}
	view, err := g.InspectState(context.Background())
	if err != nil || view.Validate() != nil {
		t.Fatal("invalid state fixture")
	}
	process := ProcessIdentity{ProtocolVersion: 1, Identity: cmd.Identity, PostmasterPID: cmd.PostmasterPID, PostmasterStartTicks: cmd.PostmasterStartTicks}
	if process.Validate() != nil {
		t.Fatal("invalid process fixture")
	}
	for _, resource := range []string{"state", "process"} {
		var original any = process
		if resource == "state" {
			original = view
		}
		payload, err := json.Marshal(original)
		if err != nil {
			t.Fatal("fixture encode")
		}
		for _, when := range []string{"current", "child_deadline", "caller_cancel", "owner_cancel", "owner_on_close"} {
			t.Run(resource+"/"+when, func(t *testing.T) {
				root, release := context.WithCancel(context.Background())
				defer release()
				parent, cancel := context.WithCancel(context.Background())
				defer cancel()
				if when == "child_deadline" {
					bounded, stop := context.WithTimeout(parent, 500*time.Millisecond)
					defer stop()
					parent = bounded
				}
				calls := 0
				c := sdkReadClient(root, time.Minute, func(r *http.Request) (*http.Response, error) {
					calls++
					body := sdkReadLateBody{Reader: bytes.NewReader(payload)}
					switch when {
					case "child_deadline":
						select {
						case <-r.Context().Done():
						case <-time.After(3 * time.Second):
							t.Fatal("missing child deadline")
						}
					case "caller_cancel":
						cancel()
					case "owner_cancel":
						release()
					case "owner_on_close":
						body.closeFn = release
					}
					return sdkReadOK(body), nil
				})
				c.config.Identity = cmd.Identity
				var got, zero any
				var failure error
				if resource == "state" {
					zero = View{}
					got, failure = c.InspectState(parent)
				} else {
					zero = ProcessIdentity{}
					got, failure = c.InspectProcess(parent)
				}
				if calls != 1 {
					t.Fatal("unexpected read count")
				}
				if when == "current" {
					if failure != nil || reflect.DeepEqual(got, zero) {
						t.Fatal("current observation rejected")
					}
					return
				}
				e, ok := failure.(*ClientError)
				if !ok || !e.MayHaveExecuted || e.Code != "response_unconfirmed" || e.HTTPStatus != 200 ||
					e.ResponsePart() != "http_status" || !reflect.DeepEqual(got, zero) || c.normalProfileObserved ||
					c.normalProtocolVersion != 0 || c.onlineShrinkVersion != 0 || c.arrayProtocolVersion != 0 {
					t.Fatal("late observation accepted, exposed, or reclassified for retry")
				}
			})
		}
	}
}

func TestSDKReadBudgetLateInvalid(t *testing.T) {
	_, _, cmd := fixtureGuard(t)
	other := ProcessIdentity{ProtocolVersion: 1, Identity: cmd.Identity, PostmasterPID: cmd.PostmasterPID, PostmasterStartTicks: cmd.PostmasterStartTicks}
	other.Identity.VMUID = "vm-other"
	if other.Validate() != nil {
		t.Fatal("identity fixture")
	}
	payload, err := json.Marshal(other)
	if err != nil {
		t.Fatal("fixture encode")
	}
	for _, tc := range []struct {
		name       string
		raw        []byte
		code, part string
	}{
		{"bad_json", []byte("{"), "response_unconfirmed", "body_decode"},
		{"identity_mismatch", payload, "postmaster_birth_unconfirmed", "unknown"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			c := sdkReadClient(context.Background(), time.Minute, func(*http.Request) (*http.Response, error) {
				cancel()
				return sdkReadOK(io.NopCloser(bytes.NewReader(tc.raw))), nil
			})
			c.config.Identity = cmd.Identity
			got, err := c.InspectProcess(ctx)
			e, ok := err.(*ClientError)
			if !ok || e.Code != tc.code || e.ResponsePart() != tc.part || !reflect.DeepEqual(got, ProcessIdentity{}) {
				t.Fatal("late validation error changed eligibility")
			}
		})
	}
}

func TestSDKReadBudgetLateBeforeTimer(t *testing.T) {
	// 直接模拟本地时钟已经触及边界但 Done 尚未关闭，避免依赖调度顺序。
	_, _, cmd := fixtureGuard(t)
	process := ProcessIdentity{ProtocolVersion: 1, Identity: cmd.Identity, PostmasterPID: cmd.PostmasterPID, PostmasterStartTicks: cmd.PostmasterStartTicks}
	payload, err := json.Marshal(process)
	if err != nil || process.Validate() != nil {
		t.Fatal("invalid fixture")
	}
	c := &Client{config: ClientConfig{Identity: cmd.Identity, Context: context.Background()}}
	read := sdkReadObservation{until: time.Now(), status: 200}
	var out ProcessIdentity
	err = c.decodeObservation(context.Background(), &read, payload, &out)
	phase, class := read.outcome(err)
	if phase != "completion" || class != "deadline_exceeded" || !reflect.DeepEqual(out, ProcessIdentity{}) {
		t.Fatal("expired completion leaked before timer callback")
	}
}

func TestSDKReadRejectsAmbiguousEnvelopeBeforeBody(t *testing.T) {
	for _, route := range []string{"state", "process"} {
		for _, reason := range []string{"content-type", "cache", "empty-encoding", "oversize", "exact", "unknown-length", "denied"} {
			t.Run(route+"/"+reason, func(t *testing.T) {
				calls, closes := 0, 0
				status, part := 200, "headers"
				c := sdkReadClient(context.Background(), time.Minute, func(*http.Request) (*http.Response, error) {
					calls++
					// A body failure is recoverable only if the envelope allowed a read.
					r := sdkReadOK(sdkReadLateBody{Reader: sdkReadBody{io.ErrUnexpectedEOF}, closeFn: func() { closes++ }})
					switch reason {
					case "content-type":
						r.Header.Add("Content-Type", "text/plain")
					case "cache":
						r.Header.Add("Cache-Control", "public")
					case "empty-encoding":
						r.Header.Add("Content-Encoding", "")
					case "oversize":
						r.ContentLength, part = 32769, "body_limit"
					case "exact":
						r.ContentLength, part = 32768, "body_read"
					case "unknown-length":
						r.ContentLength, part = -1, "body_read"
					case "denied":
						r.StatusCode, status, part = 409, 409, "http_status"
						r.ContentLength = 32769
					}
					return r, nil
				})
				var err error
				if route == "state" {
					_, err = c.InspectState(context.Background())
				} else {
					_, err = c.InspectProcess(context.Background())
				}
				got, ok := err.(*ClientError)
				if !ok || got.Code != "response_unconfirmed" || got.HTTPStatus != status ||
					got.ResponsePart() != part || !got.MayHaveExecuted || calls != 1 || closes != 1 ||
					c.normalProfileObserved || c.arrayProtocolVersion != 0 {
					t.Fatalf("wrong read classification or cleanup: %v, calls=%d closes=%d", err, calls, closes)
				}
			})
		}
	}
}

// A Reader may return useful bytes and an error in the same call.
type sdkOversizeTail struct{}

func (sdkOversizeTail) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	p[0] = 'x'
	return 1, io.ErrUnexpectedEOF
}

func TestSDKReadOversizeAndTransportFailure(t *testing.T) {
	for _, n := range []int{32767, 32768} {
		c := sdkReadClient(context.Background(), time.Minute, func(*http.Request) (*http.Response, error) {
			body := io.MultiReader(strings.NewReader(strings.Repeat("x", n)), sdkOversizeTail{})
			res := sdkReadOK(io.NopCloser(body))
			res.ContentLength = -1
			return res, nil
		})
		_, err := c.InspectProcess(context.Background())
		want := "body_read"
		if n == 32768 {
			want = "body_limit"
		}
		e, ok := err.(*ClientError)
		if !ok || e.HTTPStatus != 200 || e.ResponsePart() != want {
			t.Fatalf("bytes=%d, want %q, wrong error class", n+1, want)
		}
	}
}
