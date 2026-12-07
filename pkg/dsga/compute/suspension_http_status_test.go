package compute

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestExchangePreservesUnconfirmedHTTPStatus(t *testing.T) {
	for _, code := range []int{http.StatusUnauthorized, http.StatusForbidden, http.StatusServiceUnavailable} {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			http.Error(w, "untrusted response text", code)
		}))
		req, err := http.NewRequest(http.MethodPost, server.URL+"/dsg/v1/suspension/drain", nil)
		if err != nil {
			t.Fatal(err)
		}
		err = exchange(server.Client(), req, new(any))
		server.Close()
		var call *CallError
		if !errors.As(err, &call) || !call.MayHaveExecuted || call.Code != "http_unconfirmed" || call.HTTPStatus != code {
			t.Fatalf("unconfirmed status %d was lost: %v", code, err)
		}
	}
}
