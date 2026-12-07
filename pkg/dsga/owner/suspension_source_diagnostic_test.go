package owner

import (
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/neondatabase/autoscaling/pkg/dsga/compute"
)

func TestSuspensionSourceErrorPreservesNativeUncertainty(t *testing.T) {
	original := &compute.CallError{Code: "http_unconfirmed", HTTPStatus: http.StatusUnauthorized, MayHaveExecuted: true}
	err := &SuspensionSourceError{Stage: "native_drain", cause: errors.Join(ErrServiceSafety, original, errors.New("private detail"))}
	var call *compute.CallError
	if !errors.Is(err, ErrServiceSafety) || !errors.As(err, &call) || call != original || !call.MayHaveExecuted {
		t.Fatalf("original owner safety or execution uncertainty changed: %v", err)
	}
	if !strings.Contains(err.Error(), "native_drain") || strings.Contains(err.Error(), "private detail") {
		t.Fatal("diagnostic exposed arbitrary source text")
	}
}
