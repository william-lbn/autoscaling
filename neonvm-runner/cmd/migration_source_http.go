package main

import (
	"context"
	"encoding/json"
	"github.com/neondatabase/autoscaling/pkg/api/runnercpu"
	"github.com/neondatabase/autoscaling/pkg/dsga/vmguard"
	"net/http"
	"time"
)

// 仅固定只读来源，不接Source/目标/URL或动作；原本不支持不影响既有ready。
func handleMigrationSource(w http.ResponseWriter, r *http.Request, observe func(context.Context, string) (*vmguard.MigrationExecutionReadback, error)) {
	handleOriginalRunnerSource(w, r, observe, func(v *vmguard.MigrationExecutionReadback, nonce string) bool {
		return v.ObservationNonce == nonce && v.Validate() == nil
	})
}
func handleOriginalRunnerSource[T any](w http.ResponseWriter, r *http.Request, observe func(context.Context, string) (*T, error), verify func(*T, string) bool) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	query := r.URL.Query()
	values := query["observation_nonce"]
	if len(query) != 1 || len(values) != 1 || runnercpu.ValidateObservationNonce(values[0]) != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	if observe == nil {
		w.WriteHeader(http.StatusNotImplemented)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
	defer cancel()
	value, err := observe(ctx, values[0])
	if err != nil || value == nil || !verify(value, values[0]) {
		w.WriteHeader(http.StatusConflict)
		return
	}
	body, err := json.Marshal(value)
	if err != nil || len(body) > 16384 {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(body)
}
