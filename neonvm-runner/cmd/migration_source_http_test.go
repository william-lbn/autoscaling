package main

import (
	"context"
	"github.com/neondatabase/autoscaling/pkg/dsga/vmguard"
	"github.com/stretchr/testify/require"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestMigrationSourceHTTPRejectsActionsAndNoncanonicalChallengesBeforeRead(t *testing.T) {
	for _, item := range []struct {
		method, path string
		status       int
	}{{"POST", "/migration_source", 405}, {"GET", "/migration_source", 400}, {"GET", "/migration_source?observation_nonce=bad", 400}, {"GET", "/migration_source?observation_nonce=" + strings.Repeat("a", 32) + "&source=other", 400}, {"GET", "/migration_source?observation_nonce=" + strings.Repeat("a", 32) + "&observation_nonce=" + strings.Repeat("b", 32), 400}} {
		calls := 0
		request := httptest.NewRequest(item.method, item.path, nil)
		w := httptest.NewRecorder()
		handleMigrationSource(w, request, func(context.Context, string) (*vmguard.MigrationExecutionReadback, error) { calls++; return nil, nil })
		require.Equal(t, item.status, w.Code)
		require.Zero(t, calls)
	}
	w := httptest.NewRecorder()
	handleMigrationSource(w, httptest.NewRequest(http.MethodGet, "/migration_source?observation_nonce="+strings.Repeat("a", 32), nil), nil)
	require.Equal(t, http.StatusNotImplemented, w.Code)
	w = httptest.NewRecorder()
	calls := 0
	handleMigrationSource(w, httptest.NewRequest(http.MethodGet, "/migration_source?observation_nonce="+strings.Repeat("a", 32), nil), func(ctx context.Context, nonce string) (*vmguard.MigrationExecutionReadback, error) {
		calls++
		require.Equal(t, strings.Repeat("a", 32), nonce)
		_, exists := ctx.Deadline()
		require.True(t, exists)
		return &vmguard.MigrationExecutionReadback{}, nil
	})
	require.Equal(t, http.StatusConflict, w.Code)
	require.Equal(t, 1, calls)
}
