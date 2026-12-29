package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/neondatabase/autoscaling/pkg/api"
	"go.uber.org/zap"
)

func TestCPUUsageSameStatReadPreservesAbsenceAndExactZero(t *testing.T) {
	const rest = "nr_periods 3\nnr_throttled 1\nthrottled_usec 7\n"
	pressure := []byte("some total=8")
	var usage api.CPUUsage
	for _, tc := range []struct {
		line  string
		value uint64
	}{
		{"usage_usec 18446744073709551615\n", ^uint64(0)},
		{"usage_usec 0\n", 0},
	} {
		stats, err := parseCPUStatisticsWithUsage([]byte(tc.line+rest), pressure, &usage)
		if err != nil || usage.UsageUS == nil || *usage.UsageUS != tc.value ||
			stats.Periods != 3 || stats.ThrottledUS != 7 || stats.PressureSomeTotalUS != 8 {
			t.Fatalf("incorrect counters from %q: %+v %v", tc.line, stats, err)
		}
	}
	// An absent usage counter must not stop the original quota reader.
	if _, err := parseCPUStatisticsWithUsage([]byte(rest), pressure, &usage); err != nil || usage.UsageUS != nil {
		t.Fatal("missing counter was reused or legacy observation failed")
	}
	for _, line := range []string{"0\nusage_usec 1", "-1", "+1", "1.5", "18446744073709551616"} {
		_, err := parseCPUStatisticsWithUsage([]byte("usage_usec "+line+"\n"+rest), pressure, &usage)
		if err == nil || usage.UsageUS != nil {
			t.Fatalf("accepted malformed usage %q", line)
		}
	}
}

func TestCPUUsageChallengePreservesStrictLegacyJSON(t *testing.T) {
	nonce := strings.Repeat("a", 32)
	endpoint := "/cpu_current?observation_nonce=" + nonce
	obs := windowReading()
	zero := uint64(0)
	value := api.VCPUCgroup{VCPUs: 500, Managed: &obs,
		Usage: api.CPUUsage{StartedBootTimeNS: obs.ObservedBootTimeNS - 10, UsageUS: &zero}}
	var regular, samples int
	callbacks := cpuServerCallbacks{
		get: func(*zap.Logger) (*api.VCPUCgroup, int, error) {
			regular++
			return &value, http.StatusOK, nil
		},
		sample: func(context.Context) (*api.VCPUCgroup, error) {
			samples++
			return &value, nil
		},
	}
	read := func(path string, headers ...string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		for _, header := range headers {
			req.Header.Add(api.CPUUsageHeader, header)
		}
		rec := httptest.NewRecorder()
		handleCPUCurrent(zap.NewNop(), rec, req, callbacks)
		return rec
	}
	legacy := read(endpoint)
	var original api.VCPUCgroup
	decoder := json.NewDecoder(bytes.NewReader(legacy.Body.Bytes()))
	decoder.DisallowUnknownFields()
	if legacy.Code != http.StatusOK || decoder.Decode(&original) != nil || original.Managed == nil ||
		original.Managed.ObservationNonce != nonce || bytes.Contains(legacy.Body.Bytes(), []byte("usage")) {
		t.Fatalf("legacy readback changed: %s", legacy.Body)
	}
	rec := read(endpoint, api.CPUUsageVersion)
	var reply api.CPUUsageResponse
	if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &reply) != nil ||
		reply.Current.Managed == nil || *reply.Current.Managed != *original.Managed ||
		reply.Usage.StartedBootTimeNS != value.Usage.StartedBootTimeNS || reply.Usage.UsageUS == nil ||
		*reply.Usage.UsageUS != 0 || obs.ObservationNonce != "" {
		t.Fatalf("usage challenge lost its original observation: %s", rec.Body)
	}
	if read("/cpu_current", api.CPUUsageVersion).Code != http.StatusBadRequest ||
		read(endpoint, "unknown").Code != http.StatusBadRequest ||
		read(endpoint, api.CPUUsageVersion, api.CPUUsageVersion).Code != http.StatusBadRequest {
		t.Fatal("ambiguous negotiation accepted")
	}
	if regular != 1 || samples != 1 {
		t.Fatal("usage path reconciled the journal or an invalid request reached the reader")
	}
	obs.Pending = true
	if read(endpoint, api.CPUUsageVersion).Code != http.StatusServiceUnavailable {
		t.Fatal("pending sample returned")
	}
	obs.Pending = false
	value.Usage.UsageUS = nil
	if read(endpoint, api.CPUUsageVersion).Code != http.StatusServiceUnavailable || read(endpoint).Code != http.StatusOK {
		t.Fatal("missing usage failed open or broke the original caller")
	}
	callbacks.sample = nil
	if read(endpoint, api.CPUUsageVersion).Code != http.StatusServiceUnavailable || regular != 2 || samples != 3 {
		t.Fatal("unsupported usage fell back to a regular CPU read")
	}
}
