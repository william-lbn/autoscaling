package main

import (
	"context"
	"github.com/prometheus/client_golang/prometheus"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestGuestClockMeasurementBoundsAndExpiry(t *testing.T) {
	start := time.Unix(100, 400_000_000)
	end := start.Add(200 * time.Millisecond)
	s, ok := measureGuestDate(start, end, time.Unix(90, 0))
	if !ok || s.lower != -10.6 || s.upper != -9.4 {
		t.Fatal(s)
	}
	if _, ok := measureGuestDate(start, start.Add(2*time.Second), start); ok {
		t.Fatal("accepted unbounded interval")
	}
	o := newGuestClockObserver()
	reg := prometheus.NewRegistry()
	reg.MustRegister(o)
	for _, obs := range []time.Time{time.Time{}, time.Now().Add(-15 * time.Second), time.Now()} {
		o.sample = guestClockSample{lower: -11, upper: -9, observed: obs}
		found, err := reg.Gather()
		if err != nil {
			t.Fatal(err)
		}
		seen := map[string]bool{}
		for _, family := range found {
			seen[family.GetName()] = true
		}
		if !seen["neonvm_guest_clock_host_synchronized"] || !seen["neonvm_guest_clock_observation_valid"] ||
			seen["neonvm_guest_clock_offset_seconds"] != (!obs.IsZero() && time.Since(obs) < time.Second) {
			t.Fatal(seen)
		}

	}
}
func TestGuestClockOldDaemonTransport(t *testing.T) {
	var status int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" {
			t.Error("expected read only")
		}
		w.Header().Set("Date", time.Now().Add(-10*time.Second).UTC().Format(http.TimeFormat))
		w.WriteHeader(status)
	}))
	defer srv.Close()
	status = 200
	s := readGuestClock(context.Background(), srv.Client(), srv.URL)
	if s.observed.IsZero() || s.upper > -8 || s.lower < -12 {
		t.Fatal(s)
	}
	status = 503
	s = readGuestClock(context.Background(), srv.Client(), srv.URL)
	if !s.observed.IsZero() {
		t.Fatal("unavailable response yielded time")
	}
}
