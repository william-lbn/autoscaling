//go:build linux

package resourceguard

import (
	"context"
	"testing"
	"time"
)

func TestGuestUsageCumulative(t *testing.T) {
	if n := guestUsage("user_usec 1600\nusage_usec 3210\nsystem_usec 1610\nnr_periods 23"); n != 3210 {
		t.Fatal(n)
	}
	if n := guestUsage("usage_usec 0"); n != 0 {
		t.Fatal(n)
	}
}
func TestGuestUsageUnknown(t *testing.T) {
	for _, input := range []string{"", "user_usec 5", "usage_usec", "usage_usec 3 4", "usage_usec 3\nusage_usec 3", "usage_usec -7", "usage_usec 9223372036854775808"} {
		if guestUsage(input) != -1 {
			t.Fatal(input)
		}
	}
}
func TestGuestAccountingExcludesDoubleCount(t *testing.T) {
	var s guestActivity
	s.readTicks("cpu  101 2 31 1119 72 8 6 55 99 2\ncpu0 212 4 4 4 4 4 4 4 4 4")
	if s.user != 103 || s.kernel != 45 || s.idle != 1119 || s.wait != 72 || s.steal != 55 {
		t.Fatal(s)
	}
	for _, input := range []string{"cpu0 1 2 3 4 5 6 7 8", "cpu 0 0 0 0 0", "cpu 1 2 3 4 5 6 7 -1"} {
		s.readTicks(input)
		if s.user != -1 || s.kernel != -1 || s.steal != -1 || s.idle != -1 || s.wait != -1 {
			t.Fatal(input)
		}
	}
}
func TestGuestCounterRestart(t *testing.T) {
	if activityDelta(321, 320) != -1 || activityDelta(-1, 421) != -1 || activityDelta(300, -1) != -1 ||
		activityDelta(32, 32) != 0 || activityDelta(60, 186) != 126 {
		t.Fatal("unavailable or reset is not idle")
	}
}
func TestGuestNoticeDoesNotBlockCommand(t *testing.T) {
	out := make(chan int64, 1)
	notifyGuestActivity(out, 1)
	notifyGuestActivity(out, 2)
	if len(out) != 1 || <-out != 2 {
		t.Fatal("latest generation lost")
	}
	notifyGuestActivity(nil, 3)
}
func TestGuestActivityBoundToService(t *testing.T) {
	for _, closeStream := range []bool{true, false} {
		changes := make(chan int64, 1)
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() { defer close(done); watchGuestActivity(ctx, changes, false) }()
		if closeStream {
			close(changes)
		} else {
			cancel()
		}
		select {
		case <-done:
		case <-time.After(time.Second):
			cancel()
			t.Fatal("watch did not stop")
		}
		cancel()
	}
}
