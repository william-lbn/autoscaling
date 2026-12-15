package vmguard

import (
	"context"
	"testing"
	"time"
)

type testObservationCPU struct {
	quota uint32
	now   time.Duration
	valid bool
}

func (m testObservationCPU) observationCPU() (uint32, time.Duration, bool) {
	return m.quota, m.now, m.valid
}
func TestCompactObservationCost(t *testing.T) {
	const ms = time.Millisecond
	for _, c := range []struct {
		name      string
		q, endQ   uint32
		cpu, wall time.Duration
		ok, want  bool
	}{
		{"half", 500, 500, 150 * ms, 4000 * ms, true, true},
		{"one", 1000, 1000, 150 * ms, 4000 * ms, true, false},
		{"boundary", 500, 500, 100 * ms, 4000 * ms, true, false},
		{"tiny", 1, 1, 1 * ms, 4000 * ms, true, true},
		{"zero", 0, 0, 200 * ms, 4000 * ms, true, false},
		{"changed", 500, 750, 200 * ms, 4000 * ms, true, false},
		{"missing", 500, 500, 200 * ms, 4000 * ms, false, false},
		{"backward", 500, 500, -1, 4000 * ms, true, false},
		{"overrun", 500, 500, 200 * ms, 8000 * ms, true, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			now := time.Now()
			cost := observationCost{quota: c.q, meter: testObservationCPU{c.endQ, c.cpu, c.ok}, at: now}
			var pace publicationPace
			if pace.deferOnce(cost, now) {
				t.Fatal("first publication skipped")
			}
			pace.record(cost, now)
			if got := pace.deferOnce(cost, now.Add(c.wall)); got != c.want {
				t.Fatalf("got %v want %v", got, c.want)
			}
			if pace.deferOnce(cost, now.Add(c.wall)) {
				t.Fatal("two consecutive deferrals")
			}
		})
	}
}

func TestCompactPaceNeverSuppressesCommandReceipt(t *testing.T) {
	f, native, _ := runnerBudgetRESTFixture(t)
	pace := publicationPace{quota: 500, previous: time.Now()}
	if err := f.runner.tickObserved(context.Background(), &pace); err != nil {
		t.Fatal(err)
	}
	state := readFixtureRecord(t, f.runner.engine)
	if native.writes != 1 || state.Pending != nil || state.LastPublished == nil || pace.quota != 0 {
		t.Fatal("command or receipt delayed")
	}
}

func TestCompactIdleChecksAuthorityEveryDispatch(t *testing.T) {
	f := newRunnerFixture(t)
	e := f.runner.engine
	original := e.read
	reads := 0
	e.read = func(ctx context.Context) (authorization, error) {
		reads++
		return original(ctx)
	}
	for i := 1; i <= 2; i++ {
		idle := false
		if err := e.advanceObserved(context.Background(), &idle); err != nil || !idle || reads != i {
			t.Fatalf("dispatch %d idle=%v reads=%d err=%v", i, idle, reads, err)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	idle := true
	if e.advanceObserved(ctx, &idle) == nil || idle {
		t.Fatal("canceled dispatch counted as idle")
	}
}

func TestCompactPaceRejectsChangedQuota(t *testing.T) {
	now := time.Now()
	p := publicationPace{quota: 500, previous: now}
	c := observationCost{quota: 1000, meter: testObservationCPU{1000, time.Second, true}}
	if p.deferOnce(c, now.Add(compactDispatchInterval)) || p.quota != 0 {
		t.Fatal("changed quota retained deferral")
	}
}
func TestCompactSlowIdlePublicationYieldsOneTick(t *testing.T) {
	start := time.Now()
	c := observationCost{quota: 500, meter: testObservationCPU{500, time.Millisecond, true}, at: start}
	var p publicationPace
	end := start.Add(10 * time.Second)
	p.record(c, end)
	if !p.deferOnce(c, end) || p.deferOnce(c, end) {
		t.Fatal("expected exactly one deferral")
	}
	p.record(c, end)
	if p.deferOnce(c, end.Add(compactDispatchInterval)) {
		t.Fatal("late tick deferred")
	}
}
