package policy

import (
	"testing"
	"time"

	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
)

func TestCacheEvaluationNoActionReasons(t *testing.T) {
	const mib = 1 << 20
	base := time.Unix(1700000000, 0)
	cfg := cacheConfigFixture()
	cases := []struct {
		index               int
		hit, miss           int
		idle, closed, guard bool
		want                string
	}{
		{0, 0, 0, false, false, false, "covered"},
		{0, 7, 18, false, true, false, "admission_closed"},
		{0, 7, 18, false, false, true, "normal_guard"},
		{0, 40, 18, false, false, false, "no_qualified_edge"},
		{3, 0, 0, false, false, false, "busy_shrink"},
		{3, 0, 0, true, false, false, "window"},
	}
	for _, c := range cases {
		e, err := NewCache(cfg)
		if err != nil {
			t.Fatal(err)
		}
		s := cacheSampleFixture(cfg, c.index, base)
		s.SharedDemandBytes = control.Uint64(c.hit * mib)
		s.MissedSharedWorkBytes = control.Uint64(c.miss * mib)
		s.WorkIdle, s.AdmissionOpen = c.idle, !c.closed
		if c.guard {
			s.NormalCurrent = s.NormalMax
		}
		edge, selected, obs, err := e.EvaluateObserved(base, s)
		if err != nil || selected || edge != (CacheEdge{}) || obs.Reason != c.want {
			t.Fatalf("expected %s, got %+v (%v)", c.want, obs, err)
		}
	}
}

func TestCacheEvaluationTimingAndReset(t *testing.T) {
	cfg := cacheConfigFixture()
	e, err := NewCache(cfg)
	if err != nil {
		t.Fatal(err)
	}
	base := time.Unix(1700000000, 0)
	s := cacheSampleFixture(cfg, 0, base)
	s.SharedDemandBytes, s.MissedSharedWorkBytes = 7<<20, 18<<20
	e.Accepted(base)
	for _, v := range []struct {
		second            int
		reason            string
		selected, invalid bool
		elapsed           int64
	}{
		{0, "window", false, false, 0}, {4, "cooldown", false, false, 4000},
		{6, "selected", true, false, 6000}, {6, "invalid_sample", false, true, 0},
		{8, "window", false, false, 0}, {19, "window", false, false, 0},
	} {
		s.At = base.Add(time.Duration(v.second) * time.Second)
		edge, ok, d, err := e.EvaluateObserved(s.At, s)
		if ok != v.selected || (err != nil) != v.invalid || d.Reason != v.reason || d.WindowMillis != v.elapsed ||
			ok && edge.To != "both" || !ok && edge != (CacheEdge{}) || v.second == 19 && !d.WindowReset {
			t.Fatalf("second %d: %+v, edge %+v selected %v, err %v", v.second, d, edge, ok, err)
		}
	}
}
