package policy

import (
	"strings"
	"testing"
	"time"

	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
)

func coldLFCFact(s CacheSample) control.LFCAllocationResponse {
	return control.LFCAllocationResponse{ProtocolVersion: 1, ContextFormat: "postgres_jsonb_out_ascii_v1",
		Disposition: "observed", Phase: "bootstrap_closed", Observed: control.LFCAllocationObservation{
			PGBootID: s.Instance.PGBootID, CapacityGeneration: s.CapacityGeneration, IssuerFloorEpoch: 4,
			MaxBytes: 64 << 20, ChunkBytes: 1 << 20, Controlled: true}}
}

func appliedLFCFact(t *testing.T, s CacheSample, seq control.Uint64) control.LFCAllocationResponse {
	t.Helper()
	f := coldLFCFact(s)
	r := control.LFCAllocationRequest{ProtocolVersion: 1, Key: control.Key{
		Instance: s.Instance, IssuerEpoch: 4, Revision: 1, OperationID: control.OperationID{High: 3, Low: 4}},
		StepOrdinal: 1, ExpectedCapacityGeneration: s.CapacityGeneration, ToLimitBytes: s.Current.LFCLimitBytes,
		AllocationPlanSHA256: strings.Repeat("a", 64), BudgetCommitmentID: "original-budget", DeadlineUnixMillis: 1234}
	h, err := r.ContextSHA256()
	if err != nil {
		t.Fatal(err)
	}
	f.Phase, f.Original, f.OriginalContextSHA256 = "applied", &r, &h
	f.Observed.LFCSequence, f.Observed.OriginalCurrent, f.Observed.SharedLimitBytes = seq, true, r.ToLimitBytes
	return f
}

func TestCacheNativeColdGrowthWindow(t *testing.T) {
	c := cacheConfigFixture()
	c.SampleIntervalSeconds, c.MaximumSampleGapSeconds, c.GrowWindowSeconds = 10, 30, 30
	c.ShrinkWindowSeconds, c.CooldownSeconds, c.NormalGuardPermille = 120, 60, 850
	c.Targets[3].LFCLimitBytes = 32 << 20
	e, err := NewCache(c)
	if err != nil {
		t.Fatal(err)
	}
	base := time.Unix(1700000000, 0)
	for i := 0; i <= 3; i++ {
		s := cacheSampleFixture(c, 0, base.Add(time.Duration(i)*10*time.Second))
		s.SharedDemandBytes, s.MissedSharedWorkBytes = 6<<20, 2<<20
		if err := s.BindLFC(coldLFCFact(s), 4); err != nil {
			t.Fatal(err)
		}
		edge, ok, report, err := e.EvaluateObserved(s.At, s)
		if err != nil || s.LFCGeneration != 0 || ok != (i == 3) || report.WindowMillis != int64(i)*10000 ||
			ok && edge != (CacheEdge{From: "cold", To: "shared"}) {
			t.Fatalf("step %d: %v %v %v %v", i, edge, ok, report, err)
		}
	}
}

func TestCacheNativeRejectsUnboundZero(t *testing.T) {
	c := cacheConfigFixture()
	s := cacheSampleFixture(c, 0, time.Unix(1700000000, 0))
	s.LFCGeneration = 0
	e, err := NewCache(c)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err = e.Evaluate(s.At, s); err == nil {
		t.Fatal("unbound generation zero")
	}
	good := coldLFCFact(s)
	for i, mutate := range []func(*control.LFCAllocationResponse){
		func(f *control.LFCAllocationResponse) { f.Observed.PGBootID++ },
		func(f *control.LFCAllocationResponse) { f.Observed.IssuerFloorEpoch++ },
		func(f *control.LFCAllocationResponse) { f.Observed.CapacityGeneration++ },
		func(f *control.LFCAllocationResponse) { f.Observed.LFCSequence++ },
		func(f *control.LFCAllocationResponse) { f.Observed.LFCGeneration++ },
		func(f *control.LFCAllocationResponse) { f.Observed.PrewarmActive = true },
		func(f *control.LFCAllocationResponse) { f.Observed.Controlled = false },
		func(f *control.LFCAllocationResponse) { f.Observed.SharedLimitBytes = 1 << 20 },
		func(f *control.LFCAllocationResponse) { f.Observed.KernelReleaseProven = true },
		func(f *control.LFCAllocationResponse) { f.Phase = "unconfirmed" },
		func(f *control.LFCAllocationResponse) { f.Disposition = "applied" },
		func(f *control.LFCAllocationResponse) {
			*f = appliedLFCFact(t, s, 0)
			f.Observed.OriginalCurrent = false
		},
	} {
		if err := s.BindLFC(good, 4); err != nil {
			t.Fatal(err)
		}
		f := good
		mutate(&f)
		if s.BindLFC(f, 4) == nil || s.validLFCBinding() {
			t.Fatalf("invalid fact %d admitted or retained previous binding", i)
		}
	}
	if err := s.BindLFC(good, 4); err != nil {
		t.Fatal(err)
	}
	for i, mutate := range []func(*CacheSample){
		func(v *CacheSample) { v.Instance.VMUID = "other-vm" },
		func(v *CacheSample) { v.At = v.At.Add(time.Second) },
		func(v *CacheSample) { v.CapacityGeneration++ },
		func(v *CacheSample) { v.Current = c.Targets[1] },
		func(v *CacheSample) { v.LFCGeneration++ },
	} {
		v := s
		mutate(&v)
		if v.validLFCBinding() {
			t.Fatalf("binding reused after change %d", i)
		}
	}
}

func TestCacheNativeAppliedZeroAndReset(t *testing.T) {
	c := cacheConfigFixture()
	e, err := NewCache(c)
	if err != nil {
		t.Fatal(err)
	}
	base := time.Unix(1700000000, 0)
	// A zero-to-zero allocation has an original record but can keep both
	// counters at zero. It must not inherit the bootstrap growth window.
	for i := 0; i < 3; i++ {
		s := cacheSampleFixture(c, 0, base.Add(time.Duration(i)*2*time.Second))
		s.SharedDemandBytes, s.MissedSharedWorkBytes = 6<<20, 2<<20
		f := coldLFCFact(s)
		if i > 0 {
			f = appliedLFCFact(t, s, 0)
		}
		if err := s.BindLFC(f, 4); err != nil {
			t.Fatal(err)
		}
		_, ok, r, err := e.EvaluateObserved(s.At, s)
		if err != nil || ok || r.WindowReset != (i < 2) {
			t.Fatalf("step %d %v %v", i, r, err)
		}
	}
	s := cacheSampleFixture(c, 1, base.Add(6*time.Second))
	if err := s.BindLFC(appliedLFCFact(t, s, 1), 4); err != nil {
		t.Fatal(err)
	}
	if _, ok, r, err := e.EvaluateObserved(s.At, s); err != nil || ok || !r.WindowReset || s.LFCGeneration != 0 {
		t.Fatalf("first enable must retain native generation: %v %v", r, err)
	}
}
