package budget

import (
	"encoding/json"
	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
	"github.com/neondatabase/autoscaling/pkg/dsga/resourceguard"
	"github.com/stretchr/testify/require"
	"testing"
)

// Domain fixture only: real validation/codec/revision/peak binding, no kernel or
// qualified production Source is claimed by these synthetic native/Root facts.
func allocationPANPlanFixture(t *testing.T) AllocationPlan {
	p := allocationPlanFixture(t)
	q, base, source := allocation3Fixture(t)
	for i := range base.Targets[0].Limits.HugePools {
		base.Targets[0].Limits.HugePools[i].Pages = 0
	}
	for i := range q.Targets {
		q.Targets[i].Limits.HugePools = append([]resourceguard.HugePool(nil), base.Targets[0].Limits.HugePools...)
	}
	q.Transitions[0].PeakLimits = base.Targets[0].Limits
	from, _ := q.Targets[0].Selector()
	to, _ := q.Targets[1].Selector()
	tr, e := q.Transition(source, from, to, base)
	require.NoError(t, e)
	p.ProtocolVersion = 2
	p.Scope = "exact_normal_partition"
	p.HoldCompleteParent = false
	p.Transition = tr
	_, v, _ := allocation3NormalFact(t)
	snapshot := *v.CacheQuota.Provider.Observed
	snapshot.Instance = p.Request.Key.Instance
	snapshot.CapacityGeneration = p.Request.ExpectedCapacityGeneration
	snapshot.LowBuffers = tr.From.Buffers
	snapshot.HighBuffers = tr.From.Buffers
	snapshot.Operation = nil
	for i := range snapshot.Arrays {
		snapshot.Arrays[i].ReleaseState = control.ReleaseNone
		snapshot.Arrays[i].ReleaseKey = nil
		snapshot.Arrays[i].ReleaseCapacityGeneration = 0
		snapshot.Arrays[i].Provider = control.ProviderFact{Status: control.ProviderUnknown}
	}
	provider := v.CacheQuota.Provider
	provider.Observed = &snapshot
	lfc := v.CacheQuota.LFCObserved
	lfc.Disposition = "observed"
	lfc.Requested = nil
	lfc.RequestedContextSHA256 = nil
	lfc.Observed.CapacityGeneration = snapshot.CapacityGeneration
	p.ExpectedLFCGeneration = lfc.Observed.LFCGeneration
	p.ExpectedLFCSequence = lfc.Observed.LFCSequence

	view := aggregateView()
	view.Identity = p.Resource
	view.Bootstrap.Identity = p.Resource
	view.Bootstrap.Limits = tr.From.Limits
	view.Birth.Identity = p.Resource
	view.Actual.Identity = p.Resource
	view.Actual.MemoryMaxBytes = tr.From.Limits.MemoryMaxBytes
	view.Actual.GuestMemTotalBytes = tr.From.VMMemoryBytes
	view.Actual.HugePools = tr.From.Limits.HugePools
	view.Actual.WholePoolUpperBytes = 0
	view.Actual.TaskLimit = &resourceguard.TaskLimitEvidence{MaxTasks: tr.From.Limits.PidsMaxTasks, CurrentTasks: 1}
	view.Actual.System = &resourceguard.SystemEvidence{Scope: resourceguard.SystemChargedScope, MemoryMaxBytes: tr.From.Limits.SystemMemoryMaxBytes, MemoryCurrentBytes: 1 << 20, PID1Member: true}
	view.SystemPlacementObserved = true
	before, e := RootAggregateFromView(view)
	require.NoError(t, e)
	require.NoError(t, provider.ValidateFor(p.Request.Key.Instance))
	require.NoError(t, lfc.ValidateFor(p.Request.Key.Instance))
	p.NormalOrigin = &NormalAllocationOrigin{ProtocolVersion: 3, Before: before, FirstRootRevision: 1, Fence: control.FenceResponse{ProtocolVersion: 1, RequestedInstance: snapshot.Instance, RequestedEpoch: p.Request.Key.IssuerEpoch, Disposition: control.Fenced, Observed: snapshot}, Provider: provider, LFC: lfc}
	require.NoError(t, p.Validate())
	return p
}

func TestAllocationPANPlanFreezesCompleteOriginalAndRootRevisions(t *testing.T) {
	p := allocationPANPlanFixture(t)
	peak, e := p.ReserveNormalEnvelope(3)
	require.NoError(t, e)
	require.Equal(t, p.Transition.PeakLimits.MemoryMaxBytes, peak.Command.MemoryMaxBytes)
	require.Equal(t, p.Transition.To.LFCLimitBytes, peak.CacheQuota.LFCRequest.ToLimitBytes)
	require.Equal(t, p.Transition.From.LFCLimitBytes, peak.CacheQuota.LFCRequest.FromLimitBytes)
	final, e := p.RootQuotaCommand(true)
	require.NoError(t, e)
	require.Equal(t, peak.Command.Revision+1, final.Revision)
	require.Equal(t, p.Transition.To.Limits.MemoryMaxBytes, final.MemoryMaxBytes)
	hash, e := p.SHA256()
	require.NoError(t, e)
	require.Equal(t, hash, peak.CacheQuota.LFCRequest.AllocationPlanSHA256)
	raw, e := json.Marshal(p)
	require.NoError(t, e)
	var decoded AllocationPlan
	require.NoError(t, json.Unmarshal(raw, &decoded))
	require.Equal(t, p, decoded)
	cloned := p.Clone()
	cloned.NormalOrigin.Fence.Observed.Arrays[0].CommittedUpperBytes++
	require.NotEqual(t, p.NormalOrigin.Fence.Observed.Arrays, cloned.NormalOrigin.Fence.Observed.Arrays)
	for name, mutate := range map[string]func(*AllocationPlan){
		"missing-origin":  func(p *AllocationPlan) { p.NormalOrigin = nil },
		"legacy-family":   func(p *AllocationPlan) { p.ProtocolVersion = 1 },
		"reused-revision": func(p *AllocationPlan) { p.NormalOrigin.FirstRootRevision = 0 },
		"floor-drift":     func(p *AllocationPlan) { p.NormalOrigin.Fence.Observed.IssuerFloorEpoch++ },
		"old-io":          func(p *AllocationPlan) { p.NormalOrigin.LFC.Observed.SynchronousIOScopes = 1 },
		"huge-pool":       func(p *AllocationPlan) { p.Transition.To.Limits.HugePools[0].Pages = 1 },
		"same-sb-unimplemented": func(p *AllocationPlan) {
			p.Transition.To.Buffers = p.Transition.From.Buffers
			p.Request.TargetBuffers = p.Transition.To.Buffers
		},
	} {
		t.Run(name, func(t *testing.T) { v := p.Clone(); mutate(&v); require.Error(t, v.Validate()) })
	}
}
