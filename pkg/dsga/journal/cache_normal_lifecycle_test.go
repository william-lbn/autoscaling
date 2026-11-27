package journal

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
	"github.com/neondatabase/autoscaling/pkg/dsga/budget"
	"github.com/neondatabase/autoscaling/pkg/dsga/resourceguard"
	"github.com/stretchr/testify/require"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Explicit domain fixtures test the real Model/WAL/codec and permanent head.
// Neither these Root samples nor the PG samples grant a platform qualification.
func panArrayUpper(n uint32) []control.Uint64 {
	out := []control.Uint64{}
	for _, e := range []uint64{64, 8192, 32, 8} {
		out = append(out, control.Uint64((uint64(n)*e+4095)&^4095))
	}
	return out
}
func panArrayCap(n uint32) control.Uint64 {
	total := uint64(16 << 20)
	for _, v := range panArrayUpper(n) {
		total += uint64(v)
	}
	return control.Uint64((total + (64 << 10) - 1) &^ uint64((64<<10)-1))
}
func panLifecyclePlan(t *testing.T, m Model) budget.AllocationPlan {
	p := cachePermanentPlan(t, m, control.Grow)
	p.ProtocolVersion = 2
	p.Scope = "exact_normal_partition"
	p.HoldCompleteParent = false
	for _, a := range []*budget.QualifiedAllocation{&p.Transition.From, &p.Transition.To} {
		a.NoncachePrivateUpperBytes = 0
		a.CacheNormalUpperBytes = 0
		a.ArrayNormalUpperBytes = panArrayCap(a.Buffers)
		a.NormalPartition = &budget.NormalAllocationPartition{ProtocolVersion: 3, PrivateBaseFloorBytes: 128 << 20, PrivateMemoryMaxBytes: (128 << 20) + a.LFCLimitBytes, ForceUpperBytes: 1 << 20, CounterGapBytes: 1 << 20, SourceSHA256: strings.Repeat("1", 64), SplitIntentSHA256: strings.Repeat("2", 64), SplitCompletionSHA256: strings.Repeat("3", 64)}
		a.Limits.MemoryMaxBytes = a.NormalPartition.PrivateMemoryMaxBytes + a.ArrayNormalUpperBytes + 2<<20
	}
	p.Transition.From.Limits = p.Transition.PeakLimits
	before := heldCommand(t, p.Request).Finalized.Shared.Observed
	before.CapacityGeneration = p.Request.ExpectedCapacityGeneration
	before.Operation = nil
	before.LowBuffers = p.Transition.From.Buffers
	before.HighBuffers = before.LowBuffers
	before.StartupSharedUpperBytes = 16 << 20
	for i, v := range panArrayUpper(before.HighBuffers) {
		before.Arrays[i].CommittedUpperBytes = v
		before.StartupSharedUpperBytes += v
		before.Arrays[i].AllocationUnknown = false
		before.Arrays[i].ReleaseState = control.ReleaseNone
		before.Arrays[i].ReleaseKey = nil
		before.Arrays[i].ReleaseCapacityGeneration = 0
		before.Arrays[i].Provider = control.ProviderFact{Status: control.ProviderUnknown}
	}
	provider := control.ProviderCostResponse{ProtocolVersion: 1, Supported: true, ProviderCostAPIVersion: 1, Observed: &before, Cost: &control.ProviderCost{MinimumBuffers: before.HighBuffers, NormalMainAndArraysUpperBytes: 16 << 20}}
	for _, a := range before.Arrays {
		provider.Cost.Arrays = append(provider.Cost.Arrays, control.RegionProviderFact{Array: a.Array, Provider: "normal", GranuleBytes: 4096})
		provider.Cost.NormalMainAndArraysUpperBytes += a.CommittedUpperBytes
	}
	old := control.LFCAllocationRequest{ProtocolVersion: 1, Key: p.Request.Key, StepOrdinal: 1, ExpectedCapacityGeneration: before.CapacityGeneration, ToLimitBytes: p.Transition.From.LFCLimitBytes, AllocationPlanSHA256: strings.Repeat("e", 64), BudgetCommitmentID: p.Request.BudgetCommitmentID, DeadlineUnixMillis: p.Request.DeadlineUnixMillis}
	lfc := cachePermanentResponse(t, old)
	lfc.Disposition = "observed"
	lfc.Requested = nil
	lfc.RequestedContextSHA256 = nil
	p.ExpectedLFCGeneration = lfc.Observed.LFCGeneration
	p.ExpectedLFCSequence = lfc.Observed.LFCSequence
	view := resourceguard.View{ProtocolVersion: 1, Identity: p.Resource, IssuerFloorEpoch: p.Request.Key.IssuerEpoch, Bootstrap: resourceguard.BootstrapCommand{ProtocolVersion: 1, Identity: p.Resource, IssuerEpoch: p.Request.Key.IssuerEpoch, BudgetCommitmentID: "original-bootstrap", Limits: p.Transition.From.Limits}, BootstrapApplied: true, Birth: &resourceguard.ProcessIdentity{ProtocolVersion: 1, Identity: p.Resource, PostmasterPID: 123, PostmasterStartTicks: 1}, Actual: panLifecycleActual(p.Resource, p.Transition.From.Limits, p.Request.TargetVMMemoryBytes)}
	aggregate, e := budget.RootAggregateFromView(view)
	require.NoError(t, e)
	p.NormalOrigin = &budget.NormalAllocationOrigin{ProtocolVersion: 3, Before: aggregate, FirstRootRevision: 1, Fence: control.FenceResponse{ProtocolVersion: 1, RequestedInstance: before.Instance, RequestedEpoch: p.Request.Key.IssuerEpoch, Disposition: control.Fenced, Observed: before}, Provider: provider, LFC: lfc}
	require.NoError(t, p.Validate())
	return p
}
func panLifecycleActual(id resourceguard.Identity, l resourceguard.Limits, vm control.Uint64) resourceguard.Evidence {
	return resourceguard.Evidence{ProtocolVersion: 1, Identity: id, MemoryMaxBytes: l.MemoryMaxBytes, MemoryCurrentBytes: 1 << 20, GuestMemTotalBytes: vm, HugePools: l.HugePools, HugeOvercommitDisabled: true, CgroupPopulated: true}
}
func panLifecycleFact(t *testing.T, p budget.AllocationPlan, v resourceguard.NormalQuotaEnvelope) resourceguard.NormalQuotaEvidence {
	c := v.Command
	private := p.Transition.To.NormalPartition.PrivateMemoryMaxBytes
	arrays := p.Transition.To.ArrayNormalUpperBytes
	if v.Phase == "cache-reserve-peak" {
		if p.Transition.From.NormalPartition.PrivateMemoryMaxBytes > private {
			private = p.Transition.From.NormalPartition.PrivateMemoryMaxBytes
		}
		if p.Transition.From.ArrayNormalUpperBytes > arrays {
			arrays = p.Transition.From.ArrayNormalUpperBytes
		}
	}
	l := resourceguard.Limits{MemoryMaxBytes: c.MemoryMaxBytes, PidsMaxTasks: c.PidsMaxTasks, SystemMemoryMaxBytes: c.SystemMemoryMaxBytes, AddressSpaceMaxBytes: c.AddressSpaceMaxBytes, OutsideUpperBytes: c.OutsideUpperBytes, HugePools: c.HugePools}
	raw, e := json.Marshal(v)
	require.NoError(t, e)
	sum := sha256.Sum256(raw)
	n := p.Transition.To.NormalPartition
	fact := resourceguard.NormalQuotaEvidence{ProtocolVersion: 3, EnvelopeSHA256: hex.EncodeToString(sum[:]), Command: c, Actual: panLifecycleActual(p.Resource, l, p.Request.TargetVMMemoryBytes), CacheQuota: &resourceguard.NormalCacheQuotaEvidence{ProtocolVersion: 3, PrivateBaseFloorBytes: n.PrivateBaseFloorBytes, PrivateMemoryMaxBytes: private, ArraysMemoryMaxBytes: arrays, ForceUpperBytes: n.ForceUpperBytes, CounterGapBytes: n.CounterGapBytes, PrivateCgroupDevice: p.Resource.CgroupDevice, PrivateCgroupInode: p.Resource.CgroupInode + 10, ArraysCgroupDevice: p.Resource.CgroupDevice, ArraysCgroupInode: p.Resource.CgroupInode + 11, MappingGeneration: 1, SourceSHA256: n.SourceSHA256, SplitIntentSHA256: n.SplitIntentSHA256, SplitCompletionSHA256: n.SplitCompletionSHA256}}
	require.NoError(t, p.MatchNormalQuota(v, fact))
	return fact
}

func TestAllocationPANOriginalWALUnknownAndPermanentLifecycle(t *testing.T) {
	m := heldBoundModel(t, testModel(t))
	p := panLifecyclePlan(t, m)
	var e error
	var disposition Disposition
	m, disposition, e = m.BeginAllocation(m.Owner, p, 0)
	require.NoError(t, e)
	require.Equal(t, Accepted, disposition)
	var pg control.ControlResponse
	var after control.LFCAllocationResponse
	var settle resourceguard.NormalQuotaEnvelope
	final := heldCommand(t, p.Request)
	final.Finalized.Shared.StartupArraysUpperBytes = p.NormalOrigin.Fence.Observed.StartupSharedUpperBytes - final.Finalized.Shared.StartupMainUpperBytes
	for _, original := range m.Active.Steps {
		step := m.Active.Steps[int(original.Ordinal)-1]
		target := p.Request.Key.Instance.ComputeInstanceID
		cmd := testCommand
		data := testCommand
		switch step.Action {
		case ReserveCacheNormal:
			v, e := p.ReserveNormalEnvelope(step.Ordinal)
			require.NoError(t, e)
			cmd, e = json.Marshal(v)
			require.NoError(t, e)
			data, e = json.Marshal(panLifecycleFact(t, p, v))
			require.NoError(t, e)
		case RepartitionLFCBefore, RepartitionLFCAfter:
			q, e := m.Active.LFCCommand(step)
			require.NoError(t, e)
			cmd, e = json.Marshal(q)
			require.NoError(t, e)
			fact := cachePermanentResponse(t, q)
			if step.Action == RepartitionLFCAfter {
				after = fact
			}
			data, e = json.Marshal(CacheAllocationAudit{ProtocolVersion: 1, Response: fact, NormalIdentity: p.Resource, NormalLimits: p.Transition.PeakLimits, RootStateSHA256: strings.Repeat("d", 64)})
			require.NoError(t, e)
		case ResizePG:
			cmd, e = json.Marshal(p.Request)
			require.NoError(t, e)
			raw, e := json.Marshal(final.Finalized.Shared.Observed)
			require.NoError(t, e)
			var snapshot control.Snapshot
			require.NoError(t, json.Unmarshal(raw, &snapshot))
			snapshot.StartupSharedUpperBytes = p.NormalOrigin.Fence.Observed.StartupSharedUpperBytes
			for i, u := range panArrayUpper(snapshot.HighBuffers) {
				snapshot.Arrays[i].CommittedUpperBytes = u
				snapshot.Arrays[i].ReleaseState = control.ReleaseNone
				snapshot.Arrays[i].ReleaseKey = nil
				snapshot.Arrays[i].ReleaseCapacityGeneration = 0
				snapshot.Arrays[i].Provider = control.ProviderFact{Status: control.ProviderUnknown}
			}
			pg = control.ControlResponse{ProtocolVersion: 1, Observed: snapshot, Receipt: control.Receipt{Key: p.Request.Key, Disposition: control.ReceiptReplayed, HasResult: true, Result: &snapshot}}
			require.NoError(t, pg.ValidateResize(p.Request, p.Request.Key.Instance))
			data, e = json.Marshal(struct {
				ProtocolVersion uint32                  `json:"protocol_version"`
				Fence           control.FenceResponse   `json:"issuer_fence"`
				Response        control.ControlResponse `json:"response"`
			}{1, control.FenceResponse{ProtocolVersion: 1, RequestedInstance: p.Request.Key.Instance, RequestedEpoch: p.Request.Key.IssuerEpoch, Disposition: control.Fenced, Observed: snapshot}, pg})
			require.NoError(t, e)
			final.Finalized.Shared.Observed = snapshot
			total := final.Finalized.Shared.StartupMainUpperBytes
			for _, a := range snapshot.Arrays {
				total += a.CommittedUpperBytes
			}
			final.Finalized.Shared.CurrentMainAndArraysUpperBytes = total
		case SettleCacheNormal:
			c, e := p.RootQuotaCommand(true)
			require.NoError(t, e)
			provider := p.NormalOrigin.Provider
			provider.Observed = &pg.Observed
			cost := *provider.Cost
			cost.NormalMainAndArraysUpperBytes = final.Finalized.Shared.CurrentMainAndArraysUpperBytes
			provider.Cost = &cost
			settle = resourceguard.NormalQuotaEnvelope{ProtocolVersion: 3, Phase: "cache-settle-exact", Command: c, PGRequest: p.Request, PGFence: p.NormalOrigin.Fence, PGResponse: &pg, CacheQuota: &resourceguard.NormalCacheQuotaContext{ProtocolVersion: 3, LFCRequest: *after.Original, LFCObserved: after, Provider: provider}}
			require.NoError(t, settle.Validate())
			cmd, e = json.Marshal(settle)
			require.NoError(t, e)
			data, e = json.Marshal(panLifecycleFact(t, p, settle))
			require.NoError(t, e)
		case GuestReady:
			v, e := m.Active.SettledCacheNormalEnvelope()
			require.NoError(t, e)
			require.Equal(t, settle, v)
			cmd, e = json.Marshal(v.Command)
			require.NoError(t, e)
		case FinalizeBudget:
			final.Finalized.Aggregate = &budget.Bound{Kind: budget.HardLimit, UpperBytes: p.Transition.To.Limits.MemoryMaxBytes, SourceID: "explicit-actual-root-settle-domain-fixture"}
			c, e := final.WithAllocationPlan(p)
			require.NoError(t, e)
			cmd, e = json.Marshal(c)
			require.NoError(t, e)
			data, e = json.Marshal(c.Finalized)
			require.NoError(t, e)
		}
		m, e = m.Start(m.Owner, p.Request.Key, step.Action, target, cmd)
		require.NoError(t, e, "start %s", step.Action)
		if dir := os.Getenv("DSGA_CACHE_NORMAL_WIRE_DIR"); dir != "" && (step.Action == ReserveCacheNormal || step.Action == SettleCacheNormal || step.Action == GuestReady) {
			require.NoError(t, os.MkdirAll(dir, 0700))
			raw, e := json.Marshal(m)
			require.NoError(t, e)
			require.NoError(t, os.WriteFile(filepath.Join(dir, string(step.Action)+".json"), raw, 0600))
		}
		if step.Action == ReserveCacheNormal || step.Action == SettleCacheNormal {
			blocked := RepartitionLFCBefore
			if step.Action == SettleCacheNormal {
				blocked = GuestReady
			}
			_, e := m.Start(m.Owner, p.Request.Key, blocked, target, testCommand)
			require.Error(t, e, "unknown PAN cannot be crossed")
			saved := m.Clone()
			changed := append([]byte(nil), data...)
			var fact resourceguard.NormalQuotaEvidence
			require.NoError(t, json.Unmarshal(changed, &fact))
			fact.CacheQuota.CounterGapBytes = 0
			bad, e := json.Marshal(fact)
			require.NoError(t, e)
			obs := observation(m, m.Active.Steps[int(step.Ordinal)-1], Completed)
			obs.Data = bad
			_, e = m.Record(m.Owner, p.Request.Key, obs)
			require.Error(t, e, "native completion cannot omit actual counter budget")
			require.Equal(t, saved, m)
		}
		obs := observation(m, m.Active.Steps[int(step.Ordinal)-1], Completed)
		obs.Data = data
		m, e = m.Record(m.Owner, p.Request.Key, obs)
		require.NoError(t, e, "record %s", step.Action)
	}
	m, e = m.Finish(m.Owner, p.Request.Key)
	require.NoError(t, e)
	require.NoError(t, m.Validate())
	head := m.Clone().BudgetHeld
	m, e = m.Takeover(m.Owner, "next-owner")
	require.NoError(t, e)
	for revision := uint64(1); revision <= HistoryLimit+1; revision++ {
		q := testRequest(m, revision, control.Grow)
		m = beginModel(t, m, q)
		m, e = m.RequestAbort(m.Owner, q.Key)
		require.NoError(t, e)
		m, e = m.Finish(m.Owner, q.Key)
		require.NoError(t, e)
	}
	require.Equal(t, head, m.BudgetHeld)
	m.History = []Record{}
	require.NoError(t, m.Validate())
	_, wire, e := encode(m, MaxEncodedBytes)
	require.NoError(t, e)
	restored, e := decode(wire, m.VMUID, m.Incarnation)
	require.NoError(t, e)
	require.Equal(t, head, restored.BudgetHeld)
	source, e := restored.CurrentRetainedSource()
	require.NoError(t, e)
	require.NoError(t, source.Validate())
}
