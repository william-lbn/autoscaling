package journal

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"

	vmv1 "github.com/neondatabase/autoscaling/neonvm/apis/neonvm/v1"
	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
	"github.com/neondatabase/autoscaling/pkg/dsga/budget"
	"github.com/neondatabase/autoscaling/pkg/dsga/resourceguard"
	"github.com/stretchr/testify/require"
)

// 所有 PG/Root/Runner/Host 值为明确领域夹具；本组验证真实 Model/Store/CAS，
// 不把原 VM 占位命令或结构合法的来源声明当作生产网络认证/物理资格。
func cacheAbortBeforePGFixture(t *testing.T) (Model, budget.ReconciledAbortCommand, Plan2AbortBeforePGObservation) {
	t.Helper()
	m, facts := plan2AbortFixture(t, true)
	facts.RootView.CacheCancellationProtocolVersion = resourceguard.CacheCancellationProtocolVersion
	p := *m.Active.AllocationPlan
	var prepared budget.Prepared
	for _, s := range m.Active.Steps {
		if s.Action == PrepareBudget {
			require.NoError(t, json.Unmarshal(s.Observation.Data, &prepared))
		}
	}
	hostRef := budget.ObjectRef{Name: "original-host-paid", UID: "original-host-paid-uid"}
	host := budget.HostReservation{ProtocolVersion: 2, Request: p.Request, Identity: p.Resource, Incarnation: m.Incarnation,
		SourceID: p.Request.Key.Instance.ComputeInstanceID, RunnerPodName: prepared.RunnerPodName, RunnerPodUID: "runner-uid",
		NodeName: "node", NodeUID: "node-uid", ReservedMemoryBytes: max(prepared.VMBeforeMemoryBytes, p.Request.TargetVMMemoryBytes) + (64 << 20),
		HostOverheadBytes: 64 << 20, HoldUntilExplicitSettlement: true}
	require.NoError(t, host.ValidateFor(prepared, m.Incarnation))
	var vm Step
	for i := range m.Active.Steps {
		s := &m.Active.Steps[i]
		if s.Action == ReserveHost {
			require.Equal(t, host.SourceID, s.TargetID)
			var err error
			s.Observation.Data, err = json.Marshal(host)
			require.NoError(t, err)
		}
		if s.Action == ResizeVM {
			vm = *s
		}
	}
	require.NoError(t, m.Validate())
	o, err := m.ObservePlan2AbortBeforePG(m.Owner, facts)
	require.NoError(t, err)
	sources := runnerSources()
	sources.JournalSHA256 = vm.CommandSHA256
	native := budget.NativeCapacity{Sources: sources, Request: p.Request, BeforeBytes: prepared.VMBeforeMemoryBytes,
		PreparedSHA256: o.PreparedSHA256, HostClaim: hostRef}
	out := budget.OutsideReservation{ProtocolVersion: 1, Request: p.Request, Identity: p.Resource, Incarnation: m.Incarnation,
		ResidualProfileID: "explicit-qualified-domain-fixture", SystemOutsidePG: prepared.SystemOutsidePG,
		Transition: prepared.Transition, Safety: prepared.Safety, HoldUntilExplicitSettlement: true}
	before, err := budget.Reconcile(budget.ReconcileInputs{Prepared: prepared, Shared: prepared.Shared,
		Root: o.RetainedRootAggregate, Outside: out, OutsideClaim: *prepared.OutsideClaim, Host: host, HostClaim: hostRef,
		VM: native, GuestUsableMemoryBytes: prepared.GuestUsableMemoryBytes, IssuerEpoch: m.Owner.Epoch})
	require.NoError(t, err)
	peak := *o.RetainedRootAggregate.Held
	command := peak
	command.Revision++
	lfc, err := m.Active.LFCCommand(o.StoppedLFCStep)
	require.NoError(t, err)
	v := resourceguard.NormalQuotaEnvelope{ProtocolVersion: 3, Phase: resourceguard.CacheCancelBeforePGRetainParentPhase,
		Command: command, PGRequest: p.Request, PGFence: p.NormalOrigin.Fence,
		CacheQuota: &resourceguard.NormalCacheQuotaContext{ProtocolVersion: 3, CancelPeak: &peak,
			LFCRequest: lfc, LFCObserved: facts.LFC, Provider: facts.Provider}}
	c, err := budget.NewCacheAbortBeforePGCommand(p, o.PreparedSHA256, budget.CacheAbortBeforePGContext{
		ModelSequence: o.ModelSequence, ModelSHA256: o.ModelSHA256, Before: before, BeforeRoot: o.RetainedRootAggregate,
		PeakOrdinal: o.PeakStep.Ordinal, Peak: facts.Peak, Root: v})
	require.NoError(t, err)
	return m, c, o
}

func cacheAbortBeforePGStart(t *testing.T) (Model, budget.ReconciledAbortCommand, budget.CacheAbortBeforePGReceipt) {
	t.Helper()
	m, c, o := cacheAbortBeforePGFixture(t)
	m, err := m.StartCacheAbortBeforePGCleanup(m.Owner, m.Active.Request.Key, c, o)
	require.NoError(t, err)
	root, err := c.ExpectedCacheAbortRoot()
	require.NoError(t, err)
	normal := c.CacheBeforePG.Peak
	normal.Command = c.CacheBeforePG.Root.Command
	raw, err := json.Marshal(c.CacheBeforePG.Root)
	require.NoError(t, err)
	normal.EnvelopeSHA256 = rawDigest(raw)
	split := *normal.CacheQuota
	split.PrivateMemoryMaxBytes = split.PrivateBaseFloorBytes
	normal.CacheQuota = &split
	r := budget.CacheAbortBeforePGReceipt{ProtocolVersion: 1, Scope: budget.CacheAbortBeforePGScope,
		CommandSHA256: m.Active.Cleanup.CommandSHA256, Query: true, ResourceEpoch: m.Owner.Epoch,
		Root: normal, PGAggregate: root, Fence: o.Facts.Fence, Shared: o.Prepared.Shared, Provider: o.Facts.Provider, LFC: o.Facts.LFC}
	require.NoError(t, r.ValidateFor(c, m.Active.Cleanup.CommandSHA256, m.Owner.Epoch, m.Owner.Epoch))
	return m, c, r
}

func cacheAbortBeforePGRecord(t *testing.T, m Model, r budget.CacheAbortBeforePGReceipt) Model {
	t.Helper()
	obs := observation(m, *m.Active.Cleanup, Completed)
	var err error
	obs.Data, err = json.Marshal(r)
	require.NoError(t, err)
	require.LessOrEqual(t, len(obs.Data), MaxObservationBytes)
	m, err = m.Record(m.Owner, m.Active.Request.Key, obs)
	require.NoError(t, err)
	return m
}

func TestCacheAbortBeforePGConsumesOriginalObservationOnlyBeforeCAS(t *testing.T) {
	m, c, o := cacheAbortBeforePGFixture(t)
	original := m.Clone()
	raw, err := json.Marshal(c)
	require.NoError(t, err)
	_, err = m.StartCleanup(m.Owner, m.Active.Request.Key, m.Active.Request.Key.Instance.ComputeInstanceID, raw)
	require.Error(t, err, "generic Cleanup cannot bypass original observation")
	next, err := m.StartCacheAbortBeforePGCleanup(m.Owner, m.Active.Request.Key, c, o)
	require.NoError(t, err)
	require.Equal(t, original, m)
	require.EqualValues(t, 1, next.CacheCancellationFormat)
	require.Equal(t, Unconfirmed, next.Active.Cleanup.Phase)
	require.Equal(t, original.CapacityHeld, next.CapacityHeld)
	require.Equal(t, original.BudgetHeld, next.BudgetHeld)
	require.Error(t, o.ValidateFor(next, next.Owner), "old observation cannot be rebuilt against post-CAS Model")
	_, err = next.Finish(next.Owner, next.Active.Request.Key)
	require.Error(t, err, "planned After is not actual completion")
	legacyFacts := o.Facts
	legacyFacts.RootView.CacheCancellationProtocolVersion = 0
	legacy, err := m.ObservePlan2AbortBeforePG(m.Owner, legacyFacts)
	require.NoError(t, err, "old Root observation remains readable")
	_, err = m.StartCacheAbortBeforePGCleanup(m.Owner, m.Active.Request.Key, c, legacy)
	require.Error(t, err, "normal3 alone does not promise the new cancellation phase")
	for _, change := range []string{"sequence", "model-sha", "outside-uid", "peak-ordinal", "raw-prepared", "lfc-sequence"} {
		t.Run(change, func(t *testing.T) {
			var changed budget.ReconciledAbortCommand
			require.NoError(t, json.Unmarshal(raw, &changed))
			switch change {
			case "sequence":
				changed.CacheBeforePG.ModelSequence++
			case "model-sha":
				changed.CacheBeforePG.ModelSHA256 = strings.Repeat("a", 64)
			case "outside-uid":
				changed.CacheBeforePG.Before.OutsideClaim.UID += "-replacement"
			case "peak-ordinal":
				changed.CacheBeforePG.PeakOrdinal++
			case "raw-prepared":
				changed.PreparedSHA256 = strings.Repeat("b", 64)
			case "lfc-sequence":
				changed.CacheBeforePG.Root.CacheQuota.LFCObserved.Observed.LFCSequence++
			}
			_, err := m.StartCacheAbortBeforePGCleanup(m.Owner, m.Active.Request.Key, changed, o)
			require.Error(t, err)
			require.Equal(t, original, m)
		})
	}
}

func TestCacheAbortBeforePGRecordsActualRootAndCapacityHeadAtomically(t *testing.T) {
	m, c, r := cacheAbortBeforePGStart(t)
	before := m.Clone()
	legacy := budget.ReconciledAbortReceipt{ProtocolVersion: 1, Command: c, Query: true, Fence: r.Fence,
		Shared: r.Shared, PGAggregate: r.PGAggregate, ResourceEpoch: m.Owner.Epoch}
	require.Error(t, legacy.ValidateFor(c, m.Owner.Epoch, m.Owner.Epoch), "legacy receipt cannot stand for Root execution")
	obs := observation(m, *m.Active.Cleanup, Completed)
	obs.Data, _ = json.Marshal(legacy)
	_, err := m.Record(m.Owner, m.Active.Request.Key, obs)
	require.Error(t, err)
	require.Equal(t, before, m)
	for _, result := range []Result{NoEffect, Rejected} {
		rejected := observation(m, *m.Active.Cleanup, result)
		_, err := m.Record(m.Owner, m.Active.Request.Key, rejected)
		require.Error(t, err, "an unreceived/partial Root effect stays Unknown")
		require.Equal(t, before, m)
	}
	m = cacheAbortBeforePGRecord(t, m, r)
	require.Equal(t, m.Active.Cleanup, &m.CapacityHeld.Cleanup)
	require.Nil(t, m.BudgetHeld)
	actual, err := m.CapacityFor(c.Capacity.Request)
	require.NoError(t, err)
	require.Equal(t, c.Capacity, actual)
	require.Equal(t, c.CacheBeforePG.Before.PGAggregate.UpperBytes, actual.PGAggregate.UpperBytes)
	require.Equal(t, c.CacheBeforePG.Before.VMMemoryBytes, actual.VMMemoryBytes)
	require.Equal(t, c.CacheBeforePG.Before.OutsideClaim, actual.OutsideClaim)
	require.Equal(t, c.CacheBeforePG.Before.HostClaim, actual.HostClaim)
	require.Equal(t, c.CacheBeforePG.Before.Buffers, actual.Buffers)
	require.NotEqual(t, c.CacheBeforePG.Before.RootSHA256, actual.RootSHA256, "new actual Root source is not an invented PG commit")
	require.Nil(t, c.CacheBeforePG.Root.PGResponse)
	m, err = m.Finish(m.Owner, c.Capacity.Request.Key)
	require.NoError(t, err)
	require.Equal(t, AbortedAfterReconcile, m.History[len(m.History)-1].Outcome)
	require.NoError(t, m.CheckClosedCapacity(c.Capacity.Request))
	_, _, err = encode(m, MaxEncodedBytes)
	require.NoError(t, err)
}

func TestCacheAbortBeforePGRejectsIncompleteOrOtherActualDomains(t *testing.T) {
	m, c, r := cacheAbortBeforePGStart(t)
	raw, err := json.Marshal(r)
	require.NoError(t, err)
	for name, mutate := range map[string]func(*budget.CacheAbortBeforePGReceipt){
		"other-cleanup":     func(r *budget.CacheAbortBeforePGReceipt) { r.CommandSHA256 = strings.Repeat("a", 64) },
		"old-root":          func(r *budget.CacheAbortBeforePGReceipt) { r.PGAggregate = c.CacheBeforePG.BeforeRoot },
		"unsettled-private": func(r *budget.CacheAbortBeforePGReceipt) { r.Root.CacheQuota.PrivateMemoryMaxBytes += 64 << 10 },
		"array-credit":      func(r *budget.CacheAbortBeforePGReceipt) { r.Root.CacheQuota.ArraysMemoryMaxBytes -= 64 << 10 },
		"different-source":  func(r *budget.CacheAbortBeforePGReceipt) { r.Root.CacheQuota.SourceSHA256 = strings.Repeat("c", 64) },
		"new-pg-generation": func(r *budget.CacheAbortBeforePGReceipt) { r.Fence.Observed.CapacityGeneration++ },
		"provider-cost":     func(r *budget.CacheAbortBeforePGReceipt) { r.Provider.Cost.NormalMainAndArraysUpperBytes++ },
		"old-io":            func(r *budget.CacheAbortBeforePGReceipt) { r.LFC.Observed.SynchronousIOScopes++ },
		"old-ref":           func(r *budget.CacheAbortBeforePGReceipt) { r.LFC.Observed.DescriptorReferences++ },
		"parent-credit":     func(r *budget.CacheAbortBeforePGReceipt) { r.Root.Command.MemoryMaxBytes -= 64 << 10 },
	} {
		t.Run(name, func(t *testing.T) {
			var changed budget.CacheAbortBeforePGReceipt
			require.NoError(t, json.Unmarshal(raw, &changed))
			mutate(&changed)
			require.Error(t, changed.ValidateFor(c, m.Active.Cleanup.CommandSHA256, m.Owner.Epoch, m.Owner.Epoch))
			obs := observation(m, *m.Active.Cleanup, Completed)
			obs.Data, _ = json.Marshal(changed)
			_, err := m.Record(m.Owner, m.Active.Request.Key, obs)
			require.Error(t, err)
		})
	}
}

func TestCacheAbortBeforePGPermanentHeadSurvivesTakeoverAndRetirement(t *testing.T) {
	m, c, r := cacheAbortBeforePGStart(t)
	m = cacheAbortBeforePGRecord(t, m, r)
	m, err := m.Finish(m.Owner, c.Capacity.Request.Key)
	require.NoError(t, err)
	held := m.Clone().CapacityHeld
	m, err = m.Takeover(m.Owner, "next-original-owner")
	require.NoError(t, err)
	for rev := uint64(1); rev <= HistoryLimit+1; rev++ {
		q := testRequest(m, rev, control.Grow)
		m = beginModel(t, m, q)
		m, err = m.RequestAbort(m.Owner, q.Key)
		require.NoError(t, err)
		m, err = m.Finish(m.Owner, q.Key)
		require.NoError(t, err)
	}
	require.NotZero(t, m.ExpiredResults)
	require.EqualValues(t, 1, m.CacheCancellationFormat)
	require.Equal(t, held, m.CapacityHeld)
	_, wire, err := encode(m, MaxEncodedBytes)
	require.NoError(t, err)
	decoded, err := decode(wire, m.VMUID, m.Incarnation)
	require.NoError(t, err)
	require.NoError(t, decoded.CheckClosedCapacity(c.Capacity.Request))
	bad := decoded.Clone()
	bad.CacheCancellationFormat = 0
	require.Error(t, bad.Validate(), "new retained body cannot be silently projected into old format")
}

func TestCacheAbortBeforePGStoreCASNeverGrantsDispatchOnUnconfirmedWrite(t *testing.T) {
	for _, mode := range []string{"normal", "lost-reply", "stale-rv", "recreated-vm"} {
		t.Run(mode, func(t *testing.T) {
			api, store := newStoreAPI(t)
			_ = initializeStore(t, api, store)
			m, c, o := cacheAbortBeforePGFixture(t)
			_, wire, err := encode(m, MaxEncodedBytes)
			require.NoError(t, err)
			api.change(func(vm *vmv1.VirtualMachine) { vm.Annotations[control.JournalAnnotation] = wire })
			s, err := store.Load(context.Background())
			require.NoError(t, err)
			if mode == "stale-rv" {
				api.change(func(vm *vmv1.VirtualMachine) { vm.Labels = map[string]string{"other": "change"} })
			}
			api.mu.Lock()
			api.failAfterCommit = mode == "lost-reply"
			if mode == "recreated-vm" {
				api.beforePatch = func() { api.mu.Lock(); api.vm.UID = "another-vm"; api.mu.Unlock() }
			}
			api.mu.Unlock()
			next, dispatch, err := store.StartCacheAbortBeforePGCleanup(context.Background(), s, m.Owner, m.Active.Request.Key, c, o)
			if mode == "normal" {
				require.NoError(t, err)
				require.NotNil(t, next)
				require.NotNil(t, dispatch)
				return
			}
			require.Error(t, err)
			require.Nil(t, next)
			require.Nil(t, dispatch, "no dispatch ticket means no first Root Apply")
			if mode == "lost-reply" {
				var unknown *UnconfirmedWrite
				require.ErrorAs(t, err, &unknown)
				loaded, err := store.Load(context.Background())
				require.NoError(t, err)
				require.Equal(t, Unconfirmed, loaded.State().Active.Cleanup.Phase)
				require.Nil(t, loaded.State().CapacityHeld)
			}
		})
	}
}

func TestCacheAbortBeforePGServiceRecoveryRequiresActualReceiptAndKeepsUnknown(t *testing.T) {
	m, c, r := cacheAbortBeforePGStart(t)
	request := control.AdmissionRequest{ProtocolVersion: 1, Instance: *m.PGInstance, IssuerEpoch: m.Owner.Epoch,
		Revision: r.Shared.Observed.AdmissionRevision + 1, ExpectedCapacityGeneration: c.Capacity.CapacityGeneration,
		BudgetCommitmentID: c.Capacity.Request.BudgetCommitmentID}
	m, err := m.StartCleanupServiceClosure(m.Owner, request)
	require.NoError(t, err)
	current := r.Shared.Observed
	current.AdmissionOpen, current.AdmissionRevision = false, request.Revision
	hash, err := request.ContextSHA256()
	require.NoError(t, err)
	closed := control.AdmissionResponse{ProtocolVersion: 1, Request: request, ContextSHA256: hash,
		Disposition: control.AdmissionApplied, Observed: current}
	m, err = m.RecordServiceClosure(m.Owner, closed, false)
	require.NoError(t, err)
	r.Fence.Observed, r.Shared.Observed = current, current
	r.Provider.Observed = &current
	r.Query = true
	require.NoError(t, r.ValidateFor(c, m.Active.Cleanup.CommandSHA256, m.Owner.Epoch, m.Owner.Epoch))
	_, _, _, selector := m.ServiceClosure.Selection()
	_, err = m.RecordServiceCleanupRecovery(m.Owner, selector, r.Fence, r.Shared, r.PGAggregate)
	require.Error(t, err, "plain current/Root values cannot upgrade planned After")
	original := m.Clone()
	m, err = m.RecordCacheAbortBeforePGServiceCleanupRecovery(m.Owner, selector, r)
	require.NoError(t, err)
	require.Equal(t, original.Active, m.Active)
	require.Equal(t, Unconfirmed, m.Active.Cleanup.Phase)
	require.Equal(t, original.CapacityHeld, m.CapacityHeld)
	require.NotNil(t, m.ServiceClosure.CleanupRecovery.CacheBeforePG)
	require.Nil(t, m.ServiceClosure.Reopen, "actual recovery proof never opens admission")
	_, wire, err := encode(m, MaxEncodedBytes)
	require.NoError(t, err)
	_, err = decode(wire, m.VMUID, m.Incarnation)
	require.NoError(t, err)
	bad := m.Clone()
	bad.ServiceClosure.CleanupRecovery.CacheBeforePG.Root.CacheQuota.MappingGeneration++
	require.Error(t, bad.Validate())
	require.NoError(t, m.Validate())
}

func TestCacheAbortBeforePGWireKeepsOldBytesAndRejectsMixedAuthority(t *testing.T) {
	m, c, r := cacheAbortBeforePGStart(t)
	command, err := json.Marshal(c)
	require.NoError(t, err)
	require.LessOrEqual(t, len(command), budget.MaxCacheAbortBeforePGCommandBytes)
	for _, mutate := range []func([]byte) []byte{
		func(raw []byte) []byte {
			var value map[string]json.RawMessage
			require.NoError(t, json.Unmarshal(raw, &value))
			value["protocol_version"] = json.RawMessage("2")
			out, err := json.Marshal(value)
			require.NoError(t, err)
			return out
		},
		func(raw []byte) []byte { return append(raw[:len(raw)-1], []byte(`,"normal_release_permit":true}`)...) },
		func(raw []byte) []byte { return append(raw[:len(raw)-1], []byte(`,"capacity":null}`)...) },
		func(raw []byte) []byte {
			return append(raw, bytes.Repeat([]byte(" "), budget.MaxCacheAbortBeforePGCommandBytes)...)
		},
	} {
		var decoded budget.ReconciledAbortCommand
		require.Error(t, decoded.UnmarshalJSON(mutate(append([]byte(nil), command...))))
	}
	raw, err := json.Marshal(r)
	require.NoError(t, err)
	for _, changed := range [][]byte{
		bytes.Replace(raw, []byte(`"query":true,`), nil, 1),
		bytes.Replace(raw, []byte(`"query":true`), []byte(`"query":null`), 1),
		append(append([]byte(nil), raw[:len(raw)-1]...), []byte(`,"host_release_permit":true}`)...),
	} {
		var decoded budget.CacheAbortBeforePGReceipt
		require.Error(t, decoded.UnmarshalJSON(changed))
	}
	// 原 v1/v2 编码继续省略新轴，不能要求历史对象填新的零值来源。
	_, legacy, _ := partialCapacityModel(t)
	legacyRaw, err := json.Marshal(legacy)
	require.NoError(t, err)
	require.NotContains(t, string(legacyRaw), "cache_before_pg")
	var original budget.ReconciledAbortCommand
	require.NoError(t, json.Unmarshal(legacyRaw, &original))
	encoded, err := json.Marshal(original)
	require.NoError(t, err)
	require.Equal(t, legacyRaw, encoded)
	bad := m.Clone()
	bad.CacheCancellationFormat = 2
	require.Error(t, bad.Validate())
}

func TestCacheAbortBeforePGQueryAllowsOnlyMonotonicFenceAndClosingAdmission(t *testing.T) {
	m, c, r := cacheAbortBeforePGStart(t)
	for _, mode := range []string{"higher-floor", "new-open-revision", "new-pg-prefix"} {
		t.Run(mode, func(t *testing.T) {
			raw, err := json.Marshal(r)
			require.NoError(t, err)
			var q budget.CacheAbortBeforePGReceipt
			require.NoError(t, json.Unmarshal(raw, &q))
			q.ResourceEpoch++
			q.Fence.RequestedEpoch = q.ResourceEpoch
			q.Fence.Observed.IssuerFloorEpoch = q.ResourceEpoch
			q.Shared.Observed.IssuerFloorEpoch = q.ResourceEpoch
			q.Provider.Observed.IssuerFloorEpoch = q.ResourceEpoch
			q.LFC.Observed.IssuerFloorEpoch = q.ResourceEpoch
			if mode == "new-open-revision" {
				q.Fence.Observed.AdmissionOpen = true
				q.Fence.Observed.AdmissionRevision++
				q.Shared.Observed = q.Fence.Observed
				*q.Provider.Observed = q.Fence.Observed
			}
			if mode == "new-pg-prefix" {
				q.Fence.Observed.HighBuffers++
			}
			err = q.ValidateFor(c, m.Active.Cleanup.CommandSHA256, m.Owner.Epoch, q.ResourceEpoch)
			if mode == "higher-floor" {
				require.NoError(t, err)
			} else {
				require.Error(t, err)
			}
		})
	}
}

func TestCacheAbortBeforePGTypedEntranceBindsOriginalOutsideComponents(t *testing.T) {
	m, c, o := cacheAbortBeforePGFixture(t)
	raw, err := json.Marshal(c.CacheBeforePG)
	require.NoError(t, err)
	for _, mode := range []string{"system", "transition", "safety", "outside-uid", "runner-name"} {
		t.Run(mode, func(t *testing.T) {
			var x budget.CacheAbortBeforePGContext
			require.NoError(t, json.Unmarshal(raw, &x))
			switch mode {
			case "system":
				x.Before.SystemOutsidePG.UpperBytes += 64 << 10
			case "transition":
				x.Before.Transition.UpperBytes += 64 << 10
			case "safety":
				x.Before.Safety.UpperBytes += 64 << 10
			case "outside-uid":
				x.Before.OutsideClaim.UID += "-other"
			case "runner-name":
				x.Before.RunnerPodName += "-other"
			}
			// 即使调用方重建一份结构有效且数值仍有余量的预期 After，
			// typed pre-CAS 消费仍必须逐项绑定原 paid Prepared。
			changed, err := budget.NewCacheAbortBeforePGCommand(o.Plan, o.PreparedSHA256, x)
			require.NoError(t, err)
			_, err = m.StartCacheAbortBeforePGCleanup(m.Owner, m.Active.Request.Key, changed, o)
			require.Error(t, err)
		})
	}
}

func TestCacheAbortBeforePGServiceOpeningAuditCannotBecomeCleanupReceipt(t *testing.T) {
	m, c, r := cacheAbortBeforePGStart(t)
	selected := control.AdmissionRequest{ProtocolVersion: 1, Instance: *m.PGInstance, IssuerEpoch: m.Owner.Epoch,
		Revision: r.Shared.Observed.AdmissionRevision + 2, ExpectedCapacityGeneration: c.Capacity.CapacityGeneration,
		BudgetCommitmentID: c.Capacity.Request.BudgetCommitmentID, Open: true}
	snapshot := r.Shared.Observed
	snapshot.AdmissionOpen, snapshot.AdmissionRevision = true, selected.Revision
	r.Shared.Observed, r.Fence.Observed = snapshot, snapshot
	r.Provider.Observed = &snapshot
	require.Error(t, r.ValidateFor(c, m.Active.Cleanup.CommandSHA256, m.Owner.Epoch, m.Owner.Epoch), "new opening never completes old Cleanup")
	require.NoError(t, r.ValidateForServiceBoundary(c, m.Active.Cleanup.CommandSHA256, m.Owner.Epoch, m.Owner.Epoch, selected))
	obs := observation(m, *m.Active.Cleanup, Completed)
	obs.Data, _ = json.Marshal(r)
	_, err := m.Record(m.Owner, m.Active.Request.Key, obs)
	require.Error(t, err, "Record must call the strict original receipt validator")
	selected.Revision++
	require.Error(t, r.ValidateForServiceBoundary(c, m.Active.Cleanup.CommandSHA256, m.Owner.Epoch, m.Owner.Epoch, selected))
}
