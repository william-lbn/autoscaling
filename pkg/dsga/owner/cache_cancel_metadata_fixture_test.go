package owner

import (
	"bytes"
	"compress/zlib"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
	"github.com/neondatabase/autoscaling/pkg/dsga/budget"
	"github.com/neondatabase/autoscaling/pkg/dsga/journal"
	"github.com/neondatabase/autoscaling/pkg/dsga/resourceguard"
	"github.com/stretchr/testify/require"
)

// 复用已冻结的 Plan2 几何，再由公开 Model 转换形成原 C3 写前日志。
// PG/Root/Host/VM/Outside 全部是明确协议 peer，不能授予任何 Linux 物理资格。
func cacheMetadataModelFixture(t *testing.T) (journal.Model, budget.ReconciledAbortCommand, resourceguard.NormalQuotaEvidence) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "cache-pan-normal-v3", "reserve_cache_normal.json"))
	require.NoError(t, err)
	var original journal.Model
	require.NoError(t, json.Unmarshal(raw, &original))
	p := *original.Active.AllocationPlan
	m, err := journal.New(original.VMUID, original.Incarnation, original.Owner.HolderID)
	require.NoError(t, err)
	m, err = m.BindResource(m.Owner, p.Resource)
	require.NoError(t, err)
	m, err = m.BindPG(m.Owner, p.Request.Key.Instance)
	require.NoError(t, err)
	m, _, err = m.BeginAllocation(m.Owner, p, 0)
	require.NoError(t, err)
	before := p.NormalOrigin.Fence.Observed
	var arrays control.Uint64
	for _, array := range before.Arrays {
		arrays += array.CommittedUpperBytes
	}
	main := p.NormalOrigin.Provider.Cost.NormalMainAndArraysUpperBytes - arrays
	shared := control.SharedCostResponse{ProtocolVersion: 1, Observed: before, StartupMainUpperBytes: main,
		StartupArraysUpperBytes: before.StartupSharedUpperBytes - main, CurrentMainAndArraysUpperBytes: p.NormalOrigin.Provider.Cost.NormalMainAndArraysUpperBytes}
	upper, err := budget.GrowSharedUpper(shared, p.Request.TargetBuffers)
	require.NoError(t, err)
	system, transition, safety := p.Transition.Parent.Bounds(p.Transition.Base)
	ph, err := p.SHA256()
	require.NoError(t, err)
	fence := p.NormalOrigin.Fence
	prepared := budget.Prepared{ProtocolVersion: 1, NormalQuotaProtocolVersion: 3, NormalQuotaFence: &fence, Request: p.Request,
		Identity: p.Resource, RunnerPodName: "runner", VMBeforeMemoryBytes: p.Transition.Parent.VMMemoryBytes,
		GuestUsableMemoryBytes: p.Transition.Parent.GuestUsableMemoryBytes, Shared: shared, TargetSharedUpperBytes: upper,
		Limits: p.Transition.To.Limits, SystemOutsidePG: system, Transition: transition, Safety: safety,
		CacheAllocation: &budget.PreparedCacheAllocation{ProtocolVersion: 3, AllocationPlanSHA256: ph, PeakLimits: p.Transition.PeakLimits}}
	rh, err := budget.RootDigest(p.NormalOrigin.Before)
	require.NoError(t, err)
	prepare := budget.PrepareCommand{ProtocolVersion: 1, Qualification: p.Transition.Base, Prepared: prepared, RootSHA256: rh}
	prepare.OutsideName, err = prepare.CanonicalOutsideName()
	require.NoError(t, err)
	require.NoError(t, prepare.Validate())
	prepared.OutsideClaim = &budget.ObjectRef{Name: prepare.OutsideName, UID: "original-paid-outside-uid"}
	require.NoError(t, prepared.MatchAllocationPlan(p))
	hostRef := budget.ObjectRef{Name: "original-host-paid", UID: "original-host-paid-uid"}
	host := budget.HostReservation{ProtocolVersion: 2, Request: p.Request, Identity: p.Resource, Incarnation: m.Incarnation,
		SourceID: p.Request.Key.Instance.ComputeInstanceID, RunnerPodName: prepared.RunnerPodName, RunnerPodUID: "runner-uid",
		NodeName: "node", NodeUID: "node-uid", ReservedMemoryBytes: max(prepared.VMBeforeMemoryBytes, p.Request.TargetVMMemoryBytes) + (64 << 20),
		HostOverheadBytes: 64 << 20, HoldUntilExplicitSettlement: true}
	require.NoError(t, host.ValidateFor(prepared, m.Incarnation))
	var peak resourceguard.NormalQuotaEvidence
	var stopped control.LFCAllocationResponse
	var peakStep, stopStep, vmStep journal.Step
	for _, originalStep := range m.Active.Steps {
		if originalStep.Action == journal.ResizePG {
			break
		}
		step := m.Active.Steps[int(originalStep.Ordinal)-1]
		command, data := []byte(`{"explicit_domain_fixture":true}`), []byte(`{"explicit_domain_fixture":true}`)
		switch step.Action {
		case journal.PrepareBudget:
			command, err = json.Marshal(prepare)
			require.NoError(t, err)
			data, err = json.Marshal(prepared)
			require.NoError(t, err)
		case journal.ReserveHost:
			data, err = json.Marshal(host)
			require.NoError(t, err)
		case journal.ReserveCacheNormal:
			v, e := p.ReserveNormalEnvelope(step.Ordinal)
			require.NoError(t, e)
			peak = cacheMetadataPeakFixture(t, p, v)
			command, err = json.Marshal(v)
			require.NoError(t, err)
			data, err = json.Marshal(peak)
			require.NoError(t, err)
		case journal.RepartitionLFCBefore:
			q, e := m.Active.LFCCommand(step)
			require.NoError(t, e)
			hash, e := q.ContextSHA256()
			require.NoError(t, e)
			stopped = control.LFCAllocationResponse{ProtocolVersion: 1, Disposition: "applied", Phase: "applied", ContextFormat: "postgres_jsonb_out_ascii_v1",
				Original: &q, Requested: &q, OriginalContextSHA256: &hash, RequestedContextSHA256: &hash,
				Observed: control.LFCAllocationObservation{PGBootID: q.Key.Instance.PGBootID, CapacityGeneration: q.ExpectedCapacityGeneration,
					IssuerFloorEpoch: q.Key.IssuerEpoch, LFCGeneration: q.ExpectedLFCGeneration + 1, LFCSequence: q.ExpectedLFCSequence + 1,
					SharedLimitBytes: q.ToLimitBytes, MaxBytes: 64 << 20, ChunkBytes: 1 << 20, Controlled: true, OriginalCurrent: true,
					DescriptorTrackingComplete: true, SynchronousTrackingComplete: true}}
			require.NoError(t, stopped.ValidateRequest(q))
			command, err = json.Marshal(q)
			require.NoError(t, err)
			data, err = json.Marshal(journal.CacheAllocationAudit{ProtocolVersion: 1, Response: stopped, NormalIdentity: p.Resource, NormalLimits: p.Transition.PeakLimits, RootStateSHA256: strings.Repeat("d", 64)})
			require.NoError(t, err)
		}
		m, err = m.Start(m.Owner, p.Request.Key, step.Action, p.Request.Key.Instance.ComputeInstanceID, command)
		require.NoError(t, err)
		step = m.Active.Steps[int(step.Ordinal)-1]
		m, err = m.Record(m.Owner, p.Request.Key, journal.Observation{Key: p.Request.Key, RequestSHA256: m.Active.RequestSHA256,
			CommandSHA256: step.CommandSHA256, Ordinal: step.Ordinal, Action: step.Action, Result: journal.Completed, SourceID: step.TargetID, Data: data})
		require.NoError(t, err)
		switch step.Action {
		case journal.ReserveCacheNormal:
			peakStep = m.Active.Steps[int(step.Ordinal)-1]
		case journal.RepartitionLFCBefore:
			stopStep = m.Active.Steps[int(step.Ordinal)-1]
		case journal.ResizeVM:
			vmStep = m.Active.Steps[int(step.Ordinal)-1]
		}
	}
	m, err = m.RequestAbort(m.Owner, p.Request.Key)
	require.NoError(t, err)
	c := peak.Command
	process := p.NormalOrigin.Before.Birth
	view := resourceguard.View{ProtocolVersion: 1, NormalQuotaProtocolVersion: 3, CacheCancellationProtocolVersion: 1, ArrayAuthorityProtocolVersion: 1,
		Identity: p.Resource, IssuerFloorEpoch: p.Request.Key.IssuerEpoch, Bootstrap: p.NormalOrigin.Before.Bootstrap,
		BootstrapApplied: true, Original: &c, Held: &c, Applied: true, Birth: &process, Actual: peak.Actual}
	idle := resourceguard.MigrationIdleReadback{ProtocolVersion: 1, Scope: "original-root-migration-idle-observation-v1", Idle: true,
		Identity: p.Resource, IssuerFloorEpoch: p.Request.Key.IssuerEpoch, BudgetCommitmentID: p.Request.BudgetCommitmentID, ResourceRevision: c.Revision,
		Birth: process, NormalQuotaProtocolVersion: 3, RootRecordSHA256: strings.Repeat("4", 64), QuotaJournalSHA256: strings.Repeat("5", 64),
		ArrayRegistrySHA256: strings.Repeat("6", 64), NativePolicySHA256: strings.Repeat("7", 64), ResourceSourceSHA256: strings.Repeat("8", 64),
		PGBootID: p.Request.Key.Instance.PGBootID, ArrayMappingGeneration: peak.CacheQuota.MappingGeneration, Limits: p.Transition.PeakLimits, Actual: peak.Actual}
	raw, err = json.Marshal(idle)
	require.NoError(t, err)
	hash := sha256.Sum256(raw)
	idle.RootJournalSHA256 = hex.EncodeToString(hash[:])
	require.NoError(t, idle.Validate())
	facts := journal.Plan2AbortBeforePGFacts{RootBefore: idle, RootView: view, Process: process, Peak: peak,
		Fence: p.NormalOrigin.Fence, Provider: p.NormalOrigin.Provider, LFC: stopped, RootAfter: idle}
	o, err := m.ObservePlan2AbortBeforePG(m.Owner, facts)
	require.NoError(t, err)
	require.Equal(t, peakStep, o.PeakStep)
	require.Equal(t, stopStep, o.StoppedLFCStep)
	sources := budget.RunnerSources{BirthClaim: budget.ObjectRef{Name: "original-birth", UID: "birth-uid"}, StateClaim: budget.ObjectRef{Name: "original-state", UID: "state-uid"},
		ReceiptClaim: budget.ObjectRef{Name: "original-receipt", UID: "receipt-uid"}, CommandSHA256: strings.Repeat("d", 64), JournalSHA256: vmStep.CommandSHA256}
	native := budget.NativeCapacity{Sources: sources, Request: p.Request, BeforeBytes: prepared.VMBeforeMemoryBytes, PreparedSHA256: o.PreparedSHA256, HostClaim: hostRef}
	outside := budget.OutsideReservation{ProtocolVersion: 1, Request: p.Request, Identity: p.Resource, Incarnation: m.Incarnation,
		ResidualProfileID: "explicit-qualified-domain-fixture", SystemOutsidePG: prepared.SystemOutsidePG, Transition: prepared.Transition, Safety: prepared.Safety, HoldUntilExplicitSettlement: true}
	beforeBudget, err := budget.Reconcile(budget.ReconcileInputs{Prepared: prepared, Shared: prepared.Shared, Root: o.RetainedRootAggregate, Outside: outside,
		OutsideClaim: *prepared.OutsideClaim, Host: host, HostClaim: hostRef, VM: native, GuestUsableMemoryBytes: prepared.GuestUsableMemoryBytes, IssuerEpoch: m.Owner.Epoch})
	require.NoError(t, err)
	peakCommand := *o.RetainedRootAggregate.Held
	cancelCommand := peakCommand
	cancelCommand.Revision++
	lfc, err := m.Active.LFCCommand(o.StoppedLFCStep)
	require.NoError(t, err)
	v := resourceguard.NormalQuotaEnvelope{ProtocolVersion: 3, Phase: resourceguard.CacheCancelBeforePGRetainParentPhase, Command: cancelCommand,
		PGRequest: p.Request, PGFence: p.NormalOrigin.Fence, CacheQuota: &resourceguard.NormalCacheQuotaContext{ProtocolVersion: 3, CancelPeak: &peakCommand,
			LFCRequest: lfc, LFCObserved: facts.LFC, Provider: facts.Provider}}
	abort, err := budget.NewCacheAbortBeforePGCommand(p, o.PreparedSHA256, budget.CacheAbortBeforePGContext{ModelSequence: o.ModelSequence, ModelSHA256: o.ModelSHA256,
		Before: beforeBudget, BeforeRoot: o.RetainedRootAggregate, PeakOrdinal: o.PeakStep.Ordinal, Peak: facts.Peak, Root: v})
	require.NoError(t, err)
	m, err = m.StartCacheAbortBeforePGCleanup(m.Owner, p.Request.Key, abort, o)
	require.NoError(t, err)
	normal := peak
	normal.Command = v.Command
	raw, err = json.Marshal(v)
	require.NoError(t, err)
	hash = sha256.Sum256(raw)
	normal.EnvelopeSHA256 = hex.EncodeToString(hash[:])
	split := *normal.CacheQuota
	split.PrivateMemoryMaxBytes = split.PrivateBaseFloorBytes
	normal.CacheQuota = &split
	require.NoError(t, abort.MatchCacheAbortBeforePGRoot(normal))
	return m, abort, normal
}

func cacheMetadataPeakFixture(t *testing.T, p budget.AllocationPlan, v resourceguard.NormalQuotaEnvelope) resourceguard.NormalQuotaEvidence {
	t.Helper()
	n := p.Transition.To.NormalPartition
	c := v.Command
	raw, err := json.Marshal(v)
	require.NoError(t, err)
	hash := sha256.Sum256(raw)
	fact := resourceguard.NormalQuotaEvidence{ProtocolVersion: 3, EnvelopeSHA256: hex.EncodeToString(hash[:]), Command: c,
		Actual: resourceguard.Evidence{ProtocolVersion: 1, Identity: p.Resource, MemoryMaxBytes: c.MemoryMaxBytes, MemoryCurrentBytes: 1 << 20,
			GuestMemTotalBytes: p.Request.TargetVMMemoryBytes, HugePools: c.HugePools, HugeOvercommitDisabled: true, CgroupPopulated: true},
		CacheQuota: &resourceguard.NormalCacheQuotaEvidence{ProtocolVersion: 3, PrivateBaseFloorBytes: n.PrivateBaseFloorBytes,
			PrivateMemoryMaxBytes: max(n.PrivateMemoryMaxBytes, p.Transition.From.NormalPartition.PrivateMemoryMaxBytes),
			ArraysMemoryMaxBytes:  max(p.Transition.To.ArrayNormalUpperBytes, p.Transition.From.ArrayNormalUpperBytes),
			ForceUpperBytes:       n.ForceUpperBytes, CounterGapBytes: n.CounterGapBytes, PrivateCgroupDevice: p.Resource.CgroupDevice,
			PrivateCgroupInode: p.Resource.CgroupInode + 10, ArraysCgroupDevice: p.Resource.CgroupDevice, ArraysCgroupInode: p.Resource.CgroupInode + 11,
			MappingGeneration: 1, SourceSHA256: n.SourceSHA256, SplitIntentSHA256: n.SplitIntentSHA256, SplitCompletionSHA256: n.SplitCompletionSHA256}}
	require.NoError(t, p.MatchNormalQuota(v, fact))
	return fact
}

func cacheMetadataSeedModel(t *testing.T, api *ownerAPI, m journal.Model) {
	t.Helper()
	require.NoError(t, m.Validate())
	raw, err := json.Marshal(m)
	require.NoError(t, err)
	var compressed bytes.Buffer
	w := zlib.NewWriter(&compressed)
	_, err = w.Write(raw)
	require.NoError(t, err)
	require.NoError(t, w.Close())
	hash := sha256.Sum256(raw)
	wrapped, err := json.Marshal(struct {
		Version     uint32 `json:"version"`
		Encoding    string `json:"encoding"`
		Incarnation string `json:"incarnation"`
		SHA256      string `json:"sha256"`
		Data        []byte `json:"data"`
	}{1, "zlib-v1", m.Incarnation, hex.EncodeToString(hash[:]), compressed.Bytes()})
	require.NoError(t, err)
	api.mu.Lock()
	defer api.mu.Unlock()
	api.vm.Annotations[control.JournalAnnotation] = string(wrapped)
	api.vmVersion++
	api.vm.ResourceVersion = fmt.Sprintf("vm-rv-%d", api.vmVersion)
}
