package admissionexec

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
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

// 复用原精确 normal-v3 夹具与公开 Model API，不将这些模型值当 Linux 资格。
// Host/VM 原占位体只用于采证单元；生产还必须通过未替换的真实 readers。
func abortBeforePGFixture(t *testing.T) (journal.Model, journal.Plan2AbortBeforePGFacts) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "owner", "testdata", "cache-pan-normal-v3", "settle_cache_normal.json"))
	require.NoError(t, err)
	var m journal.Model
	require.NoError(t, json.Unmarshal(raw, &m))
	require.NoError(t, m.Validate())
	p := *m.Active.AllocationPlan
	original := m.Clone().Active.Steps
	for i, s := range m.Active.Steps {
		m.Active.Steps[i] = journal.Step{Ordinal: s.Ordinal, Action: s.Action, Phase: journal.Planned}
	}
	m.Active.AbortRequested = false
	require.NoError(t, m.Validate())
	snapshot := p.NormalOrigin.Fence.Observed
	var arrays control.Uint64
	for _, a := range snapshot.Arrays {
		arrays += a.CommittedUpperBytes
	}
	main := p.NormalOrigin.Provider.Cost.NormalMainAndArraysUpperBytes - arrays
	shared := control.SharedCostResponse{ProtocolVersion: 1, Observed: snapshot, StartupMainUpperBytes: main,
		StartupArraysUpperBytes:        snapshot.StartupSharedUpperBytes - main,
		CurrentMainAndArraysUpperBytes: p.NormalOrigin.Provider.Cost.NormalMainAndArraysUpperBytes}
	upper, err := budget.GrowSharedUpper(shared, p.Request.TargetBuffers)
	require.NoError(t, err)
	system, transition, safety := p.Transition.Parent.Bounds(p.Transition.Base)
	planSHA, err := p.SHA256()
	require.NoError(t, err)
	fence := p.NormalOrigin.Fence
	prepared := budget.Prepared{ProtocolVersion: 1, NormalQuotaProtocolVersion: 3, NormalQuotaFence: &fence,
		Request: p.Request, Identity: p.Resource, RunnerPodName: "runner", VMBeforeMemoryBytes: p.Transition.Parent.VMMemoryBytes,
		GuestUsableMemoryBytes: p.Transition.Parent.GuestUsableMemoryBytes, Shared: shared, TargetSharedUpperBytes: upper,
		Limits: p.Transition.To.Limits, SystemOutsidePG: system, Transition: transition, Safety: safety,
		CacheAllocation: &budget.PreparedCacheAllocation{ProtocolVersion: 3, AllocationPlanSHA256: planSHA, PeakLimits: p.Transition.PeakLimits}}
	rootSHA, err := budget.RootDigest(p.NormalOrigin.Before)
	require.NoError(t, err)
	prepareCommand := budget.PrepareCommand{ProtocolVersion: 1, Qualification: p.Transition.Base, Prepared: prepared, RootSHA256: rootSHA}
	prepareCommand.OutsideName, err = prepareCommand.CanonicalOutsideName()
	require.NoError(t, err)
	prepared.OutsideClaim = &budget.ObjectRef{Name: prepareCommand.OutsideName, UID: "original-paid-outside-uid"}
	var peak resourceguard.NormalQuotaEvidence
	var lfc journal.CacheAllocationAudit
	for i, saved := range original {
		if saved.Action == journal.ResizePG {
			break
		}
		command, data := saved.Command, saved.Observation.Data
		if saved.Action == journal.PrepareBudget {
			command, err = json.Marshal(prepareCommand)
			require.NoError(t, err)
			data, err = json.Marshal(prepared)
			require.NoError(t, err)
		}
		m, err = m.Start(m.Owner, p.Request.Key, saved.Action, saved.TargetID, command)
		require.NoError(t, err)
		s := m.Active.Steps[i]
		m, err = m.Record(m.Owner, p.Request.Key, journal.Observation{Key: p.Request.Key, RequestSHA256: m.Active.RequestSHA256,
			CommandSHA256: s.CommandSHA256, Ordinal: s.Ordinal, Action: s.Action, Result: journal.Completed, SourceID: s.TargetID, Data: data})
		require.NoError(t, err)
		if saved.Action == journal.ReserveCacheNormal {
			require.NoError(t, json.Unmarshal(data, &peak))
		}
		if saved.Action == journal.RepartitionLFCBefore {
			require.NoError(t, json.Unmarshal(data, &lfc))
		}
	}
	m, err = m.RequestAbort(m.Owner, p.Request.Key)
	require.NoError(t, err)
	c, process := peak.Command, p.NormalOrigin.Before.Birth
	view := resourceguard.View{ProtocolVersion: 1, NormalQuotaProtocolVersion: 3, ArrayAuthorityProtocolVersion: 1,
		Identity: p.Resource, IssuerFloorEpoch: m.Owner.Epoch, Bootstrap: p.NormalOrigin.Before.Bootstrap, BootstrapApplied: true,
		Original: &c, Held: &c, Applied: true, Birth: &process, Actual: peak.Actual}
	idle := resourceguard.MigrationIdleReadback{ProtocolVersion: 1, Scope: "original-root-migration-idle-observation-v1", Idle: true,
		Identity: p.Resource, IssuerFloorEpoch: m.Owner.Epoch, BudgetCommitmentID: p.Request.BudgetCommitmentID, ResourceRevision: c.Revision,
		Birth: process, NormalQuotaProtocolVersion: 3, RootRecordSHA256: strings.Repeat("4", 64), QuotaJournalSHA256: strings.Repeat("5", 64),
		ArrayRegistrySHA256: strings.Repeat("6", 64), NativePolicySHA256: strings.Repeat("7", 64), ResourceSourceSHA256: strings.Repeat("8", 64),
		PGBootID: p.Request.Key.Instance.PGBootID, ArrayMappingGeneration: peak.CacheQuota.MappingGeneration, Limits: p.Transition.PeakLimits, Actual: peak.Actual}
	raw, err = json.Marshal(idle)
	require.NoError(t, err)
	sum := sha256.Sum256(raw)
	idle.RootJournalSHA256 = hex.EncodeToString(sum[:])
	require.NoError(t, idle.Validate())
	facts := journal.Plan2AbortBeforePGFacts{RootBefore: idle, RootAfter: idle, RootView: view, Process: process,
		Peak: peak, Fence: p.NormalOrigin.Fence, Provider: p.NormalOrigin.Provider, LFC: lfc.Response}
	_, err = m.ObservePlan2AbortBeforePG(m.Owner, facts)
	require.NoError(t, err)
	return m, facts
}

type abortBeforePGReads struct {
	m       journal.Model
	f       journal.Plan2AbortBeforePGFacts
	calls   []string
	pending string
	failAt  string
	err     error
	idles   int
}

func (r *abortBeforePGReads) read(name string) error {
	r.calls = append(r.calls, name)
	if name == r.failAt {
		return r.err
	}
	return nil
}

type abortRootPeer struct{ *abortBeforePGReads }
type abortNativePeer struct{ *abortBeforePGReads }

func (r abortRootPeer) Binding() (resourceguard.Identity, control.Uint64) {
	return *r.m.ResourceIdentity, r.m.Owner.Epoch
}
func (r abortNativePeer) Binding() (control.Instance, control.Uint64) {
	return *r.m.PGInstance, r.m.Owner.Epoch
}
func (r abortRootPeer) Pending() *resourceguard.Command {
	if r.pending == "root" {
		return &resourceguard.Command{}
	}
	return nil
}
func (r abortRootPeer) NormalQuotaPending() *resourceguard.NormalQuotaEnvelope {
	if r.pending == "normal" {
		return &resourceguard.NormalQuotaEnvelope{}
	}
	return nil
}
func (r abortRootPeer) ArrayAuthorityPending() *resourceguard.ArrayAuthorityCommand {
	if r.pending == "array" {
		return &resourceguard.ArrayAuthorityCommand{}
	}
	return nil
}
func (r abortRootPeer) PendingHeldRepair() *resourceguard.HeldRepairRequest {
	if r.pending == "repair" {
		return &resourceguard.HeldRepairRequest{}
	}
	return nil
}
func (r abortNativePeer) Pending() *control.Request {
	if r.pending == "pg" {
		return &control.Request{}
	}
	return nil
}
func (r abortNativePeer) PendingLFCAllocation() *control.LFCAllocationRequest {
	if r.pending == "lfc" {
		return &control.LFCAllocationRequest{}
	}
	return nil
}
func (r abortRootPeer) ObserveMigrationIdle(context.Context) (resourceguard.MigrationIdleReadback, error) {
	name, out := "root-before", r.f.RootBefore
	if r.idles > 0 {
		name, out = "root-after", r.f.RootAfter
	}
	r.idles++
	return out, r.read(name)
}
func (r abortRootPeer) ObserveNormalQuota(_ context.Context, v resourceguard.NormalQuotaEnvelope) (resourceguard.NormalQuotaEvidence, error) {
	if r.f.Peak.ValidateFor(v) != nil {
		return resourceguard.NormalQuotaEvidence{}, errors.New("changed original peak request")
	}
	return r.f.Peak, r.read("peak-status")
}
func (r abortRootPeer) InspectState(context.Context) (resourceguard.View, error) {
	return r.f.RootView, r.read("root-state")
}
func (r abortRootPeer) InspectProcess(context.Context) (resourceguard.ProcessIdentity, error) {
	return r.f.Process, r.read("process")
}
func (r abortNativePeer) Fence(_ context.Context, q control.FenceRequest) (control.FenceResponse, error) {
	if q.Instance != *r.m.PGInstance || q.IssuerEpoch != r.m.Owner.Epoch {
		return control.FenceResponse{}, errors.New("changed original fence")
	}
	return r.f.Fence, r.read("fence")
}
func (r abortNativePeer) ProviderCost(context.Context) (control.ProviderCostResponse, error) {
	return r.f.Provider, r.read("provider")
}
func (r abortNativePeer) LFCAllocationStatus(_ context.Context, q control.LFCAllocationRequest) (control.LFCAllocationResponse, error) {
	if !r.f.LFC.SynchronousExitFor(q) {
		return control.LFCAllocationResponse{}, errors.New("changed original stopped LFC")
	}
	return r.f.LFC, r.read("lfc-status")
}

func TestAbortBeforePGProductionReaderOrderPreservesOriginalState(t *testing.T) {
	m, facts := abortBeforePGFixture(t)
	before := m.Clone()
	reads := &abortBeforePGReads{m: m, f: facts}
	o, err := collectAbortBeforePG(context.Background(), m, m.Owner, abortRootPeer{reads}, abortNativePeer{reads})
	require.NoError(t, err)
	require.NoError(t, o.ValidateFor(m, m.Owner))
	require.Equal(t, []string{"root-before", "peak-status", "root-state", "process", "fence", "provider", "lfc-status", "root-after"}, reads.calls)
	require.Equal(t, before, m)
	require.Nil(t, m.Active.Cleanup)
	require.Nil(t, m.CapacityHeld)
	require.False(t, o.OperationCompleted || o.NormalReleasePermit || o.VMShrinkPermit || o.HostReleasePermit || o.AdmissionOpenPermit)
}

func TestAbortBeforePGUnknownReadersStopBeforeAnyNewRead(t *testing.T) {
	for _, pending := range []string{"root", "normal", "array", "repair", "pg", "lfc"} {
		t.Run(pending, func(t *testing.T) {
			m, f := abortBeforePGFixture(t)
			reads := &abortBeforePGReads{m: m, f: f, pending: pending}
			o, err := collectAbortBeforePG(context.Background(), m, m.Owner, abortRootPeer{reads}, abortNativePeer{reads})
			require.ErrorIs(t, err, resourceguard.ErrUnknown)
			require.Empty(t, reads.calls)
			require.Equal(t, journal.Plan2AbortBeforePGObservation{}, o)
		})
	}
}

func TestAbortBeforePGReaderFailureNeverBecomesPartialEvidence(t *testing.T) {
	order := []string{"root-before", "peak-status", "root-state", "process", "fence", "provider", "lfc-status", "root-after"}
	for index, step := range order {
		t.Run(step, func(t *testing.T) {
			m, f := abortBeforePGFixture(t)
			cause := errors.New("original reader failure")
			reads := &abortBeforePGReads{m: m, f: f, failAt: step, err: cause}
			o, err := collectAbortBeforePG(context.Background(), m, m.Owner, abortRootPeer{reads}, abortNativePeer{reads})
			require.ErrorIs(t, err, cause)
			require.Equal(t, order[:index+1], reads.calls)
			require.Equal(t, journal.Plan2AbortBeforePGObservation{}, o)
			require.Nil(t, m.Active.Cleanup)
		})
	}
}

func TestAbortBeforePGRejectsOriginalBoundaryChangesBeforeReads(t *testing.T) {
	for _, change := range []string{"not-aborted", "other-owner", "pg-dispatched", "cancelled-context"} {
		t.Run(change, func(t *testing.T) {
			m, f := abortBeforePGFixture(t)
			actor := m.Owner
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			switch change {
			case "not-aborted":
				m.Active.AbortRequested = false
			case "other-owner":
				actor.HolderID = "different-holder"
			case "pg-dispatched":
				for i := range m.Active.Steps {
					if m.Active.Steps[i].Action == journal.ResizePG {
						m.Active.Steps[i].Phase = journal.Unconfirmed
					}
				}
			case "cancelled-context":
				cancel()
			}
			reads := &abortBeforePGReads{m: m, f: f}
			_, err := collectAbortBeforePG(ctx, m, actor, abortRootPeer{reads}, abortNativePeer{reads})
			require.Error(t, err)
			require.Empty(t, reads.calls)
		})
	}
}

func abortBeforePGCapacityFixture(t *testing.T, o journal.Plan2AbortBeforePGObservation) budget.ReconciledCapacity {
	t.Helper()
	_, _, seed := recoveryDomain(t)
	p := o.Prepared
	rootSHA, err := budget.RootDigest(o.RetainedRootAggregate)
	require.NoError(t, err)
	native := seed.VM
	native.Request, native.BeforeBytes, native.PreparedSHA256 = p.Request, p.VMBeforeMemoryBytes, o.PreparedSHA256
	native.Cancelled, native.GuestSHA256 = false, ""
	c := budget.ReconciledCapacity{ProtocolVersion: 1, Request: p.Request, IssuerEpoch: o.Owner.Epoch,
		RunnerPodName: p.RunnerPodName, RunnerRestartCount: p.RunnerRestartCount, VMBeforeMemoryBytes: p.VMBeforeMemoryBytes,
		VMMemoryBytes: p.Request.TargetVMMemoryBytes, GuestUsableMemoryBytes: p.GuestUsableMemoryBytes,
		CapacityGeneration: p.Shared.Observed.CapacityGeneration, Buffers: p.Shared.Observed.HighBuffers, MaximumBuffers: p.Shared.Observed.MaximumBuffers,
		StartupMainUpperBytes: p.Shared.StartupMainUpperBytes, StartupArraysUpperBytes: p.Shared.StartupArraysUpperBytes,
		RetainedSharedUpperBytes: p.Shared.CurrentMainAndArraysUpperBytes, PGOperation: p.Shared.Observed.Operation,
		PGAggregate: o.RetainedRootAggregate.Bound, RootSHA256: rootSHA, OutsideClaim: *p.OutsideClaim, OutsideRequest: p.Request,
		ResidualProfileID: seed.ResidualProfileID, SystemOutsidePG: p.SystemOutsidePG, Transition: p.Transition, Safety: p.Safety,
		HostClaim: native.HostClaim, HostReservationID: seed.HostReservationID, VM: native}
	require.NoError(t, c.Validate())
	return c
}

func TestAbortBeforePGActualCapacityMustMatchTheOriginalObservation(t *testing.T) {
	m, f := abortBeforePGFixture(t)
	o, err := m.ObservePlan2AbortBeforePG(m.Owner, f)
	require.NoError(t, err)
	c := abortBeforePGCapacityFixture(t, o)
	require.NoError(t, bindAbortBeforePGCapacity(o, o.Prepared, c))
	mutations := map[string]func(*budget.ReconciledCapacity){
		"target-is-not-actual":   func(c *budget.ReconciledCapacity) { c.Buffers = c.Request.TargetBuffers },
		"other-root":             func(c *budget.ReconciledCapacity) { c.RootSHA256 = strings.Repeat("a", 64) },
		"other-root-source":      func(c *budget.ReconciledCapacity) { c.PGAggregate.SourceID = "other-root-source" },
		"other-paid-preparation": func(c *budget.ReconciledCapacity) { c.VM.PreparedSHA256 = strings.Repeat("b", 64) },
		"other-observer-epoch":   func(c *budget.ReconciledCapacity) { c.IssuerEpoch++ },
	}
	for name, mutate := range mutations {
		t.Run(name, func(t *testing.T) {
			changed := c
			mutate(&changed)
			require.NoError(t, changed.Validate(), "the independent DTO remains structurally valid")
			require.Error(t, bindAbortBeforePGCapacity(o, o.Prepared, changed))
		})
	}
	p := o.Prepared
	p.RunnerPodName = "different-original-runner"
	require.Error(t, bindAbortBeforePGCapacity(o, p, c))
}

func TestAbortBeforePGProductionPreflightDoesNotOpenTheMissingRootCancelGate(t *testing.T) {
	m, f := abortBeforePGFixture(t)
	o, err := m.ObservePlan2AbortBeforePG(m.Owner, f)
	require.NoError(t, err)
	c := abortBeforePGCapacityFixture(t, o)
	require.NoError(t, bindAbortBeforePGCapacity(o, o.Prepared, c))
	command := budget.ReconciledAbortCommand{ProtocolVersion: 1, Capacity: c, PreparedSHA256: o.PreparedSHA256}
	_, err = command.WithAllocationPlan(o.Plan)
	require.Error(t, err, "before-PG observation is not a substitute for Root actual-cancel and its new Cleanup receipt")
	require.Nil(t, m.CapacityHeld)
	require.Nil(t, m.Active.Cleanup)
	_, err = m.Finish(m.Owner, m.Active.Request.Key)
	require.Error(t, err)
}
