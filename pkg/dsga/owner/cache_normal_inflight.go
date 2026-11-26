package owner

import (
	"encoding/json"
	"fmt"
	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
	"github.com/neondatabase/autoscaling/pkg/dsga/budget"
	"github.com/neondatabase/autoscaling/pkg/dsga/journal"
	"github.com/neondatabase/autoscaling/pkg/dsga/resourceguard"
	"github.com/neondatabase/autoscaling/pkg/dsga/vmguard"
	"reflect"
)

// Retained Plan1 keeps its original seven core actions; the two actual native
// LFC WAL entries remain mandatory before/after the live PG task. Filtering only
// selects typed proof fields after full Model.Validate, never discards unknowns.
func cacheRetainedPGCoreSteps(op *journal.Operation) ([]*journal.Step, error) {
	var steps []*journal.Step
	if op == nil {
		return nil, fmt.Errorf("no original PG operation")
	}
	before, after := false, false
	for i := range op.Steps {
		s := &op.Steps[i]
		if s.Action == journal.RepartitionLFCBefore {
			if op.AllocationPlan == nil || op.AllocationPlan.ProtocolVersion != 1 || before || s.Phase != journal.Settled || s.Observation == nil || s.Observation.Result != journal.Completed {
				return nil, fmt.Errorf("live PG lost original completed LFC closure")
			}
			before = true
			continue
		}
		if s.Action == journal.RepartitionLFCAfter {
			if op.AllocationPlan == nil || op.AllocationPlan.ProtocolVersion != 1 || after || s.Phase != journal.Planned {
				return nil, fmt.Errorf("live PG crossed original successor LFC")
			}
			after = true
			continue
		}
		steps = append(steps, s)
	}
	if op.AllocationPlan != nil && (!before || !after || op.AllocationPlan.Validate() != nil) {
		return nil, fmt.Errorf("retained live PG cache plan incomplete")
	}
	return steps, nil
}

// An original, completed PAN peak is its own typed predecessor. It is not a
// fabricated GuestReady audit or a final target settlement. GuestReady remains
// planned until the actual native operations and exact Root settle complete.
type cachePGInflightPeak struct {
	plan     budget.AllocationPlan
	envelope resourceguard.NormalQuotaEnvelope
	evidence resourceguard.NormalQuotaEvidence
}

func cachePANInflightGrowBoundary(s *journal.Snapshot, actor journal.Owner, instance control.Instance) (*pgInflightGrowProof, error) {
	fail := func() (*pgInflightGrowProof, error) {
		return nil, fmt.Errorf("live cache PG lost complete original paid PAN peak")
	}
	m := s.State()
	op := m.Active
	if op == nil || op.AllocationPlan == nil || op.AllocationPlan.ProtocolVersion != 2 || op.AllocationPlan.Validate() != nil || op.Request.Kind != control.Grow || op.Request.Key.Instance != instance || op.Origin != actor || m.Owner != actor || op.AbortRequested || op.Cleanup != nil || m.ServiceClosure != nil {
		return fail()
	}
	p := &pgInflightGrowProof{}
	var peak, before *journal.Step
	found := false
	for i := range op.Steps {
		step := &op.Steps[i]
		if step.Action == journal.ResizePG {
			if found || (step.Phase != journal.Unconfirmed && step.Phase != journal.Settled) || step.DispatchedBy == nil || *step.DispatchedBy != actor {
				return fail()
			}
			found = true
			p.pgStep = step
		} else if !found {
			if step.Phase != journal.Settled || step.Observation == nil || step.Observation.Result != journal.Completed || step.DispatchedBy == nil || *step.DispatchedBy != actor {
				return fail()
			}
		} else if step.Phase != journal.Planned || len(step.Command) != 0 || step.Observation != nil || step.DispatchedBy != nil {
			return fail()
		}
		switch step.Action {
		case journal.PrepareBudget:
			p.preparedStep = step
		case journal.ReserveHost:
			p.hostStep = step
		case journal.ResizeVM:
			p.vmStep = step
		case journal.ReserveCacheNormal:
			peak = step
		case journal.RepartitionLFCBefore:
			before = step
		}
	}
	if !found || p.preparedStep == nil || p.hostStep == nil || p.vmStep == nil || peak == nil || before == nil || p.preparedStep.TargetID != instance.ComputeInstanceID || p.vmStep.TargetID == "" {
		return fail()
	}
	request, e := control.DecodeRequest(p.pgStep.Command)
	if e != nil || request != op.Request || p.pgStep.TargetID != instance.ComputeInstanceID {
		return fail()
	}
	if p.pgStep.Phase == journal.Settled {
		var audit struct {
			ProtocolVersion uint32                  `json:"protocol_version"`
			Fence           control.FenceResponse   `json:"issuer_fence"`
			Response        control.ControlResponse `json:"response"`
		}
		if p.pgStep.Observation == nil || p.pgStep.Observation.Result != journal.Completed || control.UnmarshalObject(p.pgStep.Observation.Data, &audit) != nil || audit.ProtocolVersion != 1 || audit.Response.ValidateResize(op.Request, instance) != nil || audit.Response.Receipt.Result == nil || audit.Response.Receipt.Result.Operation == nil || audit.Response.Receipt.Result.Operation.Phase != control.Committed {
			return fail()
		}
	}
	if json.Unmarshal(p.preparedStep.Observation.Data, &p.prepared) != nil || p.prepared.MatchAllocationPlan(*op.AllocationPlan) != nil || p.prepared.OutsideClaim == nil || json.Unmarshal(p.preparedStep.Command, &p.prepareCommand) != nil || p.prepareCommand.Validate() != nil {
		return fail()
	}
	unpublished := p.prepared
	unpublished.OutsideClaim = nil
	if !reflect.DeepEqual(unpublished, p.prepareCommand.Prepared) || p.prepareCommand.OutsideName != p.prepared.OutsideClaim.Name {
		return fail()
	}
	if json.Unmarshal(p.hostStep.Observation.Data, &p.host) != nil || p.host.ValidateFor(p.prepared, m.Incarnation) != nil || p.hostStep.TargetID != p.host.SourceID || json.Unmarshal(p.vmStep.Observation.Data, &p.vm) != nil || p.vm.Runner == nil || p.vm.Host != p.host {
		return fail()
	}
	var hc struct {
		ProtocolVersion uint32           `json:"protocol_version"`
		Request         control.Request  `json:"request"`
		Claim           budget.ObjectRef `json:"claim"`
		PreparedSHA256  string           `json:"prepared_sha256"`
		HostSHA256      string           `json:"host_sha256"`
	}
	if control.UnmarshalObject(p.hostStep.Command, &hc) != nil || hc.ProtocolVersion != 1 || hc.Request != op.Request || hc.Claim != p.vm.HostClaim || hc.PreparedSHA256 != vmguard.SourceDigest(p.preparedStep.Observation.Data) || hc.HostSHA256 != vmguard.SourceDigest(p.hostStep.Observation.Data) {
		return fail()
	}
	var command vmguard.Command
	if json.Unmarshal(p.vmStep.Command, &command) != nil || command.Validate() != nil || command.Request != op.Request || command.BeforeBytes != p.prepared.VMBeforeMemoryBytes || command.PreparedSHA256 != hc.PreparedSHA256 || command.HostClaim != hc.Claim || command.HostSHA256 != hc.HostSHA256 || command.GuestSHA256 != "" || command.BindingClaim != p.vm.Runner.BirthClaim || p.vmStep.CommandSHA256 != p.vm.Runner.JournalSHA256 || command.Identity.RunnerPodUID != p.host.RunnerPodUID || command.Identity.NodeUID != p.host.NodeUID || p.vmStep.TargetID != command.Identity.RunnerPodUID {
		return fail()
	}
	envelope, e := op.NormalCacheCommand(*peak)
	if e != nil {
		return fail()
	}
	var evidence resourceguard.NormalQuotaEvidence
	if json.Unmarshal(peak.Observation.Data, &evidence) != nil || op.AllocationPlan.MatchNormalQuota(envelope, evidence) != nil {
		return fail()
	}
	p.cachePeak = &cachePGInflightPeak{plan: op.AllocationPlan.Clone(), envelope: envelope, evidence: evidence}
	return p, nil
}

func (p *cachePGInflightPeak) matchesRoot(proof *pgInflightGrowProof, view resourceguard.View, process resourceguard.ProcessIdentity, epoch control.Uint64) bool {
	c := p.envelope.Command
	origin := p.plan.NormalOrigin.Before
	return p.plan.MatchNormalQuota(p.envelope, p.evidence) == nil && view.Identity == proof.prepared.Identity && view.Birth != nil && process == *view.Birth && process == origin.Birth && reflect.DeepEqual(view.Bootstrap, origin.Bootstrap) &&
		view.IssuerFloorEpoch == epoch && view.Applied && view.Held != nil && view.Original != nil && reflect.DeepEqual(*view.Held, c) && reflect.DeepEqual(*view.Original, c) && (view.Cancelled == nil || view.Cancelled.Revision < c.Revision) && view.Actual.ValidateFor(c) == nil && view.Actual.GuestMemTotalBytes >= proof.prepared.GuestUsableMemoryBytes
}

func pgInflightTargetMatches(p *pgInflightGrowProof, target budget.QualifiedTarget) bool {
	if p.cachePeak == nil {
		return reflect.DeepEqual(target.Limits, p.prepared.Limits)
	}
	return reflect.DeepEqual(target, p.cachePeak.plan.Transition.Parent) && p.prepared.MatchAllocationPlan(p.cachePeak.plan) == nil
}
