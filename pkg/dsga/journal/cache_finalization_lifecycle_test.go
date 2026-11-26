package journal

import (
	"encoding/json"
	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
	"github.com/neondatabase/autoscaling/pkg/dsga/budget"
	"github.com/neondatabase/autoscaling/pkg/dsga/resourceguard"
	"github.com/stretchr/testify/require"
	"os"
	"strings"
	"testing"
)

// 外部PG/Root/Host来源为协议模型；实际Model、原步骤摘要、严格Codec和永久
// 持有/历史退休是真实实现。不得将此测试当平台资格或物理释放证明。
func cachePermanentPlan(t *testing.T, m Model, kind control.Kind) budget.AllocationPlan {
	r := testRequest(m, 1, kind)
	r.TargetBuffers = 1024
	from := uint32(512)
	if kind == control.Shrink {
		from = 2048
	}
	limits := resourceguard.Limits{MemoryMaxBytes: 512 << 20, OutsideUpperBytes: 32 << 20, HugePools: []resourceguard.HugePool{{PageSizeKB: 2048, Pages: 0}}}
	parent := budget.QualifiedTarget{VMMemoryBytes: r.TargetVMMemoryBytes, GuestUsableMemoryBytes: 768 << 20, Limits: limits, SystemOutsidePGBytes: 24 << 20, TransitionBytes: 4 << 20, SafetyBytes: 4 << 20}
	makeTarget := func(id string, buffers uint32, a, cache control.Uint64) budget.QualifiedAllocation {
		c := limits
		c.MemoryMaxBytes = 272 << 20
		return budget.QualifiedAllocation{ID: id, VMMemoryBytes: r.TargetVMMemoryBytes, Buffers: buffers, LFCLimitBytes: cache, ArrayNormalUpperBytes: a, NoncachePrivateUpperBytes: 192 << 20, CacheNormalUpperBytes: cache, BackingProfileSHA256: strings.Repeat("d", 64), Limits: c}
	}
	base := budget.QualificationSource{Claim: budget.ObjectRef{Name: "base", UID: "original-base-uid"}, SHA256: strings.Repeat("c", 64)}
	source := budget.QualificationSource{Claim: budget.ObjectRef{Name: "allocation", UID: "original-allocation-uid"}, SHA256: strings.Repeat("e", 64)}
	tr := budget.ExactAllocationTransition{Source: source, Base: base, From: makeTarget("from", from, 48<<20, 32<<20), To: makeTarget("to", 1024, 32<<20, 48<<20), Parent: parent, PeakLimits: limits}
	p := budget.AllocationPlan{ProtocolVersion: 1, Scope: "retained_parent_normal", Request: r, Resource: *m.ResourceIdentity, Transition: tr, LFCMaximumBytes: 64 << 20, LFCGranuleBytes: 1 << 20, HoldCompleteParent: true}
	require.NoError(t, p.Validate())
	return p
}
func cachePermanentResponse(t *testing.T, q control.LFCAllocationRequest) control.LFCAllocationResponse {
	hash, e := q.ContextSHA256()
	require.NoError(t, e)
	f := control.LFCAllocationResponse{ProtocolVersion: 1, Disposition: "applied", Phase: "applied", ContextFormat: "postgres_jsonb_out_ascii_v1", Original: &q, Requested: &q, OriginalContextSHA256: &hash, RequestedContextSHA256: &hash, Observed: control.LFCAllocationObservation{PGBootID: q.Key.Instance.PGBootID, CapacityGeneration: q.ExpectedCapacityGeneration, IssuerFloorEpoch: q.Key.IssuerEpoch, LFCGeneration: q.ExpectedLFCGeneration + 1, LFCSequence: q.ExpectedLFCSequence + 1, SharedLimitBytes: q.ToLimitBytes, MaxBytes: 64 << 20, ChunkBytes: 1 << 20, Controlled: true, OriginalCurrent: true, DescriptorTrackingComplete: true, SynchronousTrackingComplete: true}}
	require.NoError(t, f.ValidateRequest(q))
	return f
}
func TestAllocationFinalizationPreservesFrozenPlanAcrossPermanentLifecycle(t *testing.T) {
	for _, kind := range []control.Kind{control.Grow, control.Shrink} {
		t.Run(string(kind), func(t *testing.T) {
			m := heldBoundModel(t, testModel(t))
			p := cachePermanentPlan(t, m, kind)
			var e error
			var disposition Disposition
			m, disposition, e = m.BeginAllocation(m.Owner, p, 0)
			require.NoError(t, e)
			require.Equal(t, Accepted, disposition)
			for _, original := range m.Active.Steps {
				step := m.Active.Steps[int(original.Ordinal)-1]
				cmd, target := testCommand, "fixture-domain"
				var data []byte
				switch step.Action {
				case RepartitionLFCBefore, RepartitionLFCAfter:
					request, e := m.Active.LFCCommand(step)
					require.NoError(t, e)
					cmd, e = json.Marshal(request)
					require.NoError(t, e)
					audit := CacheAllocationAudit{ProtocolVersion: 1, Response: cachePermanentResponse(t, request), NormalIdentity: p.Resource, NormalLimits: p.Transition.PeakLimits, RootStateSHA256: strings.Repeat("f", 64)}
					data, e = json.Marshal(audit)
					require.NoError(t, e)
				case ResizePG:
					cmd, e = json.Marshal(p.Request)
					require.NoError(t, e)
					raw, e := os.ReadFile("../../api/dsga/testdata/response-v1.json")
					require.NoError(t, e)
					var response control.ControlResponse
					require.NoError(t, json.Unmarshal(raw, &response))
					snapshot := heldCommand(t, p.Request).Finalized.Shared.Observed
					response.Observed = snapshot
					response.Receipt.Key = p.Request.Key
					response.Receipt.Disposition = control.ReceiptReplayed
					response.Receipt.HasResult = true
					response.Receipt.Result = &snapshot
					require.NoError(t, response.ValidateResize(p.Request, p.Request.Key.Instance))
					fence := control.FenceResponse{ProtocolVersion: 1, RequestedInstance: p.Request.Key.Instance, RequestedEpoch: p.Request.Key.IssuerEpoch, Disposition: control.Fenced, Observed: snapshot}
					data, e = json.Marshal(struct {
						ProtocolVersion uint32                  `json:"protocol_version"`
						Fence           control.FenceResponse   `json:"issuer_fence"`
						Response        control.ControlResponse `json:"response"`
					}{1, fence, response})
					require.NoError(t, e)
				case FinalizeBudget:
					c, e := heldCommand(t, p.Request).WithAllocationPlan(p)
					require.NoError(t, e)
					cmd, e = json.Marshal(c)
					require.NoError(t, e)
					data, e = json.Marshal(c.Finalized)
					require.NoError(t, e)
					target = p.Request.Key.Instance.ComputeInstanceID
				}
				m, e = m.Start(m.Owner, p.Request.Key, step.Action, target, cmd)
				require.NoError(t, e, "start %s", step.Action)
				obs := observation(m, m.Active.Steps[int(step.Ordinal)-1], Completed)
				if data != nil {
					obs.Data = data
				}
				m, e = m.Record(m.Owner, p.Request.Key, obs)
				require.NoError(t, e, "record %s", step.Action)
			}
			m, e = m.Finish(m.Owner, p.Request.Key)
			require.NoError(t, e)
			require.NoError(t, m.Validate())
			require.NotNil(t, m.BudgetHeld)
			var c budget.FinalizationCommand
			require.NoError(t, json.Unmarshal(m.BudgetHeld.Finalization.Command, &c))
			require.EqualValues(t, 2, c.ProtocolVersion)
			require.Equal(t, p, *c.AllocationPlan)
			require.EqualValues(t, len(m.History[0].Operation.actions())-1, m.BudgetHeld.Finalization.Ordinal)
			// 退休可淘汰历史，永久同原command/Plan仍单独验证；Owner接管不补造Plan。
			m.History = []Record{}
			require.NoError(t, m.Validate())
			_, raw, e := encode(m, MaxEncodedBytes)
			require.NoError(t, e)
			decoded, e := decode(raw, m.VMUID, m.Incarnation)
			require.NoError(t, e)
			require.NoError(t, decoded.Validate())
			decoded, e = decoded.Takeover(decoded.Owner, "cache-original-successor")
			require.NoError(t, e)
			require.NoError(t, decoded.Validate())
			source, e := decoded.currentRetainedSource()
			require.NoError(t, e)
			require.NoError(t, source.Validate())
			saved, e := source.finalizationCommand()
			require.NoError(t, e)
			require.Equal(t, p, *saved.AllocationPlan)
			copy := decoded.Clone()
			var altered budget.FinalizationCommand
			require.NoError(t, json.Unmarshal(copy.BudgetHeld.Finalization.Command, &altered))
			altered.AllocationPlan.Transition.To.ID = "foreign-vector"
			copy.BudgetHeld.Finalization.Command, e = json.Marshal(altered)
			require.NoError(t, e)
			require.Error(t, copy.Validate(), "原Step摘要与同Plan不能被永久头独立改写")
		})
	}
}
func TestAllocationFinalizationLegacyCannotCarryNullPlan(t *testing.T) {
	m := heldBoundModel(t, testModel(t))
	p := cachePermanentPlan(t, m, control.Grow)
	c := heldCommand(t, p.Request)
	raw, e := json.Marshal(c)
	require.NoError(t, e)
	require.NotContains(t, string(raw), "allocation_plan")
	var object map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(raw, &object))
	object["allocation_plan"] = json.RawMessage("null")
	raw, e = json.Marshal(object)
	require.NoError(t, e)
	require.Error(t, json.Unmarshal(raw, &c))
}
