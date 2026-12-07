package journal

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"

	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
	"github.com/neondatabase/autoscaling/pkg/dsga/budget"
	"github.com/neondatabase/autoscaling/pkg/dsga/resourceguard"
	"github.com/stretchr/testify/require"
)

// 外部样本仅为协议夹具，不能签发平台资格或物理释放证明。
func plan2AbortRootHash(t *testing.T, r *resourceguard.MigrationIdleReadback) {
	t.Helper()
	r.RootJournalSHA256 = ""
	raw, err := json.Marshal(r)
	require.NoError(t, err)
	sum := sha256.Sum256(raw)
	r.RootJournalSHA256 = hex.EncodeToString(sum[:])
	require.NoError(t, r.Validate())
}

// 与原 prepareexec 一样，写前没有 Outside UID，完成后只追加原引用。
// 原 Prepared.Limits 是目标，独立 CacheAllocation.PeakLimits 支付共存峰值。
func plan2AbortPreparationFixture(t *testing.T, p budget.AllocationPlan) (budget.PrepareCommand, budget.Prepared) {
	t.Helper()
	snapshot := p.NormalOrigin.Fence.Observed
	arrayUpper := control.Uint64(0)
	for _, a := range snapshot.Arrays {
		arrayUpper += a.CommittedUpperBytes
	}
	mainUpper := p.NormalOrigin.Provider.Cost.NormalMainAndArraysUpperBytes - arrayUpper
	shared := control.SharedCostResponse{ProtocolVersion: 1, Observed: snapshot,
		StartupMainUpperBytes: mainUpper, StartupArraysUpperBytes: snapshot.StartupSharedUpperBytes - mainUpper,
		CurrentMainAndArraysUpperBytes: p.NormalOrigin.Provider.Cost.NormalMainAndArraysUpperBytes}
	upper, err := budget.GrowSharedUpper(shared, p.Request.TargetBuffers)
	require.NoError(t, err)
	system, transition, safety := p.Transition.Parent.Bounds(p.Transition.Base)
	hash, err := p.SHA256()
	require.NoError(t, err)
	fence := p.NormalOrigin.Fence
	prepared := budget.Prepared{ProtocolVersion: 1, NormalQuotaProtocolVersion: 3, NormalQuotaFence: &fence,
		Request: p.Request, Identity: p.Resource, RunnerPodName: "runner", VMBeforeMemoryBytes: p.Transition.Parent.VMMemoryBytes,
		GuestUsableMemoryBytes: p.Transition.Parent.GuestUsableMemoryBytes, Shared: shared, TargetSharedUpperBytes: upper,
		Limits: p.Transition.To.Limits, SystemOutsidePG: system, Transition: transition, Safety: safety,
		CacheAllocation: &budget.PreparedCacheAllocation{ProtocolVersion: 3, AllocationPlanSHA256: hash, PeakLimits: p.Transition.PeakLimits}}
	require.NoError(t, prepared.MatchAllocationPlan(p))
	rootHash, err := budget.RootDigest(p.NormalOrigin.Before)
	require.NoError(t, err)
	command := budget.PrepareCommand{ProtocolVersion: 1, Qualification: p.Transition.Base, Prepared: prepared, RootSHA256: rootHash}
	command.OutsideName, err = command.CanonicalOutsideName()
	require.NoError(t, err)
	require.NoError(t, command.Validate())
	completed := prepared
	completed.OutsideClaim = &budget.ObjectRef{Name: command.OutsideName, UID: "original-paid-outside-uid"}
	require.NoError(t, completed.MatchAllocationPlan(p))
	return command, completed
}

func plan2AbortFixture(t *testing.T, abort bool) (Model, Plan2AbortBeforePGFacts) {
	t.Helper()
	m := heldBoundModel(t, testModel(t))
	p := panLifecyclePlan(t, m)
	var err error
	m, _, err = m.BeginAllocation(m.Owner, p, 0)
	require.NoError(t, err)
	var peak resourceguard.NormalQuotaEvidence
	var stopped control.LFCAllocationResponse
	prepareCommand, prepared := plan2AbortPreparationFixture(t, p)
	for _, original := range m.Active.Steps {
		if original.Action == ResizePG {
			break
		}
		step := m.Active.Steps[int(original.Ordinal)-1]
		command, data := testCommand, testCommand
		switch step.Action {
		case PrepareBudget:
			command, err = json.Marshal(prepareCommand)
			require.NoError(t, err)
			data, err = json.Marshal(prepared)
			require.NoError(t, err)
		case ReserveCacheNormal:
			v, e := p.ReserveNormalEnvelope(step.Ordinal)
			require.NoError(t, e)
			peak = panLifecycleFact(t, p, v)
			command, err = json.Marshal(v)
			require.NoError(t, err)
			data, err = json.Marshal(peak)
			require.NoError(t, err)
		case RepartitionLFCBefore:
			q, e := m.Active.LFCCommand(step)
			require.NoError(t, e)
			stopped = cachePermanentResponse(t, q)
			command, err = json.Marshal(q)
			require.NoError(t, err)
			data, err = json.Marshal(CacheAllocationAudit{ProtocolVersion: 1, Response: stopped,
				NormalIdentity: p.Resource, NormalLimits: p.Transition.PeakLimits, RootStateSHA256: strings.Repeat("d", 64)})
			require.NoError(t, err)
		}
		m, err = m.Start(m.Owner, p.Request.Key, step.Action, p.Request.Key.Instance.ComputeInstanceID, command)
		require.NoError(t, err)
		obs := observation(m, m.Active.Steps[int(step.Ordinal)-1], Completed)
		obs.Data = data
		m, err = m.Record(m.Owner, p.Request.Key, obs)
		require.NoError(t, err)
	}
	if abort {
		m, err = m.RequestAbort(m.Owner, p.Request.Key)
		require.NoError(t, err)
	}
	c, process := peak.Command, p.NormalOrigin.Before.Birth
	v := resourceguard.View{ProtocolVersion: 1, NormalQuotaProtocolVersion: 3, ArrayAuthorityProtocolVersion: 1,
		Identity: p.Resource, IssuerFloorEpoch: p.Request.Key.IssuerEpoch, Bootstrap: p.NormalOrigin.Before.Bootstrap,
		BootstrapApplied: true, Original: &c, Held: &c, Applied: true, Birth: &process, Actual: peak.Actual}
	r := resourceguard.MigrationIdleReadback{ProtocolVersion: 1, Scope: "original-root-migration-idle-observation-v1",
		Idle: true, Identity: p.Resource, IssuerFloorEpoch: p.Request.Key.IssuerEpoch, BudgetCommitmentID: p.Request.BudgetCommitmentID,
		ResourceRevision: c.Revision, Birth: process, NormalQuotaProtocolVersion: 3,
		RootRecordSHA256: strings.Repeat("4", 64), QuotaJournalSHA256: strings.Repeat("5", 64), ArrayRegistrySHA256: strings.Repeat("6", 64),
		NativePolicySHA256: strings.Repeat("7", 64), ResourceSourceSHA256: strings.Repeat("8", 64),
		PGBootID: p.Request.Key.Instance.PGBootID, ArrayMappingGeneration: peak.CacheQuota.MappingGeneration,
		Limits: p.Transition.PeakLimits, Actual: peak.Actual}
	plan2AbortRootHash(t, &r)
	f := Plan2AbortBeforePGFacts{RootBefore: r, RootView: v, Process: process, Peak: peak,
		Fence: p.NormalOrigin.Fence, Provider: p.NormalOrigin.Provider, LFC: stopped, RootAfter: r}
	require.NoError(t, m.Validate())
	return m, f
}

func TestPlan2AbortBeforePGRetainsOriginalPeakWithoutCompletingCancellation(t *testing.T) {
	m, f := plan2AbortFixture(t, true)
	before, err := json.Marshal(m)
	require.NoError(t, err)
	o, err := m.ObservePlan2AbortBeforePG(m.Owner, f)
	require.NoError(t, err)
	require.NoError(t, o.ValidateFor(m, m.Owner))
	require.Equal(t, m.Active.Request, o.Plan.Request)
	require.Equal(t, plan2AbortBeforePGObservationVersion, o.ProtocolVersion)
	require.Equal(t, m.Active.Steps[0], o.PrepareStep)
	require.NoError(t, o.Prepared.MatchAllocationPlan(o.Plan))
	require.NotNil(t, o.Prepared.OutsideClaim)
	preparedDigest := sha256.Sum256(o.PrepareStep.Observation.Data)
	require.Equal(t, hex.EncodeToString(preparedDigest[:]), o.PreparedSHA256)
	require.Equal(t, m.Active.AllocationPlan.Transition.From.Buffers, o.ObservedBuffers)
	require.NotEqual(t, o.Plan.Request.TargetBuffers, o.ObservedBuffers)
	require.Zero(t, o.ObservedLFCBytes)
	require.False(t, o.OperationCompleted || o.NormalReleasePermit || o.VMShrinkPermit || o.HostReleasePermit || o.AdmissionOpenPermit)
	require.Nil(t, m.CapacityHeld)
	_, err = m.Finish(m.Owner, m.Active.Request.Key)
	require.Error(t, err, "observation is not Cleanup or a cancellation completion")
	after, err := json.Marshal(m)
	require.NoError(t, err)
	require.Equal(t, before, after)
	require.NotEqual(t, o.Facts.RootBefore.ResourceSourceSHA256, o.Facts.Peak.CacheQuota.SourceSHA256)
}

func TestPlan2AbortBeforePGOwnsReturnedOriginalBytes(t *testing.T) {
	m, f := plan2AbortFixture(t, true)
	before := m.Clone()
	o, err := m.ObservePlan2AbortBeforePG(m.Owner, f)
	require.NoError(t, err)
	o.Plan.Transition.To.NormalPartition.PrivateMemoryMaxBytes++
	o.Prepared.OutsideClaim.UID = "changed-returned-uid"
	o.PrepareStep.Command[0] = 'X'
	o.StoppedLFCStep.Command[0] = 'X'
	o.Facts.LFC.Original.ToLimitBytes = 1 << 20
	o.Facts.RootBefore.Limits.HugePools[0].Pages = 1
	require.Equal(t, before, m)
	require.Zero(t, f.LFC.Original.ToLimitBytes)
	require.Zero(t, f.RootBefore.Limits.HugePools[0].Pages)
	require.Error(t, o.ValidateFor(m, m.Owner))
}

func TestPlan2AbortBeforePGRejectsChangedNativeAndRootDomains(t *testing.T) {
	mutations := map[string]func(*Plan2AbortBeforePGFacts){
		"unapplied-root":   func(f *Plan2AbortBeforePGFacts) { f.RootView.Applied = false },
		"empty-root":       func(f *Plan2AbortBeforePGFacts) { f.RootView.Actual.CgroupPopulated = false },
		"pending-root":     func(f *Plan2AbortBeforePGFacts) { f.RootAfter.Idle = false },
		"private-cap":      func(f *Plan2AbortBeforePGFacts) { f.Peak.CacheQuota.PrivateMemoryMaxBytes += 64 << 10 },
		"leaf-inode":       func(f *Plan2AbortBeforePGFacts) { f.Peak.CacheQuota.PrivateCgroupInode += 100 },
		"counter-missing":  func(f *Plan2AbortBeforePGFacts) { f.Peak.CacheQuota.CounterGapBytes = 0 },
		"process-birth":    func(f *Plan2AbortBeforePGFacts) { f.Process.PostmasterStartTicks++ },
		"old-io":           func(f *Plan2AbortBeforePGFacts) { f.LFC.Observed.SynchronousIOScopes++ },
		"old-ref":          func(f *Plan2AbortBeforePGFacts) { f.LFC.Observed.DescriptorReferences++ },
		"lfc-superseded":   func(f *Plan2AbortBeforePGFacts) { f.LFC.Observed.LFCSequence++ },
		"pg-generation":    func(f *Plan2AbortBeforePGFacts) { f.Fence.Observed.CapacityGeneration++ },
		"provider-unknown": func(f *Plan2AbortBeforePGFacts) { f.Provider.Supported = false },
		"source-replaced": func(f *Plan2AbortBeforePGFacts) {
			f.RootAfter.ResourceSourceSHA256 = strings.Repeat("9", 64)
			plan2AbortRootHash(t, &f.RootAfter)
		},
		"mapping-generation": func(f *Plan2AbortBeforePGFacts) {
			f.RootBefore.ArrayMappingGeneration++
			f.RootAfter.ArrayMappingGeneration++
			plan2AbortRootHash(t, &f.RootBefore)
			plan2AbortRootHash(t, &f.RootAfter)
		},
	}
	for name, mutate := range mutations {
		t.Run(name, func(t *testing.T) {
			m, f := plan2AbortFixture(t, true)
			before := m.Clone()
			mutate(&f)
			_, err := m.ObservePlan2AbortBeforePG(m.Owner, f)
			require.Error(t, err)
			require.Equal(t, before, m)
		})
	}
}

func TestPlan2AbortBeforePGRejectsChangedJournalAndOwner(t *testing.T) {
	m, f := plan2AbortFixture(t, true)
	o, err := m.ObservePlan2AbortBeforePG(m.Owner, f)
	require.NoError(t, err)
	changed := m.Clone()
	changed.Sequence++
	require.Error(t, o.ValidateFor(changed, changed.Owner))
	changed, err = m.Takeover(m.Owner, "new-owner")
	require.NoError(t, err)
	_, err = changed.ObservePlan2AbortBeforePG(changed.Owner, f)
	require.Error(t, err)
	changed = m.Clone()
	changed.Active.AbortRequested = false
	_, err = changed.ObservePlan2AbortBeforePG(changed.Owner, f)
	require.Error(t, err)
}

func TestPlan2AbortBeforePGKeepsOriginalPGAndLFCUnknown(t *testing.T) {
	m, f := plan2AbortFixture(t, false)
	raw, err := json.Marshal(m.Active.Request)
	require.NoError(t, err)
	m, err = m.Start(m.Owner, m.Active.Request.Key, ResizePG, m.Active.Request.Key.Instance.ComputeInstanceID, raw)
	require.NoError(t, err)
	m, err = m.RequestAbort(m.Owner, m.Active.Request.Key)
	require.NoError(t, err)
	_, err = m.ObservePlan2AbortBeforePG(m.Owner, f)
	require.ErrorIs(t, err, resourceguard.ErrUnknown)
	m, f = plan2AbortFixture(t, true)
	for i := range m.Active.Steps {
		if m.Active.Steps[i].Action == RepartitionLFCBefore {
			m.Active.Steps[i].Phase = Unconfirmed
			m.Active.Steps[i].Observation = nil
		}
	}
	require.NoError(t, m.Validate())
	_, err = m.ObservePlan2AbortBeforePG(m.Owner, f)
	require.ErrorIs(t, err, resourceguard.ErrUnknown)
}

func TestPlan2AbortBeforePGWireRejectsAuthorityUnknownFieldsAndOversize(t *testing.T) {
	m, f := plan2AbortFixture(t, true)
	o, err := m.ObservePlan2AbortBeforePG(m.Owner, f)
	require.NoError(t, err)
	raw, err := json.Marshal(o)
	require.NoError(t, err)
	var restored Plan2AbortBeforePGObservation
	require.NoError(t, json.Unmarshal(raw, &restored))
	require.NoError(t, restored.ValidateFor(m, m.Owner))
	for _, field := range []string{"operation_completed", "normal_release_permit", "vm_shrink_permit", "host_release_permit", "admission_open_permit"} {
		changed := bytes.Replace(raw, []byte(`"`+field+`":false`), []byte(`"`+field+`":true`), 1)
		require.NotEqual(t, raw, changed)
		require.Error(t, json.Unmarshal(changed, &restored))
		_, err = DecodePlan2AbortBeforePGObservation(changed)
		require.Error(t, err)
	}
	unknown := append([]byte(`{"unexpected":true,`), raw[1:]...)
	require.Error(t, json.Unmarshal(unknown, &restored))
	_, err = DecodePlan2AbortBeforePGObservation(unknown)
	require.Error(t, err)
	// 类型方法只收到对象本身；对象内部空白必须保留在其字节上限内。
	oversize := append([]byte("{"), bytes.Repeat([]byte(" "), MaxPlan2AbortObservationBytes)...)
	oversize = append(oversize, raw[1:]...)
	require.True(t, json.Valid(oversize))
	require.Greater(t, len(oversize), MaxPlan2AbortObservationBytes)
	require.Error(t, json.Unmarshal(oversize, &restored))
	_, err = DecodePlan2AbortBeforePGObservation(oversize)
	require.Error(t, err)
}

func TestPlan2AbortBeforePGDecodeBoundsOriginalWireBytes(t *testing.T) {
	m, f := plan2AbortFixture(t, true)
	o, err := m.ObservePlan2AbortBeforePG(m.Owner, f)
	require.NoError(t, err)
	raw, err := json.Marshal(o)
	require.NoError(t, err)
	require.Less(t, len(raw), MaxPlan2AbortObservationBytes)
	padding := MaxPlan2AbortObservationBytes - len(raw)
	atLimit := map[string][]byte{
		"plain":  raw,
		"prefix": append(bytes.Repeat([]byte(" "), padding), raw...),
		"suffix": append(append([]byte(nil), raw...), bytes.Repeat([]byte(" "), padding)...),
	}
	inside := append([]byte("{"), bytes.Repeat([]byte(" "), padding)...)
	atLimit["inside"] = append(inside, raw[1:]...)
	for name, wire := range atLimit {
		t.Run(name, func(t *testing.T) {
			decoded, err := DecodePlan2AbortBeforePGObservation(wire)
			require.NoError(t, err)
			require.NoError(t, decoded.ValidateFor(m, m.Owner))
			if name == "plain" {
				return
			}
			require.Len(t, wire, MaxPlan2AbortObservationBytes)
			tooLarge := append(append([]byte(nil), wire...), ' ')
			decoded, err = DecodePlan2AbortBeforePGObservation(tooLarge)
			require.Error(t, err)
			require.Equal(t, Plan2AbortBeforePGObservation{}, decoded)
		})
	}
	for name, wire := range map[string][]byte{
		"second-object": append(append([]byte(nil), raw...), []byte(" {}")...),
		"null":          []byte("null"),
		"empty":         nil,
	} {
		t.Run(name, func(t *testing.T) {
			decoded, err := DecodePlan2AbortBeforePGObservation(wire)
			require.Error(t, err)
			require.Equal(t, Plan2AbortBeforePGObservation{}, decoded)
		})
	}
}

// 保持 Model/Step 的原摘要自洽，证明新拒绝不是靠损坏 generic WAL 偶然触发。
func plan2AbortRewritePrepare(t *testing.T, m Model, mutate func(*budget.PrepareCommand, *budget.Prepared)) Model {
	t.Helper()
	next := m.Clone()
	s := &next.Active.Steps[0]
	var command budget.PrepareCommand
	var prepared budget.Prepared
	require.NoError(t, json.Unmarshal(s.Command, &command))
	require.NoError(t, json.Unmarshal(s.Observation.Data, &prepared))
	mutate(&command, &prepared)
	var err error
	s.Command, err = json.Marshal(command)
	require.NoError(t, err)
	s.CommandSHA256, err = commandDigest(next.Active.RequestSHA256, *s)
	require.NoError(t, err)
	s.Observation.CommandSHA256 = s.CommandSHA256
	s.Observation.Data, err = json.Marshal(prepared)
	require.NoError(t, err)
	require.NoError(t, next.Validate())
	return next
}

func TestPlan2AbortBeforePGRejectsUnpaidOrForeignPreparation(t *testing.T) {
	mutations := map[string]func(*testing.T, budget.AllocationPlan, *budget.PrepareCommand, *budget.Prepared){
		"foreign-base": func(t *testing.T, p budget.AllocationPlan, c *budget.PrepareCommand, v *budget.Prepared) {
			other := c.Qualification
			other.Claim = budget.ObjectRef{Name: "foreign-base", UID: "foreign-base-uid"}
			other.SHA256 = strings.Repeat("b", 64)
			c.Qualification = other
			c.Prepared.SystemOutsidePG, c.Prepared.Transition, c.Prepared.Safety = p.Transition.Parent.Bounds(other)
			v.SystemOutsidePG, v.Transition, v.Safety = c.Prepared.SystemOutsidePG, c.Prepared.Transition, c.Prepared.Safety
			var err error
			c.OutsideName, err = c.CanonicalOutsideName()
			require.NoError(t, err)
			v.OutsideClaim.Name = c.OutsideName
			require.NoError(t, c.Validate())
			require.NoError(t, v.MatchAllocationPlan(p))
		},
		"foreign-root": func(t *testing.T, _ budget.AllocationPlan, c *budget.PrepareCommand, v *budget.Prepared) {
			c.RootSHA256 = strings.Repeat("f", 64)
			var err error
			c.OutsideName, err = c.CanonicalOutsideName()
			require.NoError(t, err)
			v.OutsideClaim.Name = c.OutsideName
			require.NoError(t, c.Validate())
		},
		"missing-outside": func(_ *testing.T, _ budget.AllocationPlan, _ *budget.PrepareCommand, v *budget.Prepared) {
			v.OutsideClaim = nil
		},
		"outside-empty-uid": func(_ *testing.T, _ budget.AllocationPlan, _ *budget.PrepareCommand, v *budget.Prepared) {
			v.OutsideClaim.UID = ""
		},
		"outside-other-name": func(_ *testing.T, _ budget.AllocationPlan, _ *budget.PrepareCommand, v *budget.Prepared) {
			v.OutsideClaim.Name = "foreign-outside"
		},
		"other-plan": func(_ *testing.T, _ budget.AllocationPlan, _ *budget.PrepareCommand, v *budget.Prepared) {
			v.CacheAllocation.AllocationPlanSHA256 = strings.Repeat("9", 64)
		},
		"unpaid-peak": func(_ *testing.T, _ budget.AllocationPlan, _ *budget.PrepareCommand, v *budget.Prepared) {
			v.CacheAllocation.PeakLimits.MemoryMaxBytes += 64 << 10
		},
		"completed-runner-drift": func(t *testing.T, p budget.AllocationPlan, _ *budget.PrepareCommand, v *budget.Prepared) {
			v.RunnerRestartCount++
			require.NoError(t, v.MatchAllocationPlan(p))
		},
		"write-before-outside": func(_ *testing.T, _ budget.AllocationPlan, c *budget.PrepareCommand, _ *budget.Prepared) {
			c.Prepared.OutsideClaim = &budget.ObjectRef{Name: "premature-outside", UID: "premature-uid"}
		},
	}
	for name, mutate := range mutations {
		t.Run(name, func(t *testing.T) {
			m, f := plan2AbortFixture(t, true)
			p := *m.Active.AllocationPlan
			changed := plan2AbortRewritePrepare(t, m, func(c *budget.PrepareCommand, v *budget.Prepared) { mutate(t, p, c, v) })
			_, err := changed.ObservePlan2AbortBeforePG(changed.Owner, f)
			require.Error(t, err)
		})
	}
}

func TestPlan2AbortBeforePGRejectsOldPlaceholderPreparedBodies(t *testing.T) {
	for _, command := range []bool{false, true} {
		m, f := plan2AbortFixture(t, true)
		s := &m.Active.Steps[0]
		if command {
			s.Command = append([]byte(nil), testCommand...)
			var err error
			s.CommandSHA256, err = commandDigest(m.Active.RequestSHA256, *s)
			require.NoError(t, err)
			s.Observation.CommandSHA256 = s.CommandSHA256
		} else {
			s.Observation.Data = append([]byte(nil), testCommand...)
		}
		require.NoError(t, m.Validate())
		_, err := m.ObservePlan2AbortBeforePG(m.Owner, f)
		require.Error(t, err)
	}
}

func TestPlan2AbortBeforePGPreparedDigestPreservesOriginalObservationBytes(t *testing.T) {
	m, f := plan2AbortFixture(t, true)
	original, err := m.ObservePlan2AbortBeforePG(m.Owner, f)
	require.NoError(t, err)
	changed := m.Clone()
	s := &changed.Active.Steps[0]
	s.Observation.Data = append([]byte(" \n"), s.Observation.Data...)
	require.NoError(t, changed.Validate())
	other, err := changed.ObservePlan2AbortBeforePG(changed.Owner, f)
	require.NoError(t, err)
	require.Equal(t, original.Prepared, other.Prepared)
	require.NotEqual(t, original.PreparedSHA256, other.PreparedSHA256)
	require.NotEqual(t, original.ModelSHA256, other.ModelSHA256)
	require.Error(t, original.ValidateFor(changed, changed.Owner))
	require.Equal(t, s.Observation.Data, other.PrepareStep.Observation.Data)
}

func TestPlan2AbortBeforePGV2RequiresPaidSourceOnTheWire(t *testing.T) {
	m, f := plan2AbortFixture(t, true)
	o, err := m.ObservePlan2AbortBeforePG(m.Owner, f)
	require.NoError(t, err)
	raw, err := json.Marshal(o)
	require.NoError(t, err)
	for _, field := range []string{"prepare_step", "prepared", "prepared_sha256"} {
		var fields map[string]json.RawMessage
		require.NoError(t, json.Unmarshal(raw, &fields))
		delete(fields, field)
		missing, err := json.Marshal(fields)
		require.NoError(t, err)
		var restored Plan2AbortBeforePGObservation
		require.Error(t, json.Unmarshal(missing, &restored))
	}
	var fields map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(raw, &fields))
	fields["protocol_version"] = json.RawMessage("1")
	legacy, err := json.Marshal(fields)
	require.NoError(t, err)
	var restored Plan2AbortBeforePGObservation
	require.Error(t, json.Unmarshal(legacy, &restored))
}
