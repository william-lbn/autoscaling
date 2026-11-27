package budget

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
	"github.com/neondatabase/autoscaling/pkg/dsga/resourceguard"
	"github.com/stretchr/testify/require"
	"os"
	"strings"
	"testing"
)

// 只测协议/等值与预算算术，不是Linux资格或物理释放证明。
func allocation3Fixture(t *testing.T) (AllocationQualification, PlatformQualification, QualificationSource) {
	q, base, source := allocationFixture(t)
	q.ProtocolVersion = 3
	for i := range q.Targets {
		a := &q.Targets[i]
		a.NoncachePrivateUpperBytes = 0
		a.CacheNormalUpperBytes = 0
		a.NormalPartition = &NormalAllocationPartition{ProtocolVersion: 3, PrivateBaseFloorBytes: 128 << 20, PrivateMemoryMaxBytes: (128 << 20) + a.LFCLimitBytes, ForceUpperBytes: 1 << 20, CounterGapBytes: 1 << 20, SourceSHA256: strings.Repeat("1", 64), SplitIntentSHA256: strings.Repeat("2", 64), SplitCompletionSHA256: strings.Repeat("3", 64)}
		a.Limits.MemoryMaxBytes = a.NormalPartition.PrivateMemoryMaxBytes + a.ArrayNormalUpperBytes + 2<<20
	}
	require.NoError(t, q.Validate())
	require.NoError(t, q.MatchBase(q.Base, base))
	return q, base, source
}
func TestAllocation3CompletePartitionLegacyIsolationAndClone(t *testing.T) {
	q, base, source := allocation3Fixture(t)
	raw, e := json.Marshal(q)
	require.NoError(t, e)
	var decoded AllocationQualification
	require.NoError(t, json.Unmarshal(raw, &decoded))
	require.Equal(t, q, decoded)
	q.ProtocolVersion = 2
	require.Error(t, q.Validate())
	q.ProtocolVersion = 3
	a := q.Targets[0].Clone()
	a.NoncachePrivateUpperBytes = 1
	require.Error(t, a.Validate())
	a = q.Targets[0].Clone()
	a.Limits.MemoryMaxBytes = a.NormalPartition.PrivateMemoryMaxBytes + a.ArrayNormalUpperBytes
	require.Error(t, a.Validate(), "F/counter不得遗漏")
	selector, e := q.Targets[0].Selector()
	require.NoError(t, e)
	seen, e := q.Observe(source, selector, base)
	require.NoError(t, e)
	require.Contains(t, seen.SourceID, "qualified-allocation-v3-")
	seen.Candidate.NormalPartition.PrivateBaseFloorBytes++
	require.NotEqual(t, seen.Candidate.NormalPartition.PrivateBaseFloorBytes, q.Targets[0].NormalPartition.PrivateBaseFloorBytes)
	legacy, _, _ := allocationFixture(t)
	raw, e = json.Marshal(legacy.Targets[0])
	require.NoError(t, e)
	var object map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(raw, &object))
	object["normal_partition"] = json.RawMessage("null")
	raw, e = json.Marshal(object)
	require.NoError(t, e)
	var old QualifiedAllocation
	require.Error(t, json.Unmarshal(raw, &old), "不能以null绕过旧版本无新增字段")
	q.Targets[1].NormalPartition.SourceSHA256 = strings.Repeat("4", 64)
	require.Error(t, q.Validate(), "同VM不同原源不能拼资格")
}
func allocation3NormalFact(t *testing.T) (QualifiedAllocation, resourceguard.NormalQuotaEnvelope, resourceguard.NormalQuotaEvidence) {
	q, base, _ := allocation3Fixture(t)
	a := q.Targets[0].Clone()
	a.Buffers = 1024
	a.ArrayNormalUpperBytes = 65 << 20
	a.Limits.MemoryMaxBytes = a.NormalPartition.PrivateMemoryMaxBytes + a.ArrayNormalUpperBytes + a.NormalPartition.ForceUpperBytes + a.NormalPartition.CounterGapBytes
	raw, e := os.ReadFile("../../api/dsga/testdata/response-v1.json")
	require.NoError(t, e)
	var native control.ControlResponse
	require.NoError(t, json.Unmarshal(raw, &native))
	snapshot := native.Observed
	snapshot.Instance = control.Instance{VMUID: base.Identity.VMUID, ComputeInstanceID: base.Identity.ComputeInstanceID, PGBootID: 1}
	snapshot.Operation = nil
	snapshot.IssuerFloorEpoch = 1
	request := control.Request{ProtocolVersion: 1, Key: control.Key{Instance: snapshot.Instance, IssuerEpoch: 1, Revision: 1, OperationID: control.OperationID{High: 1, Low: 2}}, Kind: control.Grow, ExpectedCapacityGeneration: snapshot.CapacityGeneration, TargetBuffers: snapshot.HighBuffers, TargetVMMemoryBytes: a.VMMemoryBytes, BudgetCommitmentID: "original-cache-budget", DeadlineUnixMillis: 9007199254740993}
	lfc := control.LFCAllocationRequest{ProtocolVersion: 1, Key: request.Key, StepOrdinal: 2, ExpectedCapacityGeneration: snapshot.CapacityGeneration, ExpectedLFCGeneration: 0, ExpectedLFCSequence: 0, FromLimitBytes: 0, ToLimitBytes: a.LFCLimitBytes, AllocationPlanSHA256: strings.Repeat("a", 64), BudgetCommitmentID: request.BudgetCommitmentID, DeadlineUnixMillis: request.DeadlineUnixMillis}
	digest, e := lfc.ContextSHA256()
	require.NoError(t, e)
	lf := control.LFCAllocationResponse{ProtocolVersion: 1, Disposition: "applied", Phase: "applied", ContextFormat: "postgres_jsonb_out_ascii_v1", Original: &lfc, Requested: &lfc, OriginalContextSHA256: &digest, RequestedContextSHA256: &digest, Observed: control.LFCAllocationObservation{PGBootID: 1, CapacityGeneration: snapshot.CapacityGeneration, IssuerFloorEpoch: 1, LFCGeneration: 1, LFCSequence: 1, SharedLimitBytes: a.LFCLimitBytes, MaxBytes: 64 << 20, ChunkBytes: 1 << 20, Controlled: true, OriginalCurrent: true, DescriptorTrackingComplete: true, SynchronousTrackingComplete: true}}
	provider := control.ProviderCostResponse{ProtocolVersion: 1, Supported: true, ProviderCostAPIVersion: 1, Observed: &snapshot, Cost: &control.ProviderCost{MinimumBuffers: 16, NormalMainAndArraysUpperBytes: 1 << 20}}
	for _, f := range snapshot.Arrays {
		provider.Cost.Arrays = append(provider.Cost.Arrays, control.RegionProviderFact{Array: f.Array, Provider: "normal", GranuleBytes: 4096})
		provider.Cost.NormalMainAndArraysUpperBytes += f.CommittedUpperBytes
	}
	c := resourceguard.Command{ProtocolVersion: 1, Identity: base.Identity, IssuerEpoch: 1, Revision: 2, BudgetCommitmentID: request.BudgetCommitmentID, PostmasterPID: 123, PostmasterStartTicks: 1, MemoryMaxBytes: a.Limits.MemoryMaxBytes, PidsMaxTasks: a.Limits.PidsMaxTasks, SystemMemoryMaxBytes: a.Limits.SystemMemoryMaxBytes, AddressSpaceMaxBytes: a.Limits.AddressSpaceMaxBytes, OutsideUpperBytes: a.Limits.OutsideUpperBytes, HugePools: a.Limits.HugePools}
	v := resourceguard.NormalQuotaEnvelope{ProtocolVersion: 3, Phase: "cache-settle-exact", Command: c, PGRequest: request, PGFence: control.FenceResponse{ProtocolVersion: 1, RequestedInstance: snapshot.Instance, RequestedEpoch: 1, Disposition: control.Fenced, Observed: snapshot}, CacheQuota: &resourceguard.NormalCacheQuotaContext{ProtocolVersion: 3, LFCRequest: lfc, LFCObserved: lf, Provider: provider}}
	require.NoError(t, v.Validate())
	p := a.NormalPartition
	actual := resourceguard.Evidence{ProtocolVersion: 1, Identity: base.Identity, MemoryMaxBytes: c.MemoryMaxBytes, MemoryCurrentBytes: 1 << 20, GuestMemTotalBytes: a.VMMemoryBytes, HugePools: c.HugePools, HugeOvercommitDisabled: true, CgroupPopulated: true, TaskLimit: &resourceguard.TaskLimitEvidence{MaxTasks: c.PidsMaxTasks, CurrentTasks: 1}, System: &resourceguard.SystemEvidence{Scope: resourceguard.SystemChargedScope, MemoryMaxBytes: c.SystemMemoryMaxBytes, MemoryCurrentBytes: 1 << 20, PID1Member: true}}
	for _, pool := range c.HugePools {
		actual.WholePoolUpperBytes += pool.PageSizeKB * 1024 * pool.Pages
	}
	body, e := json.Marshal(v)
	require.NoError(t, e)
	sum := sha256.Sum256(body)
	f := resourceguard.NormalQuotaEvidence{ProtocolVersion: 3, EnvelopeSHA256: hex.EncodeToString(sum[:]), Command: c, Actual: actual, CacheQuota: &resourceguard.NormalCacheQuotaEvidence{ProtocolVersion: 3, PrivateBaseFloorBytes: p.PrivateBaseFloorBytes, PrivateMemoryMaxBytes: p.PrivateMemoryMaxBytes, ArraysMemoryMaxBytes: a.ArrayNormalUpperBytes, ForceUpperBytes: p.ForceUpperBytes, CounterGapBytes: p.CounterGapBytes, PrivateCgroupDevice: base.Identity.CgroupDevice, PrivateCgroupInode: 10, ArraysCgroupDevice: base.Identity.CgroupDevice, ArraysCgroupInode: 11, MappingGeneration: 1, SourceSHA256: p.SourceSHA256, SplitIntentSHA256: p.SplitIntentSHA256, SplitCompletionSHA256: p.SplitCompletionSHA256}}
	require.NoError(t, f.ValidateFor(v))
	return a, v, f
}
func TestAllocation3SettlementRequiresFullOriginalActualRootAndNative(t *testing.T) {
	a, v, f := allocation3NormalFact(t)
	require.NoError(t, a.MatchNormalQuota(v, f))
	for name, mutate := range map[string]func(*resourceguard.NormalQuotaEvidence){
		"changed-P":       func(f *resourceguard.NormalQuotaEvidence) { f.CacheQuota.PrivateMemoryMaxBytes += 64 << 10 },
		"changed-A":       func(f *resourceguard.NormalQuotaEvidence) { f.CacheQuota.ArraysMemoryMaxBytes += 64 << 10 },
		"changed-force":   func(f *resourceguard.NormalQuotaEvidence) { f.CacheQuota.ForceUpperBytes = 0 },
		"changed-counter": func(f *resourceguard.NormalQuotaEvidence) { f.CacheQuota.CounterGapBytes = 0 },
		"changed-source":  func(f *resourceguard.NormalQuotaEvidence) { f.CacheQuota.SourceSHA256 = strings.Repeat("e", 64) },
		"changed-split": func(f *resourceguard.NormalQuotaEvidence) {
			f.CacheQuota.SplitCompletionSHA256 = strings.Repeat("e", 64)
		},
		"changed-whole-pool": func(f *resourceguard.NormalQuotaEvidence) { f.Actual.WholePoolUpperBytes++ },
		"old-envelope":       func(f *resourceguard.NormalQuotaEvidence) { f.EnvelopeSHA256 = strings.Repeat("e", 64) },
	} {
		t.Run(name, func(t *testing.T) {
			copy := f
			part := *f.CacheQuota
			copy.CacheQuota = &part
			mutate(&copy)
			require.Error(t, a.MatchNormalQuota(v, copy))
		})
	}
	v.CacheQuota.LFCObserved.Observed.SynchronousIOScopes = 1
	require.Error(t, a.MatchNormalQuota(v, f), "Rust完成不等于原PG I/O退出")
}
