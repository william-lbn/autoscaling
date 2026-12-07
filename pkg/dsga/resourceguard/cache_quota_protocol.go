package resourceguard

import (
	"encoding/json"
	"fmt"
	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
	"math"
	"reflect"
)

const MaxNormalQuotaEnvelopeBytes = 64 << 10

// 首条 before-PG 取消只收回实际 P 上限，父 N/A/Outside/WholePool 全部保留。
// 这是原同 Source 的执行阶段，不是精确降 N、VM 或 Host 的释放许可。
const CacheCancelBeforePGRetainParentPhase = "cache-cancel-before-pg-retain-parent"

// 原Owner已持久完整向量/峰值后重建的事实。P/A/N数值不在这个新上下文中提交，
// Root只从可信policy5 P0、原映射/helper、Provider同代快照和原LFC意图派生。
type NormalCacheQuotaContext struct {
	CancelPeak               *Command                      `json:"cancel_peak,omitempty"`
	ProtocolVersion          uint32                        `json:"protocol_version"`
	LFCRequest               control.LFCAllocationRequest  `json:"lfc_request"`
	LFCObserved              control.LFCAllocationResponse `json:"lfc_observed"`
	Provider                 control.ProviderCostResponse  `json:"provider"`
	GuestPagePoolStageSHA256 string                        `json:"guest_page_pool_stage_sha256,omitempty"`
}

func (c *NormalCacheQuotaContext) UnmarshalJSON(raw []byte) error {
	type plain NormalCacheQuotaContext
	var p plain
	if e := control.UnmarshalObjectBounded(raw, &p, MaxNormalQuotaEnvelopeBytes, 16384); e != nil {
		return e
	}
	var fields map[string]json.RawMessage
	if e := json.Unmarshal(raw, &fields); e != nil {
		return e
	}
	if _, present := fields["cancel_peak"]; present && p.CancelPeak == nil {
		return fmt.Errorf("PAN cancellation peak must be explicit and nonnull")
	}
	*c = NormalCacheQuotaContext(p)
	return nil
}

func normalCacheQuotaValidate(v NormalQuotaEnvelope) error {
	c, q, f, x := v.Command, v.PGRequest, v.PGFence, v.CacheQuota
	if v.ProtocolVersion != 3 || x == nil || x.ProtocolVersion != 3 || c.Validate() != nil || q.Validate() != nil ||
		c.Identity.VMUID != q.Key.Instance.VMUID || c.Identity.ComputeInstanceID != q.Key.Instance.ComputeInstanceID ||
		c.IssuerEpoch != q.Key.IssuerEpoch || c.BudgetCommitmentID != q.BudgetCommitmentID || v.PGShared != nil ||
		f.ValidateFor(control.FenceRequest{ProtocolVersion: 1, Instance: q.Key.Instance, IssuerEpoch: q.Key.IssuerEpoch}, q.Key.Instance) != nil || f.Disposition != control.Fenced ||
		x.LFCRequest.Validate() != nil || x.LFCRequest.Key != q.Key || x.LFCRequest.BudgetCommitmentID != c.BudgetCommitmentID ||
		x.LFCObserved.ValidateFor(q.Key.Instance) != nil || x.Provider.ValidateFor(q.Key.Instance) != nil || !x.Provider.Supported || x.Provider.Observed == nil ||
		x.GuestPagePoolStageSHA256 != "" && !physicalDigestValid(x.GuestPagePoolStageSHA256) {
		return fmt.Errorf("PAN requires complete original key/Source and actual native facts")
	}
	snapshot := *x.Provider.Observed
	before := f.Observed
	if before.LowBuffers != before.HighBuffers || before.CapacityGeneration != q.ExpectedCapacityGeneration ||
		q.TargetBuffers < x.Provider.Cost.MinimumBuffers ||
		q.TargetBuffers > before.HighBuffers && q.Kind != control.Grow || q.TargetBuffers < before.HighBuffers && q.Kind != control.Shrink ||
		before.Operation != nil && before.Operation.Phase == control.Preparing {
		return fmt.Errorf("PAN lost original PG baseline, minimum or direction")
	}

	if snapshot.IssuerFloorEpoch != q.Key.IssuerEpoch || snapshot.LowBuffers != snapshot.HighBuffers ||
		x.LFCObserved.Observed.PGBootID != q.Key.Instance.PGBootID {
		return fmt.Errorf("PAN original floor or PG state changed")
	}
	for _, array := range snapshot.Arrays {
		if array.AllocationUnknown {
			return fmt.Errorf("PAN original array allocation unknown")
		}
	}
	if v.Phase != CacheCancelBeforePGRetainParentPhase && x.CancelPeak != nil {
		return fmt.Errorf("ordinary PAN phase cannot carry a cancellation peak")
	}
	switch v.Phase {
	case "cache-reserve-peak":
		if v.PGResponse != nil || !reflect.DeepEqual(snapshot, f.Observed) || snapshot.CapacityGeneration != q.ExpectedCapacityGeneration ||
			x.LFCObserved.Disposition != "observed" || x.LFCObserved.Requested != nil ||
			x.LFCObserved.Observed.CapacityGeneration != snapshot.CapacityGeneration ||
			x.LFCObserved.Observed.SharedLimitBytes != x.LFCRequest.FromLimitBytes ||
			x.LFCObserved.Observed.LFCGeneration != x.LFCRequest.ExpectedLFCGeneration ||
			x.LFCObserved.Observed.LFCSequence != x.LFCRequest.ExpectedLFCSequence {
			return fmt.Errorf("PAN peak baseline lost original native generation")
		}
		next := snapshot.CapacityGeneration
		if q.TargetBuffers != snapshot.HighBuffers {
			if next == control.Uint64(math.MaxUint64) {
				return fmt.Errorf("PAN generation exhausted")
			}
			next++
		}
		if x.LFCRequest.ExpectedCapacityGeneration != next && x.LFCRequest.ExpectedCapacityGeneration != snapshot.CapacityGeneration {
			return fmt.Errorf("PAN LFC step is outside original PG sequence")
		}
	case CacheCancelBeforePGRetainParentPhase:
		if q.Kind != control.Grow || v.PGResponse != nil || x.CancelPeak == nil || x.CancelPeak.Validate() != nil ||
			x.CancelPeak.Revision == control.Uint64(math.MaxUint64) || !reflect.DeepEqual(snapshot, before) ||
			snapshot.CapacityGeneration != q.ExpectedCapacityGeneration || x.LFCRequest.ExpectedCapacityGeneration != snapshot.CapacityGeneration ||
			x.LFCRequest.ToLimitBytes != 0 || !x.LFCObserved.SynchronousExitFor(x.LFCRequest) || x.GuestPagePoolStageSHA256 != "" {
			return fmt.Errorf("PAN before-PG cancellation requires original unchanged PG and exited LFC0")
		}
		next := *x.CancelPeak
		next.Revision++
		if !reflect.DeepEqual(next, c) {
			return fmt.Errorf("PAN before-PG cancellation must retain the entire original parent command")
		}
	case "cache-settle-exact":
		l := x.LFCObserved
		if l.ValidateRequest(x.LFCRequest) != nil || (l.Disposition != "applied" && l.Disposition != "replayed") ||
			l.Phase != "applied" || !l.Observed.OriginalCurrent || l.Observed.SharedLimitBytes != x.LFCRequest.ToLimitBytes ||
			l.Observed.CapacityGeneration != snapshot.CapacityGeneration || l.Observed.IssuerFloorEpoch != q.Key.IssuerEpoch || l.Observed.PrewarmActive || !l.Observed.SynchronousTrackingComplete ||
			l.Observed.SynchronousOperations != 0 || l.Observed.SynchronousIOScopes != 0 ||
			x.LFCRequest.ToLimitBytes == 0 && (!l.Observed.DescriptorTrackingComplete || l.Observed.DescriptorReferences != 0) {
			return fmt.Errorf("PAN original LFC execution or old I/O is unconfirmed")
		}
		if q.TargetBuffers == f.Observed.HighBuffers {
			if v.PGResponse != nil || !reflect.DeepEqual(snapshot, f.Observed) {
				return fmt.Errorf("PAN unchanged SB needs exact original snapshot")
			}
		} else {
			if v.PGResponse == nil || v.PGResponse.ValidateResize(q, q.Key.Instance) != nil || v.PGResponse.Receipt.Result == nil ||
				v.PGResponse.Receipt.Result.Operation == nil || v.PGResponse.Receipt.Result.Operation.Phase != control.Committed ||
				!reflect.DeepEqual(snapshot, v.PGResponse.Observed) || snapshot.HighBuffers != q.TargetBuffers {
				return fmt.Errorf("PAN PG operation not completed")
			}
			if q.TargetBuffers < f.Observed.HighBuffers {
				for _, a := range snapshot.Arrays {
					p := a.Provider
					if a.ReleaseState != control.ReleaseVerified || a.ReleaseKey == nil || *a.ReleaseKey != q.Key || a.ReleaseCapacityGeneration != snapshot.CapacityGeneration ||
						!p.HasResult || p.AllocationMayBePartial || p.ReleaseMayBePartial || p.SystemErrno != 0 || p.ValidateReleasedTail() != nil {
						return fmt.Errorf("PAN old array tail physical release is unconfirmed")
					}
				}
			}
		}
	default:
		return fmt.Errorf("PAN must select an explicit original cache phase")
	}
	return nil
}

// 全部限额由Root实际readback产生。独立叶域原inode/floor/连续force/counter与
// 同一原envelope绑定；它只结算PG normal域，绝不授予VM/WholePool/Host释放。
type NormalCacheQuotaEvidence struct {
	ProtocolVersion       uint32         `json:"protocol_version"`
	PrivateBaseFloorBytes control.Uint64 `json:"private_base_floor_bytes"`
	PrivateMemoryMaxBytes control.Uint64 `json:"private_memory_max_bytes"`
	ArraysMemoryMaxBytes  control.Uint64 `json:"arrays_memory_max_bytes"`
	ForceUpperBytes       control.Uint64 `json:"force_upper_bytes"`
	CounterGapBytes       control.Uint64 `json:"counter_gap_bytes"`
	PrivateCgroupDevice   control.Uint64 `json:"private_cgroup_device"`
	PrivateCgroupInode    control.Uint64 `json:"private_cgroup_inode"`
	ArraysCgroupDevice    control.Uint64 `json:"arrays_cgroup_device"`
	ArraysCgroupInode     control.Uint64 `json:"arrays_cgroup_inode"`
	MappingGeneration     control.Uint64 `json:"mapping_generation"`
	SourceSHA256          string         `json:"source_sha256"`
	SplitIntentSHA256     string         `json:"split_intent_sha256"`
	SplitCompletionSHA256 string         `json:"split_completion_sha256"`
}

func (e *NormalCacheQuotaEvidence) UnmarshalJSON(raw []byte) error {
	type plain NormalCacheQuotaEvidence
	var p plain
	if err := control.UnmarshalObject(raw, &p); err != nil {
		return err
	}
	*e = NormalCacheQuotaEvidence(p)
	return nil
}
func (e NormalCacheQuotaEvidence) ValidateFor(v NormalQuotaEnvelope) error {
	if v.ProtocolVersion != 3 || v.CacheQuota == nil || e.ProtocolVersion != 3 || e.PrivateBaseFloorBytes == 0 || e.MappingGeneration == 0 ||
		!physicalDigestValid(e.SourceSHA256) || !physicalDigestValid(e.SplitIntentSHA256) || !physicalDigestValid(e.SplitCompletionSHA256) ||
		e.PrivateCgroupDevice != v.Command.Identity.CgroupDevice || e.ArraysCgroupDevice != e.PrivateCgroupDevice ||
		e.PrivateCgroupInode == 0 || e.ArraysCgroupInode == 0 || e.PrivateCgroupInode == e.ArraysCgroupInode ||
		e.PrivateCgroupInode == v.Command.Identity.CgroupInode || e.ArraysCgroupInode == v.Command.Identity.CgroupInode {
		return fmt.Errorf("PAN actual leaf identity or Source missing")
	}
	for _, n := range []control.Uint64{e.PrivateBaseFloorBytes, e.PrivateMemoryMaxBytes, e.ArraysMemoryMaxBytes} {
		if n == 0 || n >= control.Uint64(math.MaxInt64) || uint64(n)%(64<<10) != 0 {
			return fmt.Errorf("PAN actual split is not finite aligned")
		}
	}
	sum := uint64(e.PrivateBaseFloorBytes)
	lfc := uint64(v.CacheQuota.LFCRequest.ToLimitBytes)
	if lfc > math.MaxInt64-sum || sum+lfc > math.MaxInt64-((64<<10)-1) {
		return fmt.Errorf("PAN private sum overflow")
	}
	target := (sum + lfc + (64 << 10) - 1) &^ uint64((64<<10)-1)
	if target > uint64(e.PrivateMemoryMaxBytes) || (v.Phase == "cache-settle-exact" || v.Phase == CacheCancelBeforePGRetainParentPhase) && target != uint64(e.PrivateMemoryMaxBytes) {
		return fmt.Errorf("PAN private cap omitted original P0/LFC or differs from exact target")
	}
	sum = 0
	for _, n := range []control.Uint64{e.PrivateMemoryMaxBytes, e.ArraysMemoryMaxBytes, e.ForceUpperBytes, e.CounterGapBytes} {
		if uint64(n) > math.MaxUint64-sum {
			return fmt.Errorf("PAN sum overflow")
		}
		sum += uint64(n)
	}
	if sum > uint64(v.Command.MemoryMaxBytes) {
		return fmt.Errorf("PAN actual N omitted P/A/F/counter")
	}
	return nil
}
