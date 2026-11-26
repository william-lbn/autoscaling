package budget

import (
	"fmt"
	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
	"github.com/neondatabase/autoscaling/pkg/dsga/resourceguard"
	"math"
	"reflect"
)

// P0包含fixed main、原PG私有固定基线和静态预热PG reserve。LFC字段只表示
// 数据缓存。A另由原Root工厂计四数组normal成本+helper reserve；F与counter
// 独立只计一次。SourceSHA是原Root memory/WAL工厂来源，不能用客户端SHA代造。
type NormalAllocationPartition struct {
	ProtocolVersion       uint32         `json:"protocol_version"`
	PrivateBaseFloorBytes control.Uint64 `json:"private_base_floor_bytes"`
	PrivateMemoryMaxBytes control.Uint64 `json:"private_memory_max_bytes"`
	ForceUpperBytes       control.Uint64 `json:"force_upper_bytes"`
	CounterGapBytes       control.Uint64 `json:"counter_gap_bytes"`
	SourceSHA256          string         `json:"source_sha256"`
	SplitIntentSHA256     string         `json:"split_intent_sha256"`
	SplitCompletionSHA256 string         `json:"split_completion_sha256"`
}

func (p NormalAllocationPartition) Validate() error {
	if p.ProtocolVersion != 3 || p.PrivateBaseFloorBytes == 0 || p.PrivateMemoryMaxBytes == 0 || p.PrivateBaseFloorBytes > p.PrivateMemoryMaxBytes ||
		uint64(p.PrivateBaseFloorBytes)%(64<<10) != 0 || uint64(p.PrivateMemoryMaxBytes)%(64<<10) != 0 ||
		!validDigest(p.SourceSHA256) || !validDigest(p.SplitIntentSHA256) || !validDigest(p.SplitCompletionSHA256) {
		return fmt.Errorf("incomplete original normal partition3")
	}
	for _, n := range []control.Uint64{p.PrivateBaseFloorBytes, p.PrivateMemoryMaxBytes, p.ForceUpperBytes, p.CounterGapBytes} {
		if n >= control.Uint64(math.MaxInt64) {
			return fmt.Errorf("normal partition exceeds kernel integer")
		}
	}
	return nil
}
func (p *NormalAllocationPartition) UnmarshalJSON(raw []byte) error {
	type plain NormalAllocationPartition
	var value plain
	if e := control.UnmarshalObject(raw, &value); e != nil {
		return e
	}
	next := NormalAllocationPartition(value)
	if e := next.Validate(); e != nil {
		return e
	}
	*p = next
	return nil
}
func (a QualifiedAllocation) validateNormalPartition() error {
	p := a.NormalPartition
	if p == nil || p.Validate() != nil || control.ValidateID(a.ID, "allocation") != nil || a.VMMemoryBytes == 0 || a.VMMemoryBytes > math.MaxInt64 ||
		a.Buffers < 16 || a.Buffers > uint32((1<<31-1)/2) || !validDigest(a.BackingProfileSHA256) || a.Limits.Validate() != nil ||
		a.LFCLimitBytes > math.MaxInt64 || a.LFCLimitBytes%(1<<20) != 0 || uint64(p.PrivateBaseFloorBytes)%(64<<10) != 0 || uint64(p.PrivateMemoryMaxBytes)%(64<<10) != 0 ||
		a.ArrayNormalUpperBytes == 0 || uint64(a.ArrayNormalUpperBytes)%(64<<10) != 0 ||
		a.NoncachePrivateUpperBytes != 0 || a.CacheNormalUpperBytes != 0 {
		return fmt.Errorf("invalid qualified normal partition3 or duplicate legacy partition")
	}
	if uint64(p.PrivateBaseFloorBytes) > math.MaxInt64-(64<<10-1) || uint64(a.LFCLimitBytes) > math.MaxInt64-(64<<10-1)-uint64(p.PrivateBaseFloorBytes) {
		return fmt.Errorf("qualified P0/LFC overflow")
	}
	private := (uint64(p.PrivateBaseFloorBytes) + uint64(a.LFCLimitBytes) + (64 << 10) - 1) &^ uint64((64<<10)-1)
	if private != uint64(p.PrivateMemoryMaxBytes) {
		return fmt.Errorf("qualified P is not original P0 plus LFC data")
	}
	sum := uint64(0)
	for _, n := range []control.Uint64{p.PrivateMemoryMaxBytes, a.ArrayNormalUpperBytes, p.ForceUpperBytes, p.CounterGapBytes} {
		if uint64(n) > math.MaxInt64-sum {
			return fmt.Errorf("qualified N partition overflow")
		}
		sum += uint64(n)
	}
	// N可持有已资格承诺的余量，实际执行后仍须与精确原candidate逐字相同；
	// 该不等式不是RSS/物理释放证明，也不把未用余量兑成VM或Host信用。
	if uint64(a.Limits.MemoryMaxBytes) < sum || uint64(a.Limits.MemoryMaxBytes)%(64<<10) != 0 {
		return fmt.Errorf("qualified N omits P/A/F/counter")
	}
	return nil
}
func sameNormalAllocationSource(a, b NormalAllocationPartition) bool {
	return a.ProtocolVersion == b.ProtocolVersion && a.PrivateBaseFloorBytes == b.PrivateBaseFloorBytes && a.SourceSHA256 == b.SourceSHA256 && a.SplitIntentSHA256 == b.SplitIntentSHA256 && a.SplitCompletionSHA256 == b.SplitCompletionSHA256
}
func (q AllocationQualification) validateNormalPartitionFamily() error {
	var first *NormalAllocationPartition
	for _, a := range q.Targets {
		if q.ProtocolVersion == 2 && a.NormalPartition != nil || q.ProtocolVersion == 3 && a.NormalPartition == nil {
			return fmt.Errorf("allocation qualification cannot mix normal partition families")
		}
		if a.NormalPartition != nil {
			if first != nil && !sameNormalAllocationSource(*first, *a.NormalPartition) {
				return fmt.Errorf("allocation changed original normal Source or floor")
			}
			first = a.NormalPartition
		}
	}
	return nil
}
func (a QualifiedAllocation) Clone() QualifiedAllocation {
	a.Limits.HugePools = append([]resourceguard.HugePool(nil), a.Limits.HugePools...)
	if a.NormalPartition != nil {
		p := *a.NormalPartition
		a.NormalPartition = &p
	}
	return a
}

// MatchNormalQuota是原Owner消费SDK已认证回执时的完整等值检查。只有所有
// Source/分项/完整Limits/PG/LFC都相同才能结清本normal意图；不是新预算来源。
func (a QualifiedAllocation) MatchNormalQuota(v resourceguard.NormalQuotaEnvelope, e resourceguard.NormalQuotaEvidence) error {
	if a.Validate() != nil || a.NormalPartition == nil || v.ProtocolVersion != 3 || v.Phase != "cache-settle-exact" || v.CacheQuota == nil ||
		e.ValidateFor(v) != nil || e.CacheQuota == nil || v.PGRequest.TargetBuffers != a.Buffers || v.PGRequest.TargetVMMemoryBytes != a.VMMemoryBytes || v.CacheQuota.LFCRequest.ToLimitBytes != a.LFCLimitBytes {
		return fmt.Errorf("normal settlement lacks exact original native vector and Root fact")
	}
	c := v.Command
	limits := resourceguard.Limits{MemoryMaxBytes: c.MemoryMaxBytes, PidsMaxTasks: c.PidsMaxTasks, SystemMemoryMaxBytes: c.SystemMemoryMaxBytes, AddressSpaceMaxBytes: c.AddressSpaceMaxBytes, OutsideUpperBytes: c.OutsideUpperBytes, HugePools: c.HugePools}
	p, f := a.NormalPartition, e.CacheQuota
	if !reflect.DeepEqual(limits, a.Limits) || p.PrivateBaseFloorBytes != f.PrivateBaseFloorBytes || p.PrivateMemoryMaxBytes != f.PrivateMemoryMaxBytes ||
		a.ArrayNormalUpperBytes != f.ArraysMemoryMaxBytes || p.ForceUpperBytes != f.ForceUpperBytes || p.CounterGapBytes != f.CounterGapBytes ||
		p.SourceSHA256 != f.SourceSHA256 || p.SplitIntentSHA256 != f.SplitIntentSHA256 || p.SplitCompletionSHA256 != f.SplitCompletionSHA256 {
		return fmt.Errorf("actual normal partition differs from original qualified fullSource")
	}
	return nil
}
