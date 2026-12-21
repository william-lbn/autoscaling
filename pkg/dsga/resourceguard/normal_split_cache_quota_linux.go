//go:build linux

package resourceguard

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
	"math"
	"reflect"
)

// 只由同Root完整Source/PG/LFC工厂构造；wire、哈希或结构校验都不是授权。
// P0已含原预热固定reserve。新事务不从RSS、文件块数或任务TTL返还任何预算。
type normalSplitCacheQuotaOriginal struct {
	ProtocolVersion          uint32         `json:"protocol_version"`
	Phase                    string         `json:"phase"`
	PrivateBaseFloorBytes    control.Uint64 `json:"private_base_floor_bytes"`
	TargetPrivateBytes       control.Uint64 `json:"target_private_bytes"`
	AllocationPlanSHA256     string         `json:"allocation_plan_sha256"`
	GuestPagePoolStageSHA256 string         `json:"guest_page_pool_stage_sha256,omitempty"`
}

func normalSplitQuotaEntryVersion(v normalSplitQuotaOriginal) uint32 {
	if v.HugeTransition != nil {
		return 4
	}
	if v.CacheAllocation != nil {
		return 3
	}
	return 1
}
func normalSplitQuotaEntryScope(v normalSplitQuotaOriginal) string {
	if v.HugeTransition != nil {
		return "original-normal-split-quota-v4"
	}
	if v.CacheAllocation != nil {
		return "original-normal-split-quota-v3"
	}
	return normalSplitQuotaScope
}
func normalSplitQuotaStageList(v normalSplitQuotaOriginal) []string {
	if v.CacheAllocation != nil {
		return []string{"pending", "first-applied", "second-applied", "third-applied", "complete"}
	}
	return normalSplitQuotaStages[:]
}
func normalSplitQuotaCompleteCount(v normalSplitQuotaOriginal) int {
	return len(normalSplitQuotaStageList(v))
}
func normalSplitQuotaPrivateTarget(v normalSplitQuotaOriginal) control.Uint64 {
	if v.CacheAllocation != nil {
		return v.CacheAllocation.TargetPrivateBytes
	}
	return v.Original.Private.MemoryMaxBytes
}

func normalSplitCacheQuotaValidate(v normalSplitQuotaOriginal) error {
	c := v.CacheAllocation
	p, a, n := v.Original.Private, v.Original.Arrays, v.Original.Parent
	if c == nil || c.ProtocolVersion != 3 || p == nil || a == nil || !physicalDigestValid(c.AllocationPlanSHA256) ||
		c.GuestPagePoolStageSHA256 != "" && !physicalDigestValid(c.GuestPagePoolStageSHA256) {
		return fmt.Errorf("P/A/N original cache/source missing")
	}
	for _, b := range []control.Uint64{c.PrivateBaseFloorBytes, c.TargetPrivateBytes} {
		if b == 0 || uint64(b) >= math.MaxInt64 || uint64(b)%(64<<10) != 0 {
			return fmt.Errorf("P/A/N private bound is not finite aligned")
		}
	}
	if c.PrivateBaseFloorBytes > c.TargetPrivateBytes || c.PrivateBaseFloorBytes > p.MemoryMaxBytes {
		return fmt.Errorf("P/A/N crosses original private base")
	}
	sum, e := normalInflightSum(uint64(c.TargetPrivateBytes), uint64(v.TargetArraysBytes), uint64(v.ForceUpperBytes), uint64(v.CounterGapBytes))
	if e != nil || sum > uint64(v.Command.MemoryMaxBytes) {
		return fmt.Errorf("P/A/N target misses exact private/arrays/force/counter cover")
	}
	switch c.Phase {
	case "reserve-peak":
		if c.TargetPrivateBytes < p.MemoryMaxBytes || v.TargetArraysBytes < a.MemoryMaxBytes || v.Command.MemoryMaxBytes < n.MemoryMaxBytes {
			return fmt.Errorf("P/A/N reserve may only hold or increase full peak")
		}
	case "settle-exact":
		if c.TargetPrivateBytes > p.MemoryMaxBytes || v.TargetArraysBytes > a.MemoryMaxBytes || v.Command.MemoryMaxBytes > n.MemoryMaxBytes {
			return fmt.Errorf("P/A/N settle needs previously committed complete peak")
		}
	case "cancel-before-pg-retain-parent":
		if c.TargetPrivateBytes != c.PrivateBaseFloorBytes || c.TargetPrivateBytes > p.MemoryMaxBytes ||
			v.TargetArraysBytes != a.MemoryMaxBytes || v.Command.MemoryMaxBytes != n.MemoryMaxBytes {
			return fmt.Errorf("P/A/N before-PG cancellation must retain the original complete A/N peak")
		}
	default:
		return fmt.Errorf("unknown P/A/N original phase")
	}
	return nil
}

type normalSplitCacheQuotaStep struct {
	name   string
	node   normalSplitNode
	target control.Uint64
}

func normalSplitCacheQuotaSteps(v normalSplitQuotaOriginal) []normalSplitCacheQuotaStep {
	c := v.CacheAllocation
	p := normalSplitCacheQuotaStep{"private", *v.Original.Private, c.TargetPrivateBytes}
	a := normalSplitCacheQuotaStep{"arrays", *v.Original.Arrays, v.TargetArraysBytes}
	n := normalSplitCacheQuotaStep{"normal", v.Original.Parent, v.Command.MemoryMaxBytes}
	if c.Phase == "reserve-peak" {
		return []normalSplitCacheQuotaStep{n, p, a}
	}
	return []normalSplitCacheQuotaStep{p, a, n}
}
func normalSplitCacheQuotaMatches(v normalSplitQuotaOriginal, now NormalSplitTopologySnapshot, done int) error {
	if v.validate() != nil || done < 0 || done > 3 || splitStable(v.Original, now) != nil || now.Private == nil || now.Arrays == nil ||
		!splitSameNode(*v.Original.Private, *now.Private) || !splitSameNode(*v.Original.Arrays, *now.Arrays) {
		return fmt.Errorf("P/A/N original geometry or stage drift")
	}
	wants := map[string]control.Uint64{"normal": v.Original.Parent.MemoryMaxBytes, "private": v.Original.Private.MemoryMaxBytes, "arrays": v.Original.Arrays.MemoryMaxBytes}
	for i, s := range normalSplitCacheQuotaSteps(v) {
		if i < done {
			wants[s.name] = s.target
		}
	}
	for _, pair := range []struct {
		name        string
		before, now normalSplitNode
	}{{"normal", v.Original.Parent, now.Parent}, {"private", *v.Original.Private, *now.Private}, {"arrays", *v.Original.Arrays, *now.Arrays}} {
		a, b := pair.before, pair.now
		if b.MemoryMaxBytes != wants[pair.name] || b.PidsMaxTasks != a.PidsMaxTasks || b.SwapMaxBytes != 0 || b.SwapCurrentBytes != 0 || !b.MemoryHighUnlimited || b.Controllers != a.Controllers {
			return fmt.Errorf("P/A/N original immutable control or phase cap drift")
		}
	}
	if !now.Arrays.Empty {
		return fmt.Errorf("P/A/N original helper still executes")
	}
	return nil
}

type normalSplitCacheQuotaKernel interface {
	normalSplitRead() (NormalSplitTopologySnapshot, error)
	normalSplitCacheQuotaWrite(string, normalSplitNode, control.Uint64) error
}

// 复用同一resource flock、原quota文件族/耐久map和上层state/Held交接。
// 普通Observe零写；显式replay只补同原prefix，允许write已发生但ack丢失的精确after。
func (g *Guard) normalSplitCacheQuotaLocked(ctx context.Context, s *lockedState, r *record, auth normalSplitQuotaAuthorization, mode string, disk normalSplitQuotaIO) (NormalSplitTopologySnapshot, error) {
	var zero NormalSplitTopologySnapshot
	fail := func(e error) (NormalSplitTopologySnapshot, error) { return zero, errors.Join(ErrUnknown, e) }
	v := auth.original
	if ctx == nil || ctx.Err() != nil || v.CacheAllocation == nil || v.validate() != nil || auth.check == nil ||
		mode != "apply" && mode != "observe" && mode != "replay" || disk.create == nil || disk.syncFile == nil || disk.syncDir == nil {
		return fail(fmt.Errorf("P/A/N original authority or action missing"))
	}
	k, ok := g.kernel.(normalSplitCacheQuotaKernel)
	if !ok {
		return fail(fmt.Errorf("P/A/N kernel backend missing"))
	}
	check := func() error {
		if e := ctx.Err(); e != nil {
			return e
		}
		if e := auth.check(ctx, s, r, v); e != nil {
			return e
		}
		return g.rejectArrayPendingLocked(s, r)
	}
	if e := check(); e != nil {
		return fail(e)
	}
	key := normalSplitQuotaKey(v)
	j := g.normalSplitQuotaJournal()
	keys, e := normalSplitQuotaKeys(s)
	if e != nil {
		return fail(e)
	}
	exists := false
	for _, other := range keys {
		if other == key {
			exists = true
			continue
		}
		old, n, w, e := normalSplitQuotaRead(s, other)
		if e != nil || n != normalSplitQuotaCompleteCount(old) {
			return fail(fmt.Errorf("another original quota is unknown: %v", e))
		}
		if _, ok := j.durable.Load(w); !ok {
			return fail(fmt.Errorf("original ancestor lacks durability"))
		}
		if old.Command.Identity != v.Command.Identity || old.Command.IssuerEpoch > v.Command.IssuerEpoch || old.Command.Revision >= v.Command.Revision {
			return fail(fmt.Errorf("P/A/N original revision or owner regressed"))
		}
	}
	old, count, w, e := normalSplitQuotaRead(s, key)
	if e != nil {
		return fail(e)
	}
	stages := normalSplitQuotaStageList(v)
	if exists {
		if !reflect.DeepEqual(old, v) {
			return fail(fmt.Errorf("P/A/N replay changed original intent"))
		}
		if count < len(stages) && mode != "replay" {
			return fail(fmt.Errorf("P/A/N pending requires exact explicit replay"))
		}
		if count == len(stages) {
			if _, ok := j.durable.Load(w); ok {
				now, e := k.normalSplitRead()
				if e != nil {
					return fail(e)
				}
				if e = normalSplitCacheQuotaMatches(v, now, 3); e != nil {
					return fail(e)
				}
				return now, nil
			}
			if mode != "replay" {
				return fail(fmt.Errorf("visible P/A/N completion is not durability"))
			}
		}
	} else if mode != "apply" {
		return fail(fmt.Errorf("unrecorded P/A/N cannot observe or replay"))
	}
	if mode == "observe" {
		return fail(fmt.Errorf("P/A/N original completion absent"))
	}
	appendStage := func(i int) error {
		prev := ""
		if i > 0 {
			_, n, w, e := normalSplitQuotaRead(s, key)
			if e != nil || n != i {
				return errors.Join(e, ErrUnknown)
			}
			prev = w.SHA[i-1]
		}
		raw, e := json.Marshal(normalSplitQuotaEntry{3, normalSplitQuotaEntryScope(v), stages[i], v, prev})
		if e != nil {
			return e
		}
		return disk.create(s, normalSplitQuotaName(key, stages[i]), raw)
	}
	if !exists {
		now, e := k.normalSplitRead()
		if e != nil {
			return fail(e)
		}
		if e = normalSplitCacheQuotaMatches(v, now, 0); e != nil {
			return fail(e)
		}
		if e = check(); e != nil {
			return fail(e)
		}
		if e = appendStage(0); e != nil {
			return fail(e)
		}
		count = 1
	}
	for step, action := range normalSplitCacheQuotaSteps(v) {
		if count >= step+2 {
			continue
		}
		if e = check(); e != nil {
			return fail(e)
		}
		for i := 0; i < count; i++ {
			if e = disk.syncFile(s, normalSplitQuotaName(key, stages[i])); e != nil {
				return fail(e)
			}
		}
		if e = disk.syncDir(s); e != nil {
			return fail(e)
		}
		now, e := k.normalSplitRead()
		if e != nil {
			return fail(e)
		}
		before := normalSplitCacheQuotaMatches(v, now, step)
		after := normalSplitCacheQuotaMatches(v, now, step+1)
		if before != nil && after != nil {
			return fail(fmt.Errorf("P/A/N partial cap is neither exact original before nor after"))
		}
		if before == nil {
			current := now.Parent.MemoryCurrentBytes
			if action.name == "private" {
				current = now.Private.MemoryCurrentBytes
			}
			if action.name == "arrays" {
				current = now.Arrays.MemoryCurrentBytes
			}
			if current > action.target {
				return fail(fmt.Errorf("P/A/N charged bytes exceed target; not a source proof"))
			}
			if action.node.MemoryMaxBytes != action.target {
				if e = k.normalSplitCacheQuotaWrite(action.name, action.node, action.target); e != nil {
					return fail(e)
				}
			}
		}
		now, e = k.normalSplitRead()
		if e != nil {
			return fail(e)
		}
		if e = normalSplitCacheQuotaMatches(v, now, step+1); e != nil {
			return fail(e)
		}
		if e = check(); e != nil {
			return fail(e)
		}
		if e = appendStage(step + 1); e != nil {
			return fail(e)
		}
		count = step + 2
	}
	if e = check(); e != nil {
		return fail(e)
	}
	now, e := k.normalSplitRead()
	if e != nil {
		return fail(e)
	}
	if e = normalSplitCacheQuotaMatches(v, now, 3); e != nil {
		return fail(e)
	}
	if count == 4 {
		if e = appendStage(4); e != nil {
			return fail(e)
		}
	}
	_, count, before, e := normalSplitQuotaRead(s, key)
	if e != nil || count != len(stages) {
		return fail(errors.Join(e, ErrUnknown))
	}
	j.durable.Delete(before)
	for _, stage := range stages {
		if e = disk.syncFile(s, normalSplitQuotaName(key, stage)); e != nil {
			return fail(e)
		}
	}
	if e = disk.syncDir(s); e != nil {
		return fail(e)
	}
	_, n, after, e := normalSplitQuotaRead(s, key)
	if e != nil || n != count || after != before {
		return fail(errors.Join(e, fmt.Errorf("P/A/N original prefix changed during fsync")))
	}
	j.durable.Store(after, struct{}{})
	return now, nil
}
