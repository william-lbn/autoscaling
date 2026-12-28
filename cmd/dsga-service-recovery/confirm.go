package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"reflect"

	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
	"github.com/neondatabase/autoscaling/pkg/dsga/journal"
)

// 调用方先对两份原件执行 Model.Validate，并用 recoverySelector 核定写前选择。
// 此处只比对同一 Owner 的两份已验证记录，不派发命令，也不证明服务持续可用。
func confirmRecovery(before, after *journal.Model) error {
	if before == nil || after == nil || before.PGInstance == nil || after.PGInstance == nil ||
		*before.PGInstance != *after.PGInstance || before.Owner != after.Owner ||
		before.Active != nil || after.Active != nil || after.ServiceClosure != nil {
		return errors.New("recovery identity or state changed")
	}
	c, l := before.ServiceClosure, after.ServiceLifecycle
	if c == nil || c.Reason != "idle_source_unconfirmed" || c.SuspensionOperation != "" ||
		c.Pending() || c.Origin != before.Owner || c.Rearm != nil || c.RearmContinuation != nil ||
		l == nil || l.SafetyStage != "serving" || l.Origin != before.Owner || l.RecordedSequence != after.Sequence ||
		!recoveryCycleMatches(before.ServiceLifecycle, l) {
		return errors.New("missing original idle closure or serving cycle")
	}
	// Context 是去掉生命周期外层的冻结记录，不能作为新的顶层 Model 使用。
	var frozen struct {
		Sequence control.Uint64          `json:"sequence"`
		Closure  *journal.ServiceClosure `json:"service_closure"`
	}
	if json.Unmarshal(l.Context, &frozen) != nil || frozen.Closure == nil || frozen.Closure.Reopen == nil {
		return errors.New("missing frozen reopen")
	}
	r := frozen.Closure.Reopen
	if r.Origin != before.Owner || r.Phase != journal.Settled || r.Receipt == nil || r.Query ||
		r.Closing != nil || r.Rearm != nil || frozen.Sequence != r.RecordedSequence {
		return errors.New("unconfirmed or superseded opening")
	}
	// 冻结时只移除外层版本。此前的关闭、原未知及其接续必须全部保留。
	original, archived := *c, *frozen.Closure
	original.FormatVersion = 0
	original.Reopen, archived.Reopen, archived.Rearm = nil, nil, nil
	if !reflect.DeepEqual(original, archived) {
		return errors.New("original closure changed")
	}
	selected := c
	if old := c.Reopen; old != nil {
		if old.Origin != before.Owner || old.Rearm != nil || old.Closing == nil || old.Closing.Close == nil ||
			frozen.Closure.Rearm != nil || r.PriorClose == nil || r.Retired == nil {
			return errors.New("missing reclosure history")
		}
		selected = old.Closing.Close
	}
	actor, _, closed, _ := selected.Selection()
	want := closed
	want.Open, want.Revision = true, closed.Revision+1
	if selected.Pending() || selected.SuspensionOperation != "" || actor != before.Owner ||
		closed.Open || closed.IssuerEpoch != actor.Epoch || closed.Instance != *before.PGInstance ||
		want.Revision == 0 || r.Request != want || !r.Receipt.Confirms() ||
		!l.Current.ValidRead(want.Instance, actor.Epoch, false) || !l.Current.AtLeast(r.Before) {
		return errors.New("opening does not follow the selected close")
	}
	pg := l.Current.Snapshot()
	if !pg.AdmissionOpen || pg.AdmissionRevision != want.Revision || pg.CapacityGeneration != want.ExpectedCapacityGeneration ||
		!recoveryHistoryMatches(before, frozen.Closure, after.Sequence) {
		return errors.New("recovery evidence or sequence mismatch")
	}
	return nil
}

func recoveryCycleMatches(old, current *journal.ServiceLifecycle) bool {
	p := current.Previous
	if old == nil {
		return current.Cycle == 1 && p == nil
	}
	raw, err := json.Marshal(old)
	sum := sha256.Sum256(raw)
	return err == nil && old.SafetyStage == "closing" && current.Cycle > old.Cycle && current.Cycle == old.Cycle+1 &&
		p != nil && p.Cycle == old.Cycle && p.RecordedSequence == old.RecordedSequence &&
		p.EvidenceSHA256 == hex.EncodeToString(sum[:]) && reflect.DeepEqual(p.Current, old.Current)
}

// 原生期限模式多出一对 rearm 记录。硬预算模式没有这一对。
// 只认紧邻的意图、回执和完成记录；中间夹入其他变更时交回原单核查。
func recoveryHistoryMatches(before *journal.Model, frozen *journal.ServiceClosure, end control.Uint64) bool {
	r := frozen.Reopen
	n := before.Sequence
	timed := !r.Before.BudgetBound()
	if old := before.ServiceClosure.Reopen; old != nil {
		last := old.Closing.Close
		_, _, closed, _ := last.Selection()
		at := last.RecordedSequence
		if last.Continuation != nil {
			at = last.Continuation.RecordedSequence
		}
		var kept journal.ServiceReopen
		if r.Attempt <= old.Attempt || r.Attempt != old.Attempt+1 || *r.PriorClose != closed || r.PriorClosedAt != at ||
			json.Unmarshal(r.Retired.Context, &kept) != nil || (kept.Rearm != nil) != timed {
			return false
		}
		previous := *old
		var prior string
		if old.Retired != nil {
			prior = old.Retired.EvidenceSHA256
			previous.Retired = nil
		}
		if a := kept.Rearm; a != nil {
			if a.Origin != before.Owner || a.Phase != journal.Settled || a.Receipt == nil ||
				a.StartedSequence != n+1 || a.RecordedSequence != n+2 || kept.SafetyStage != "rearming" {
				return false
			}
			kept.Rearm, kept.SafetyStage = nil, old.SafetyStage
			n += 2
		}
		if r.Retired.PreviousSHA256 != prior || !reflect.DeepEqual(kept, previous) {
			return false
		}
	} else {
		if r.Attempt != 0 || r.PriorClose != nil || r.Retired != nil || (frozen.Rearm != nil) != timed {
			return false
		}
		if a := frozen.Rearm; a != nil {
			if a.Origin != before.Owner || a.Phase != journal.Settled || a.Receipt == nil ||
				a.StartedSequence != n+1 || a.RecordedSequence != n+2 {
				return false
			}
			n += 2
		}
	}
	return end > before.Sequence && r.StartedSequence == n+1 && r.RecordedSequence == n+2 && end == n+3
}
