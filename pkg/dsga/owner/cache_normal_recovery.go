package owner

import (
	"context"
	"encoding/json"
	"fmt"
	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
	"github.com/neondatabase/autoscaling/pkg/dsga/budget"
	"github.com/neondatabase/autoscaling/pkg/dsga/journal"
	"github.com/neondatabase/autoscaling/pkg/dsga/pgexec"
	"github.com/neondatabase/autoscaling/pkg/dsga/resourceguard"
	"reflect"
	"time"
)

// This selects only the original durable body. No discovery value, current PG
// sample, caller-supplied limit or new issuer may replace the accepted intent.
func retainedCacheNormalEnvelope(m journal.Model, id resourceguard.Identity, epoch control.Uint64) (*resourceguard.NormalQuotaEnvelope, error) {
	if m.Active == nil || m.Active.AllocationPlan == nil || m.Active.AllocationPlan.ProtocolVersion != 2 {
		return nil, nil
	}
	if m.Validate() != nil || m.ResourceIdentity == nil || *m.ResourceIdentity != id || epoch < m.Owner.Epoch {
		return nil, fmt.Errorf("cache PAN recovery lost original Model/Guest")
	}
	op := m.Active
	if step := op.Cleanup; step != nil && step.Phase == journal.Unconfirmed {
		c, err := originalCacheAbortBeforePGCleanup(m)
		if err != nil {
			return nil, err
		}
		v := c.CacheBeforePG.Root
		if v.Command.Identity != id || v.Command.IssuerEpoch > epoch {
			return nil, fmt.Errorf("cache cancellation original Root binding changed")
		}
		return &v, nil
	}
	for _, s := range op.Steps {
		if s.Phase != journal.Unconfirmed {
			continue
		}
		if s.Action == journal.ReserveCacheNormal || s.Action == journal.SettleCacheNormal {
			v, e := op.NormalCacheCommand(s)
			if e != nil || s.DispatchedBy == nil || s.DispatchedBy.Epoch != v.Command.IssuerEpoch || v.Command.IssuerEpoch > epoch || v.Command.Identity != id {
				return nil, fmt.Errorf("cache PAN original dispatch changed")
			}
			return &v, nil
		}
		if s.Action == journal.GuestReady {
			v, e := op.SettledCacheNormalEnvelope()
			if e != nil || s.DispatchedBy == nil || s.DispatchedBy.Epoch != v.Command.IssuerEpoch || v.Command.IssuerEpoch > epoch || v.Command.Identity != id {
				return nil, fmt.Errorf("cache GuestReady lost original settled PAN")
			}
			var c resourceguard.Command
			if json.Unmarshal(s.Command, &c) != nil || !reflect.DeepEqual(c, v.Command) {
				return nil, fmt.Errorf("cache GuestReady original command differs from saved PAN")
			}
			return &v, nil
		}
	}
	return nil, nil
}

// 新取消与普通 reserve/settle 的原文选择分开；返回值来自完整 Cleanup，
// 不用当前 PG/Root 读回重建或替换原 envelope。
func originalCacheAbortBeforePGCleanup(m journal.Model) (budget.ReconciledAbortCommand, error) {
	var c budget.ReconciledAbortCommand
	if m.Active == nil || m.Active.Cleanup == nil || m.Active.Cleanup.DispatchedBy == nil ||
		json.Unmarshal(m.Active.Cleanup.Command, &c) != nil || c.ProtocolVersion != 3 || c.CacheBeforePG == nil ||
		c.ValidateFor(m.Active.Cleanup.DispatchedBy.Epoch) != nil || m.CheckReconciledPlan(c) != nil {
		return c, fmt.Errorf("cache cancellation lost complete original Cleanup execution body")
	}
	return c, nil
}

func (w *PGWorker) recoverCacheNormalOriginal(ctx context.Context, key control.Key, mode string) (bool, pgexec.Progress, error) {
	s, e := w.session.store.Load(ctx)
	if e != nil {
		return true, pgexec.AwaitingFact, e
	}
	m := s.State()
	if m.Active == nil || m.Active.AllocationPlan == nil || m.Active.AllocationPlan.ProtocolVersion != 2 {
		return false, pgexec.ExternalStep, nil
	}
	if key.Validate() != nil || m.Owner != w.session.Actor() || m.Active.Request.Key != key || m.ResourceIdentity == nil || w.resourceOwner == nil {
		return true, pgexec.AwaitingFact, fmt.Errorf("cache PAN original recovery key or Owner changed")
	}
	v, e := retainedCacheNormalEnvelope(m, *m.ResourceIdentity, m.Owner.Epoch)
	if e != nil {
		return true, pgexec.AwaitingFact, e
	}
	if v == nil {
		return false, pgexec.ExternalStep, nil
	}
	var step *journal.Step
	cancel := v.Phase == resourceguard.CacheCancelBeforePGRetainParentPhase
	if cancel {
		step = m.Active.Cleanup
	}
	for i := range m.Active.Steps {
		if cancel {
			break
		}
		s := &m.Active.Steps[i]
		if s.Phase == journal.Unconfirmed && (s.Action == journal.ReserveCacheNormal || s.Action == journal.SettleCacheNormal) {
			step = s
			break
		}
	}
	if step == nil {
		return false, pgexec.ExternalStep, nil
	} // original GuestReady remains with resourceexec.
	root := w.resourceOwner.client
	if e = root.RetainNormalQuota(*v); e != nil {
		return true, pgexec.AwaitingFact, e
	}
	switch mode {
	case "confirm", "recover":
		_, e = root.RecoverNormalQuota(ctx, *v)
	case "replay":
		if cancel {
			if step != m.Active.Cleanup || step.Phase != journal.Unconfirmed || !m.Active.AbortRequested ||
				m.Active.Origin != m.Owner || step.DispatchedBy == nil || *step.DispatchedBy != m.Owner || !cacheAbortReplayClosure(m) {
				return true, pgexec.AwaitingFact, fmt.Errorf("cache cancellation replay cannot replace original dispatcher or service boundary")
			}
		} else if m.Active.Origin != m.Owner || step.DispatchedBy == nil || *step.DispatchedBy != m.Owner || m.Active.AbortRequested || m.Active.Cleanup != nil || m.ServiceClosure != nil || uint64(time.Now().UnixMilli()) >= uint64(m.Active.Request.DeadlineUnixMillis) {
			return true, pgexec.AwaitingFact, fmt.Errorf("cache PAN replay cannot rebind issuer, cancellation or expired original")
		}
		_, e = root.ReplayNormalQuota(ctx, *v)
	default:
		return true, pgexec.AwaitingFact, fmt.Errorf("unsupported original cache PAN recovery mode")
	}
	if e != nil {
		return true, pgexec.AwaitingFact, e
	}
	latest, e := w.session.store.Load(ctx)
	if e != nil {
		return true, pgexec.AwaitingFact, e
	}
	current := latest.State()
	again, e := retainedCacheNormalEnvelope(current, *m.ResourceIdentity, m.Owner.Epoch)
	if e != nil || latest.ResourceVersion() != s.ResourceVersion() || current.Owner != m.Owner || current.Active == nil || !reflect.DeepEqual(*current.Active, *m.Active) || again == nil || !reflect.DeepEqual(*again, *v) {
		return true, pgexec.AwaitingFact, resourceguard.ErrUnknown
	}
	if mode == "confirm" {
		return true, pgexec.AwaitingFact, w.session.Check(ctx)
	}
	if cancel {
		// 独立关闭仍冻结原 Active/Unknown，不在这里 Record/Finish。只有
		// 后续实际 Root/native proof 的独立服务恢复能够承接其预算。
		if current.ServiceClosure != nil {
			return true, pgexec.AwaitingFact, w.session.Check(ctx)
		}
		progress, err := w.admission.Advance(ctx)
		return true, progress, err
	}
	// Recover/replay acknowledgement is not outer completion. The normal observer
	// repeats original source, actual Root, Outside and CAS checks before Record.
	progress, e := w.advanceCacheNormal(ctx, latest, *step)
	return true, progress, e
}

func cacheAbortReplayClosure(m journal.Model) bool {
	c := m.ServiceClosure
	return c == nil || c.Reason == "cleanup_source_unconfirmed" && !c.Pending() && c.Original == nil &&
		c.Reopen == nil && c.CleanupRecovery == nil && c.Rearm == nil
}

// RecoverCacheNormalDurabilityBeforeDiscovery is the explicit same-key escape
// from a restarted Guard's state-409 / PG-worker-construction dependency cycle.
// Config is the original trusted Agent Root config, just as NewResourceWorker;
// the management selector is only Key. It performs original metadata recovery,
// never replays kernel writes, records the outer step or releases budget. A C3
// takeover first fences the original Guest at this authenticated Session epoch;
// only then may Root explicitly confirm already-applied targets by metadata.
func (s *Session) RecoverCacheNormalDurabilityBeforeDiscovery(ctx context.Context, cfg resourceguard.ClientConfig, key control.Key) (resourceguard.NormalQuotaEvidence, error) {
	var zero resourceguard.NormalQuotaEvidence
	if e := s.Check(ctx); e != nil {
		return zero, e
	}
	call, cancel := s.coupledContext(ctx)
	defer cancel()
	snapshot, e := s.store.Load(call)
	if e != nil {
		return zero, e
	}
	m := snapshot.State()
	if key.Validate() != nil || !snapshot.Dispatchable() || m.Owner != s.Actor() || m.Active == nil || m.Active.Request.Key != key || m.ResourceIdentity == nil || cfg.Token == nil || cfg.Identity.VMUID != string(s.binding.VMUID) || cfg.Identity.ComputeInstanceID != m.ResourceIdentity.ComputeInstanceID || (cfg.IssuerEpoch != 0 && cfg.IssuerEpoch != m.Owner.Epoch) {
		return zero, fmt.Errorf("cache metadata recovery lost fixed original session/config")
	}
	if (cfg.Identity.GuestBootID != "" || cfg.Identity.CgroupDevice != 0 || cfg.Identity.CgroupInode != 0) && cfg.Identity != *m.ResourceIdentity {
		return zero, fmt.Errorf("cache metadata recovery cannot adopt a different Guest")
	}
	v, e := retainedCacheNormalEnvelope(m, *m.ResourceIdentity, m.Owner.Epoch)
	if e != nil || v == nil {
		return zero, fmt.Errorf("no complete original PAN WAL for metadata recovery")
	}
	cfg.Context = s.ctx
	cfg.Identity = *m.ResourceIdentity
	cfg.IssuerEpoch = m.Owner.Epoch
	if cfg.Pending != nil && !reflect.DeepEqual(*cfg.Pending, v.Command) {
		return zero, fmt.Errorf("cache metadata recovery cannot replace SDK pending")
	}
	cfg.Pending = &v.Command
	token := cfg.Token
	cfg.Token = func(ctx context.Context) (string, error) {
		if e := s.Check(ctx); e != nil {
			return "", e
		}
		return token(ctx)
	}
	client, e := resourceguard.NewClient(cfg)
	if e != nil {
		return zero, e
	}
	defer client.CloseIdleConnections()
	return s.recoverCacheNormalDurabilityAtSnapshot(call, client, snapshot, v)
}

// 两个正式管理入口共用同一验证/执行体。client 必须已由此 Session 创建，
// 原 pending 与 snapshot 原文逐字段相等；受限启动 actor 继续持有原 SDK。
func (s *Session) recoverCacheNormalDurabilityAtSnapshot(call context.Context, client *resourceguard.Client, snapshot *journal.Snapshot, v *resourceguard.NormalQuotaEnvelope) (out resourceguard.NormalQuotaEvidence, resultErr error) {
	var zero resourceguard.NormalQuotaEvidence
	m := snapshot.State()
	id, epoch := client.Binding()
	if !snapshot.Dispatchable() || m.Owner != s.Actor() || m.Active == nil || m.ResourceIdentity == nil || *m.ResourceIdentity != id || epoch != m.Owner.Epoch || v == nil {
		return zero, resourceguard.ErrUnknown
	}
	again, e := retainedCacheNormalEnvelope(m, id, epoch)
	if e != nil || again == nil || !reflect.DeepEqual(*again, *v) {
		return zero, resourceguard.ErrUnknown
	}
	if e = s.Check(call); e != nil {
		return zero, e
	}
	if e = client.RetainNormalQuota(*v); e != nil {
		return zero, e
	}
	defer func() {
		// SDK 的 RPC 成功不能清掉其后 RV/Lease 失败的本地未知。原 WAL
		// 未变时可继续显式确认；不同 pending 的 Retain 仍保守拒绝覆盖。
		if resultErr != nil {
			_ = client.RetainNormalQuota(*v)
		}
	}()
	if v.Phase == resourceguard.CacheCancelBeforePGRetainParentPhase && v.Command.IssuerEpoch < m.Owner.Epoch {
		// 原 key/body 和 pending 均不变；只推进同一原 Guest 的 floor，
		// 封住旧 Owner 迟到写。显式 metadata recover 不据此重写任何 cap。
		if e = client.Fence(call); e != nil {
			return zero, e
		}
	}
	fact, e := client.RecoverNormalQuota(call, *v)
	if e != nil {
		return zero, e
	}
	if v.Phase == resourceguard.CacheCancelBeforePGRetainParentPhase {
		c, err := originalCacheAbortBeforePGCleanup(m)
		if err != nil {
			return zero, err
		}
		e = c.MatchCacheAbortBeforePGRoot(fact)
	} else {
		e = m.Active.AllocationPlan.MatchNormalQuota(*v, fact)
	}
	if e != nil {
		return zero, e
	}
	latest, e := s.store.Load(call)
	if e != nil {
		return zero, e
	}
	current := latest.State()
	again, e = retainedCacheNormalEnvelope(current, *m.ResourceIdentity, m.Owner.Epoch)
	if e != nil || latest.ResourceVersion() != snapshot.ResourceVersion() || current.Owner != m.Owner || again == nil || !reflect.DeepEqual(*again, *v) {
		return zero, resourceguard.ErrUnknown
	}
	return fact, s.Check(call)
}
