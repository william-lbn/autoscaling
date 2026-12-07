package owner

import (
	"context"
	"fmt"
	"reflect"

	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
	"github.com/neondatabase/autoscaling/pkg/dsga/journal"
	"github.com/neondatabase/autoscaling/pkg/dsga/resourceguard"
)

// 原 Model 是唯一选择来源。zero-boot 管理绑定只定位原 VM/Compute，
// 原 PG boot/原 issuer/完整 C3 envelope 仍逐项取自未完成 Cleanup WAL。
func originalCacheCancelMetadata(m journal.Model, id resourceguard.Identity, actor journal.Owner, key control.Key) (*resourceguard.NormalQuotaEnvelope, error) {
	if key.Validate() != nil || m.Owner != actor || m.Active == nil || m.Active.Request.Key != key ||
		m.ResourceIdentity == nil || *m.ResourceIdentity != id || m.PGInstance == nil || *m.PGInstance != key.Instance {
		return nil, fmt.Errorf("cache metadata selection lost original owner, key or Guest")
	}
	v, err := retainedCacheNormalEnvelope(m, id, actor.Epoch)
	if err != nil || v == nil || v.Phase != resourceguard.CacheCancelBeforePGRetainParentPhase {
		return nil, fmt.Errorf("cache metadata selection requires complete original C3 Cleanup")
	}
	return v, nil
}

// 仅由原 ResourceWorker 的串行管理 actor 调用。普通轮询/constructor
// 不调用此方法。它只确认已实际应用的原目标并恢复 metadata 耐久见证，
// 始终保留原 Cleanup/CapacityHeld 与全部父预算，由后续独立实际证据结算。
func (w *ResourceWorker) confirmCacheCancelMetadata(ctx context.Context, key control.Key) (resourceguard.NormalQuotaEvidence, error) {
	var zero resourceguard.NormalQuotaEvidence
	if err := w.session.Check(ctx); err != nil {
		return zero, err
	}
	call, cancel := w.session.coupledContext(ctx)
	defer cancel()
	snapshot, err := w.session.store.Load(call)
	if err != nil {
		return zero, err
	}
	id, epoch := w.client.Binding()
	if !snapshot.Dispatchable() || epoch != w.session.Actor().Epoch || w.client.PendingHeldRepair() != nil {
		return zero, resourceguard.ErrUnknown
	}
	v, err := originalCacheCancelMetadata(snapshot.State(), id, w.session.Actor(), key)
	if err != nil {
		return zero, err
	}
	if pending := w.client.Pending(); pending != nil && !reflect.DeepEqual(*pending, v.Command) {
		return zero, resourceguard.ErrUnknown
	}
	w.cacheMetadataPending.Store(true)
	ready := false
	defer func() {
		if !ready {
			_ = w.client.RetainNormalQuota(*v)
		}
	}()
	fact, err := w.session.recoverCacheNormalDurabilityAtSnapshot(call, w.client, snapshot, v)
	if err != nil {
		return zero, err
	}
	// RPC 元数据成功后仍须普通状态读回确认实际 Root、能力及当前 floor。
	// 丢回复/来源变化时继续受限等待，不能直接把 metadata 当业务完成。
	view, err := w.client.InspectState(call)
	if err != nil {
		return zero, err
	}
	if view.Identity != id || view.IssuerFloorEpoch != epoch || view.NormalQuotaProtocolVersion != 3 ||
		view.CacheCancellationProtocolVersion != resourceguard.CacheCancellationProtocolVersion || view.Held == nil || !reflect.DeepEqual(*view.Held, v.Command) {
		return zero, resourceguard.ErrUnknown
	}
	if _, err := view.ConfirmedLimits(); err != nil {
		return zero, err
	}
	latest, err := w.session.store.Load(call)
	if err != nil {
		return zero, err
	}
	if latest.ResourceVersion() != snapshot.ResourceVersion() || !reflect.DeepEqual(latest.State(), snapshot.State()) {
		return zero, resourceguard.ErrUnknown
	}
	if err := w.session.Check(call); err != nil {
		return zero, err
	}
	ready = true
	w.cacheMetadataPending.Store(false)
	return fact, nil
}
