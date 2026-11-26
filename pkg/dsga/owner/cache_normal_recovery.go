package owner

import (
	"context"
	"encoding/json"
	"fmt"
	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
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
	for i := range m.Active.Steps {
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
		if m.Active.Origin != m.Owner || step.DispatchedBy == nil || *step.DispatchedBy != m.Owner || m.Active.AbortRequested || m.Active.Cleanup != nil || m.ServiceClosure != nil || uint64(time.Now().UnixMilli()) >= uint64(m.Active.Request.DeadlineUnixMillis) {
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
	// Recover/replay acknowledgement is not outer completion. The normal observer
	// repeats original source, actual Root, Outside and CAS checks before Record.
	progress, e := w.advanceCacheNormal(ctx, latest, *step)
	return true, progress, e
}

// RecoverCacheNormalDurabilityBeforeDiscovery is the explicit same-key escape
// from a restarted Guard's state-409 / PG-worker-construction dependency cycle.
// Config is the original trusted Agent Root config, just as NewResourceWorker;
// the management selector is only Key. It performs original metadata recovery,
// never fences, replays kernel writes, records the outer step or releases budget.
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
	if e = client.RetainNormalQuota(*v); e != nil {
		return zero, e
	}
	fact, e := client.RecoverNormalQuota(call, *v)
	if e != nil {
		return zero, e
	}
	if e = m.Active.AllocationPlan.MatchNormalQuota(*v, fact); e != nil {
		return zero, e
	}
	latest, e := s.store.Load(call)
	if e != nil {
		return zero, e
	}
	current := latest.State()
	again, e := retainedCacheNormalEnvelope(current, *m.ResourceIdentity, m.Owner.Epoch)
	if e != nil || latest.ResourceVersion() != snapshot.ResourceVersion() || current.Owner != m.Owner || again == nil || !reflect.DeepEqual(*again, *v) {
		return zero, resourceguard.ErrUnknown
	}
	return fact, s.Check(call)
}
