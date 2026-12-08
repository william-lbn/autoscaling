package owner

import (
	"context"
	"fmt"

	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
	"github.com/neondatabase/autoscaling/pkg/dsga/journal"
)

// The planning read only accepts the existing durable dispatch checkpoint.
// A restart or a concurrently advanced checkpoint invalidates the result.
func (worker *PGWorker) controlPrewarmProviderPlan(ctx context.Context, snapshot *journal.Snapshot, key control.Key) (*control.PrewarmProviderPlan, error) {
	original, err := snapshot.Prewarm()
	if err != nil {
		return nil, err
	}
	if original == nil || (original.Phase != "dispatch_pending" && original.Phase != control.PrewarmProviderPlanning) ||
		original.Intent.Key != key || key.IssuerEpoch != worker.session.Actor().Epoch {
		return nil, fmt.Errorf("prewarm plan requires the original pending owner checkpoint")
	}
	if err = worker.session.Check(ctx); err != nil {
		return nil, err
	}
	plan, err := worker.client.PrewarmProviderPlan(ctx, original.Intent)
	if err != nil {
		return nil, err
	}
	if err = worker.session.Check(ctx); err != nil {
		return nil, err
	}
	latest, err := worker.session.store.Load(ctx)
	if err != nil {
		return nil, err
	}
	stored, err := latest.Prewarm()
	if err != nil || stored == nil || *stored != *original {
		return nil, fmt.Errorf("prewarm provider plan changed original owner checkpoint")
	}
	return &plan, nil
}

// The existing serial Owner handles the manual lifecycle step. A lost first
// reply is followed by status using the same immutable key and Compute process.
func (worker *PGWorker) controlPrewarm(ctx context.Context, snapshot *journal.Snapshot, action control.CoordinationAction, key control.Key) (*control.PrewarmCheckpoint, error) {
	current, err := snapshot.Prewarm()
	if err != nil {
		return nil, err
	}
	prepare := action == control.CoordinationPrepareScopedPrewarm
	start := (prepare || action == control.CoordinationStartPrewarm) && (current == nil || current.Intent.Key != key)
	if !start && (current == nil || current.Intent.Key != key) {
		return nil, fmt.Errorf("original prewarm task is unknown")
	}
	if !start && current.Phase == control.PrewarmProviderPlanning {
		if prepare || action == control.CoordinationStatusPrewarm {
			return current, nil
		}
		return current, fmt.Errorf("original scoped prewarm requires the provider authorization workflow")
	}
	if !start && prepare {
		return current, fmt.Errorf("original legacy prewarm cannot be changed to scoped prewarm")
	}
	if !start && current.Phase == "local_exited" {
		return current, nil
	}
	if start {
		state := snapshot.State()
		if worker.suspensionOperation != "" || worker.qualification == nil || state.Active != nil || state.MigrationBlocksResources() ||
			state.ServiceClosure != nil || current != nil && current.Phase != "local_exited" {
			return nil, fmt.Errorf("original prewarm cannot start while the owner is busy or unqualified")
		}
		if worker.host == nil {
			return nil, fmt.Errorf("original prewarm requires the Host budget reader")
		}
		pg, err := worker.client.Memory(ctx)
		if err != nil || !pg.Observed.AdmissionOpen || pg.Observed.IssuerFloorEpoch != worker.session.Actor().Epoch {
			return nil, fmt.Errorf("original PG admission is not confirmed open for prewarm")
		}
		origin, err := worker.client.PrewarmOrigin(ctx)
		if err != nil {
			return nil, err
		}
		if err := worker.host.ConfirmPrewarmBacking(ctx, snapshot, key); err != nil {
			return nil, fmt.Errorf("original prewarm backing is unconfirmed: %w", err)
		}
		current = &control.PrewarmCheckpoint{ProtocolVersion: 1, Incarnation: worker.session.store.Binding().Incarnation,
			Intent: control.PrewarmIntent{ProtocolVersion: 1, Origin: origin.Origin, Key: key}, Phase: "dispatch_pending"}
		if prepare {
			current.Phase = control.PrewarmProviderPlanning
		}
		snapshot, err = worker.session.store.SavePrewarm(ctx, snapshot, worker.session.Actor(), *current)
		if err != nil {
			return nil, err
		}
		if prepare {
			return current, nil
		}
	}
	cancel := action == control.CoordinationCancelPrewarm
	if cancel && current.Phase != "cancel_pending" && current.Phase != "stop_requested" {
		current.Phase = "cancel_pending"
		snapshot, err = worker.session.store.SavePrewarm(ctx, snapshot, worker.session.Actor(), *current)
		if err != nil {
			return nil, err
		}
	}
	if err := worker.session.Check(ctx); err != nil {
		return nil, err
	}
	var fact control.PrewarmReceipt
	switch {
	case start:
		fact, err = worker.client.StartPrewarm(ctx, current.Intent)
	case cancel:
		fact, err = worker.client.CancelPrewarm(ctx, current.Intent)
	default:
		fact, err = worker.client.PrewarmStatus(ctx, current.Intent)
	}
	if err != nil {
		return current, err
	}
	if fact.State == current.Phase ||
		((current.Phase == "cancel_pending" || current.Phase == "stop_requested") && (fact.State == "admitted" || fact.State == "running")) {
		return current, nil
	}
	if err := worker.session.Check(ctx); err != nil {
		return nil, err
	}
	latest, err := worker.session.store.Load(ctx)
	if err != nil {
		return nil, err
	}
	stored, err := latest.Prewarm()
	if err != nil || stored == nil || *stored != *current {
		return nil, fmt.Errorf("the original prewarm checkpoint changed while reading Compute")
	}
	next := *current
	next.Phase = fact.State
	if _, err := worker.session.store.SavePrewarm(ctx, latest, worker.session.Actor(), next); err != nil {
		return current, err
	}
	return &next, nil
}
