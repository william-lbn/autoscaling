package journal

import (
	"context"
	"encoding/json"
	"fmt"

	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
	"github.com/neondatabase/autoscaling/pkg/util/patch"
)

const maxPrewarmCheckpointBytes = 2048

// Prewarm uses the same original VM CAS and Owner. Its independent bounded
// slot leaves the budget journal encoding usable by existing readers.
func (snapshot *Snapshot) Prewarm() (*control.PrewarmCheckpoint, error) {
	if snapshot == nil || snapshot.vm == nil {
		return nil, fmt.Errorf("prewarm requires the original journal snapshot")
	}
	raw, present := snapshot.vm.Annotations[control.PrewarmOwnerAnnotation]
	if !present {
		return nil, nil
	}
	var stored control.PrewarmCheckpoint
	if len(raw) > maxPrewarmCheckpointBytes || control.UnmarshalObject([]byte(raw), &stored) != nil || stored.Validate() != nil ||
		stored.Incarnation != snapshot.binding.Incarnation || snapshot.model.PGInstance == nil ||
		stored.Intent.Key.Instance != *snapshot.model.PGInstance || stored.Intent.Key.IssuerEpoch > snapshot.model.Owner.Epoch {
		return nil, fmt.Errorf("prewarm checkpoint lost its original VM and PG binding")
	}
	return &stored, nil
}

func permitsPrewarmTransition(old *control.PrewarmCheckpoint, next control.PrewarmCheckpoint) bool {
	if next.Validate() != nil {
		return false
	}
	initial := next.Phase == "dispatch_pending" || next.Phase == control.PrewarmProviderPlanning
	if old == nil {
		return initial
	}
	if next.Intent != old.Intent {
		before, after := old.Intent.Key, next.Intent.Key
		return old.Phase == "local_exited" && initial && before.OperationID != after.OperationID &&
			old.ProviderAuthorization() == (control.PrewarmProviderAuthorization{}) &&
			(after.IssuerEpoch > before.IssuerEpoch || after.IssuerEpoch == before.IssuerEpoch && after.Revision > before.Revision)
	}
	if old.Phase == control.PrewarmProviderPlanning && next.Phase == control.PrewarmProviderDispatchPending {
		return true
	}
	if next.ProviderAuthorization() != old.ProviderAuthorization() {
		return false
	}
	if next.Phase == old.Phase {
		// 相同阶段只能复用原值，禁止更改、抹去或为旧退出记录补填结果。
		return next == *old
	}
	switch old.Phase {
	case control.PrewarmProviderPlanning:
		return false
	case control.PrewarmProviderDispatchPending, "dispatch_pending", "admitted", "running":
		pending := old.Phase == control.PrewarmProviderDispatchPending || old.Phase == "dispatch_pending"
		return next.Phase == "local_exited" || next.Phase == "cancel_pending" || next.Phase == "stop_requested" ||
			pending && next.Phase == "admitted" || old.Phase != "running" && next.Phase == "running"
	case "cancel_pending":
		return next.Phase == "stop_requested" || next.Phase == "local_exited"
	case "stop_requested":
		return next.Phase == "local_exited"
	}
	return false
}

func (store *Store) SavePrewarm(ctx context.Context, snapshot *Snapshot, actor Owner, next control.PrewarmCheckpoint) (*Snapshot, error) {
	if snapshot == nil || snapshot.binding != store.binding || !snapshot.Dispatchable() || next.Validate() != nil ||
		actor != snapshot.model.Owner || next.Incarnation != snapshot.binding.Incarnation || snapshot.model.PGInstance == nil ||
		next.Intent.Key.Instance != *snapshot.model.PGInstance || next.Intent.Key.IssuerEpoch > actor.Epoch {
		return nil, fmt.Errorf("prewarm CAS does not match the original owner snapshot")
	}
	old, err := snapshot.Prewarm()
	if err != nil {
		return nil, err
	}
	if !permitsPrewarmTransition(old, next) {
		return nil, fmt.Errorf("prewarm cannot replace an unconfirmed task or bypass the original budget")
	}
	newEffect := old == nil || next.Intent != old.Intent ||
		old.Phase == control.PrewarmProviderPlanning && next.Phase == control.PrewarmProviderDispatchPending
	if newEffect &&
		(next.Intent.Key.IssuerEpoch != actor.Epoch || snapshot.model.Active != nil || snapshot.model.ServiceClosure != nil ||
			snapshot.model.MigrationBlocksResources() || snapshot.model.InitialHeld == nil && snapshot.model.BudgetHeld == nil && snapshot.model.CapacityHeld == nil) {
		return nil, fmt.Errorf("new prewarm effect requires the original owner and live budget")
	}
	encoded, err := json.Marshal(next)
	if err != nil {
		return nil, err
	}
	if len(encoded) > maxPrewarmCheckpointBytes {
		return nil, fmt.Errorf("prewarm checkpoint exceeds annotation limit")
	}
	main := snapshot.vm.Annotations[control.JournalAnnotation]
	operations := []patch.Operation{
		{Op: patch.OpTest, Path: "/metadata/uid", Value: snapshot.vm.UID},
		{Op: patch.OpTest, Path: "/metadata/resourceVersion", Value: snapshot.vm.ResourceVersion},
		{Op: patch.OpTest, Path: "/metadata/annotations/" + patch.PathEscape(control.ModeAnnotation), Value: "1:" + store.binding.Incarnation},
		{Op: patch.OpTest, Path: "/metadata/annotations/" + patch.PathEscape(control.JournalAnnotation), Value: main},
		{Op: patch.OpAdd, Path: "/metadata/annotations/" + patch.PathEscape(control.PrewarmOwnerAnnotation), Value: string(encoded)},
	}
	fresh, err := store.write(ctx, operations, snapshot.model, main)
	if err != nil {
		return nil, err
	}
	confirmed, err := fresh.Prewarm()
	if err != nil || confirmed == nil || *confirmed != next {
		return nil, &UnconfirmedWrite{Err: fmt.Errorf("original prewarm checkpoint is unconfirmed")}
	}
	return fresh, nil
}
