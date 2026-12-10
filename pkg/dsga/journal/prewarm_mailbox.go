package journal

import (
	"context"
	"encoding/json"
	"fmt"

	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
	"github.com/neondatabase/autoscaling/pkg/util/patch"
)

// PublishPrewarmReply compares the exact pending command and current Owner in
// the same VM CAS. It cannot remove or replace the original command or budget.
func (store *Store) PublishPrewarmReply(ctx context.Context, actor Owner, pending string, reply control.PrewarmOwnerReply) error {
	fresh, err := store.Load(ctx)
	if err != nil {
		return err
	}
	if !fresh.Dispatchable() || fresh.model.Owner != actor || fresh.model.PGInstance == nil ||
		control.CoordinationBinding(*fresh.model.PGInstance) != reply.Instance || reply.OwnerEpoch != actor.Epoch {
		return fmt.Errorf("prewarm reply lost its original Owner or PG instance")
	}
	if len(pending) == 0 || fresh.vm.Annotations[control.PrewarmCommandAnnotation] != pending {
		return fmt.Errorf("original prewarm command changed before reply")
	}
	body, err := json.Marshal(reply)
	if err != nil || len(body) > 8192 {
		return fmt.Errorf("original prewarm reply exceeds its bound")
	}
	if old := fresh.vm.Annotations[control.PrewarmReplyAnnotation]; old == string(body) {
		return nil
	}
	main := fresh.vm.Annotations[control.JournalAnnotation]
	operations := []patch.Operation{
		{Op: patch.OpTest, Path: "/metadata/uid", Value: fresh.vm.UID},
		{Op: patch.OpTest, Path: "/metadata/resourceVersion", Value: fresh.vm.ResourceVersion},
		{Op: patch.OpTest, Path: "/metadata/annotations/" + patch.PathEscape(control.ModeAnnotation), Value: "1:" + store.binding.Incarnation},
		{Op: patch.OpTest, Path: "/metadata/annotations/" + patch.PathEscape(control.JournalAnnotation), Value: main},
		{Op: patch.OpTest, Path: "/metadata/annotations/" + patch.PathEscape(control.PrewarmCommandAnnotation), Value: pending},
		{Op: patch.OpAdd, Path: "/metadata/annotations/" + patch.PathEscape(control.PrewarmReplyAnnotation), Value: string(body)},
	}
	next, err := store.write(ctx, operations, fresh.model, main)
	if err != nil {
		return err
	}
	if next.vm.Annotations[control.PrewarmCommandAnnotation] != pending ||
		next.vm.Annotations[control.PrewarmReplyAnnotation] != string(body) {
		return &UnconfirmedWrite{Err: fmt.Errorf("original prewarm reply remains unconfirmed")}
	}
	return nil
}
