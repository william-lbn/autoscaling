package owner

import (
	"context"
	"crypto/ed25519"
	"time"

	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
	"github.com/neondatabase/autoscaling/pkg/dsga/journal"
)

// PrewarmIssuer resolves the trusted platform Worker's public key for the
// original VM. The source is deployment configuration and never raw metadata.
type PrewarmIssuer func(context.Context, *journal.Snapshot) (ed25519.PublicKey, error)

// SubmitScopedPrewarm runs one authenticated operation through the existing
// fair Owner loop. A native timeout only yields an unconfirmed receipt.
func (e *ControlEndpoint) SubmitScopedPrewarm(ctx context.Context, raw []byte, issuer PrewarmIssuer) (control.PrewarmOwnerReply, error) {
	var empty control.PrewarmOwnerReply
	if e.worker == nil || issuer == nil || len(raw) == 0 || len(raw) > 4096 {
		return empty, ErrControlUnavailable
	}
	ctx, cancel := context.WithTimeout(ctx, 120*time.Second)
	defer cancel()
	check, err := e.session.store.Load(ctx)
	if err != nil || !check.Dispatchable() || check.State().Owner != e.session.Actor() ||
		check.VirtualMachine().Annotations[control.PrewarmCommandAnnotation] != string(raw) {
		return empty, ErrControlUnavailable
	}
	key, err := issuer(ctx, check)
	if err != nil {
		return empty, ErrControlUnavailable
	}
	request, digest, err := control.VerifyPrewarmOwnerCommand(raw, key, time.Now())
	if err != nil || request.Incarnation != e.session.store.Binding().Incarnation ||
		request.Command.Instance != control.CoordinationBinding(e.instance) || request.Command.ExpectedOwnerEpoch != e.epoch {
		return empty, ErrControlUnavailable
	}
	if request.OriginalOrigin != "" {
		original, err := check.Prewarm()
		if err != nil || original == nil || original.Intent.Key != *request.Command.Key || original.Intent.Origin != request.OriginalOrigin {
			return empty, ErrControlUnavailable
		}
	}
	if err := e.session.Check(ctx); err != nil {
		return empty, err
	}
	submitCtx, expire := context.WithDeadline(ctx, time.Unix(int64(request.ExpiresAt), 0))
	defer expire()
	result, callErr := e.Submit(submitCtx, request.Command)
	reply := control.PrewarmOwnerReply{
		Operation: request.Operation, RequestSHA256: digest, Instance: request.Command.Instance,
		OwnerEpoch: request.Command.ExpectedOwnerEpoch,
	}
	if callErr != nil {
		reply.Unconfirmed = true
		return reply, nil
	}
	reply.Checkpoint = result.Prewarm
	reply.ProviderPlan = result.PrewarmPlan
	if err := reply.Validate(request, digest); err != nil {
		return empty, err
	}
	return reply, nil
}
