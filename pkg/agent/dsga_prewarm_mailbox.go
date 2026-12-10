package agent

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"fmt"
	"time"

	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
	"github.com/neondatabase/autoscaling/pkg/dsga/journal"
	"github.com/neondatabase/autoscaling/pkg/dsga/owner"
)

func decodePrewarmOwnerPublicKey(configured string) (ed25519.PublicKey, error) {
	key, err := base64.RawURLEncoding.DecodeString(configured)
	if err != nil || len(key) != ed25519.PublicKeySize ||
		base64.RawURLEncoding.EncodeToString(key) != configured {
		return nil, fmt.Errorf("invalid prewarm platform Worker public key")
	}
	var bits byte
	for _, b := range key {
		bits |= b
	}
	if bits == 0 {
		return nil, fmt.Errorf("invalid prewarm platform Worker public key")
	}
	return ed25519.PublicKey(key), nil
}

// The platform supplies the Worker public key through the trusted Agent
// configuration. Tenant metadata never determines the signing key.
func startPrewarmOwnerMailbox(ownerCtx context.Context, store *journal.Store, session *owner.Session, endpoint *owner.ControlEndpoint, public ed25519.PublicKey, period, readTimeout time.Duration) func() {
	ctx, cancel := context.WithCancel(ownerCtx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		ticker := time.NewTicker(period)
		defer ticker.Stop()
		issuer := func(context.Context, *journal.Snapshot) (ed25519.PublicKey, error) {
			return public, nil
		}
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			}
			readCtx, stopRead := context.WithTimeout(ctx, readTimeout)
			snapshot, err := store.Load(readCtx)
			stopRead()
			if err != nil || !snapshot.Dispatchable() {
				continue
			}
			vm := snapshot.VirtualMachine()
			raw := vm.Annotations[control.PrewarmCommandAnnotation]
			if raw == "" {
				continue
			}
			request, digest, err := control.VerifyPrewarmOwnerCommand([]byte(raw), public, time.Now())
			if err != nil {
				continue
			}
			if _, err = control.DecodePrewarmOwnerReply([]byte(vm.Annotations[control.PrewarmReplyAnnotation]), request, digest); err == nil {
				continue
			}
			reply, err := endpoint.SubmitScopedPrewarm(ctx, []byte(raw), issuer)
			if err != nil || session.Check(ctx) != nil {
				continue
			}
			writeCtx, stopWrite := context.WithTimeout(ctx, readTimeout)
			// The Worker owns the persisted operation and will read the uncached
			// result. A lost publication leaves the same command to reconcile.
			_ = store.PublishPrewarmReply(writeCtx, session.Actor(), raw, reply)
			stopWrite()
		}
	}()
	return func() {
		cancel()
		<-done
	}
}
