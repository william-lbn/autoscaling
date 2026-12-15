package owner

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
	"github.com/neondatabase/autoscaling/pkg/dsga/budget"
	"github.com/neondatabase/autoscaling/pkg/dsga/journal"
	"github.com/neondatabase/autoscaling/pkg/dsga/resourceguard"
	"github.com/neondatabase/autoscaling/pkg/dsga/runtimeselection"
	"github.com/stretchr/testify/require"
)

func TestIdleRecoveryAwaitingOriginalClose(t *testing.T) {
	r := idleRootRecovery{
		owner:    journal.Owner{HolderID: "owner", Epoch: 3},
		instance: control.Instance{VMUID: "vm-original", ComputeInstanceID: strings.Repeat("2", 32), PGBootID: 7},
		selector: strings.Repeat("a", 64),
	}
	original := func() journal.Model {
		pg := r.instance
		return journal.Model{Owner: r.owner, PGInstance: &pg, ServiceClosure: &journal.ServiceClosure{
			Origin: r.owner, Reason: "idle_source_unconfirmed", Phase: journal.Unconfirmed,
			CommandSHA256: r.selector, Request: control.AdmissionRequest{ProtocolVersion: 1, Instance: pg, IssuerEpoch: r.owner.Epoch, Revision: 4},
		}}
	}
	require.True(t, r.awaitingOriginalClose(original()))
	require.False(t, r.matches(original()), "waiting for a receipt never authorizes a reopen")
	for name, change := range map[string]func(*journal.Model){
		"absent":       func(m *journal.Model) { m.ServiceClosure = nil },
		"owner":        func(m *journal.Model) { m.Owner.Epoch++ },
		"origin":       func(m *journal.Model) { m.ServiceClosure.Origin.HolderID = "other" },
		"boot":         func(m *journal.Model) { m.PGInstance.PGBootID++ },
		"request boot": func(m *journal.Model) { m.ServiceClosure.Request.Instance.PGBootID++ },
		"selector":     func(m *journal.Model) { m.ServiceClosure.CommandSHA256 = strings.Repeat("b", 64) },
		"active":       func(m *journal.Model) { m.Active = &journal.Operation{} },
		"open":         func(m *journal.Model) { m.ServiceClosure.Request.Open = true },
		"receipt":      func(m *journal.Model) { m.ServiceClosure.Receipt = &control.AdmissionResponse{} },
		"settled":      func(m *journal.Model) { m.ServiceClosure.Phase = journal.Settled },
		"suspending":   func(m *journal.Model) { m.ServiceClosure.SuspensionOperation = "op_suspend" },
		"other reason": func(m *journal.Model) { m.ServiceClosure.Reason = "active_source_unconfirmed" },
		"continuation": func(m *journal.Model) { m.ServiceClosure.Continuation = &journal.ServiceClosureContinuation{} },
		"rearm":        func(m *journal.Model) { m.ServiceClosure.Rearm = &journal.ServiceRearm{} },
		"reopen":       func(m *journal.Model) { m.ServiceClosure.Reopen = &journal.ServiceReopen{} },
	} {
		t.Run(name, func(t *testing.T) {
			m := original()
			change(&m)
			require.False(t, r.awaitingOriginalClose(m))
			require.False(t, r.matches(m))
		})
	}
}

func TestIdleRecoveryRetryIdleRootAudit(t *testing.T) {
	ctx := context.Background()
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	expired, stop := context.WithDeadline(ctx, time.Now().Add(-time.Second))
	defer stop()
	transport := &resourceguard.ClientError{Code: "transport_unconfirmed", MayHaveExecuted: true}
	gateway := &resourceguard.ClientError{Code: "response_unconfirmed", HTTPStatus: http.StatusBadGateway}
	for _, stage := range []string{"root_state_read", "root_process_read"} {
		require.False(t, transientIdleRootResponse(stage, transport), "a transport failure cannot select a new closure")
		for _, err := range []error{gateway, transport} {
			require.True(t, retryIdleRootAudit(ctx, stage, err))
			require.False(t, retryIdleRootAudit(cancelled, stage, err))
			require.False(t, retryIdleRootAudit(expired, stage, err))
			require.False(t, retryIdleRootAudit(ctx, "root_limits", err))
			require.False(t, retryIdleRootAudit(ctx, "root_identity_floor", err))
			require.False(t, retryIdleRootAudit(ctx, stage, errors.Join(err, ErrServiceSafety)))
			require.False(t, retryIdleRootAudit(ctx, stage, fmt.Errorf("wrapped: %w", err)))
		}
		for _, err := range []error{nil, context.Canceled, context.DeadlineExceeded,
			&resourceguard.ClientError{Code: "context_cancelled"},
			&resourceguard.ClientError{Code: "credential_unavailable"},
			&resourceguard.ClientError{Code: "response_unconfirmed", HTTPStatus: http.StatusUnauthorized},
			&resourceguard.ClientError{Code: "response_unconfirmed", HTTPStatus: http.StatusForbidden},
		} {
			require.False(t, retryIdleRootAudit(ctx, stage, err))
		}
	}
}

func TestIdleRecoveryConfirmIdleRuntime(t *testing.T) {
	ctx := context.Background()
	b := binding()
	base := runtimeselection.Selection{
		ProtocolVersion: 1, Namespace: b.Namespace, Name: b.Name, Incarnation: b.Incarnation, Generation: 2,
		Instance:      control.Instance{VMUID: string(b.VMUID), ComputeInstanceID: strings.Repeat("2", 32), PGBootID: 7},
		Qualification: budget.QualificationSource{Claim: budget.ObjectRef{Name: "qualification", UID: "original-claim"}, SHA256: strings.Repeat("a", 64)},
	}
	require.NoError(t, base.Validate())
	w := &PGWorker{session: &Session{binding: b}, runtimeNext: time.Now().Add(time.Hour)}
	r := &idleRootRecovery{instance: base.Instance}
	require.True(t, w.confirmIdleRuntime(ctx, r))
	r.policy.generation, r.policy.digest = base.Generation, base.Digest()
	require.False(t, w.confirmIdleRuntime(ctx, r))
	applied := runtimeselection.Status{State: "applied", AppliedGeneration: base.Generation, DesiredGeneration: base.Generation,
		AppliedSHA256: base.Digest(), DesiredSHA256: base.Digest()}
	w.runtimeStatus = &applied
	require.False(t, w.confirmIdleRuntime(ctx, r))
	calls := 0
	current := base
	w.runtimeReader = func(context.Context) (*runtimeselection.Selection, error) {
		calls++
		return &current, nil
	}
	require.True(t, w.confirmIdleRuntime(ctx, r))
	current.Generation++
	require.False(t, w.confirmIdleRuntime(ctx, r))
	current = base
	current.Qualification.SHA256 = strings.Repeat("b", 64)
	require.False(t, w.confirmIdleRuntime(ctx, r))
	require.Equal(t, 3, calls, "runtimeNext must not suppress a fresh read")
	current = base
	for name, change := range map[string]func(*runtimeselection.Selection){
		"namespace":   func(s *runtimeselection.Selection) { s.Namespace = "other" },
		"name":        func(s *runtimeselection.Selection) { s.Name = "other" },
		"incarnation": func(s *runtimeselection.Selection) { s.Incarnation = strings.Repeat("3", 32) },
		"boot":        func(s *runtimeselection.Selection) { s.Instance.PGBootID++ },
		"suspension":  func(s *runtimeselection.Selection) { s.SuspensionOperation = "op_suspend" },
		"invalid":     func(s *runtimeselection.Selection) { s.ProtocolVersion = 0 },
	} {
		t.Run(name, func(t *testing.T) {
			changed := base
			change(&changed)
			// Match the digest deliberately so the independent identity,
			// suspension and validation checks must reject the read.
			status := applied
			status.AppliedSHA256, status.DesiredSHA256 = changed.Digest(), changed.Digest()
			choice := *r
			choice.policy.digest = changed.Digest()
			worker := &PGWorker{session: w.session, runtimeStatus: &status, runtimeReader: func(context.Context) (*runtimeselection.Selection, error) {
				return &changed, nil
			}}
			require.False(t, worker.confirmIdleRuntime(ctx, &choice))
		})
	}
	w.runtimeStatus.State = "waiting_for_original_selection"
	require.False(t, w.confirmIdleRuntime(ctx, r))
	w.runtimeStatus.State = "applied"
	w.runtimeStatus.DesiredGeneration++
	require.False(t, w.confirmIdleRuntime(ctx, r))
	w.runtimeStatus.DesiredGeneration--
	w.suspensionOperation = "op_suspend"
	require.False(t, w.confirmIdleRuntime(ctx, r))
	w.suspensionOperation = ""
	w.runtimeReader = func(context.Context) (*runtimeselection.Selection, error) { return nil, nil }
	require.False(t, w.confirmIdleRuntime(ctx, r))
	w.runtimeReader = func(context.Context) (*runtimeselection.Selection, error) { return &base, ErrServiceSafety }
	require.False(t, w.confirmIdleRuntime(ctx, r))
	cancelled, cancel := context.WithCancel(ctx)
	defer cancel()
	w.runtimeReader = func(context.Context) (*runtimeselection.Selection, error) {
		cancel()
		return &base, nil
	}
	require.False(t, w.confirmIdleRuntime(cancelled, r))
}
