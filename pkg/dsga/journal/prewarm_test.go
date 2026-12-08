package journal

import (
	"context"
	"testing"

	vmv1 "github.com/neondatabase/autoscaling/neonvm/apis/neonvm/v1"
	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
	"github.com/stretchr/testify/require"
)

func TestPrewarmCheckpointUsesOriginalVMCASAfterLostReply(t *testing.T) {
	ctx := context.Background()
	api, store := newStoreAPI(t)
	_, cmd, receipt := initialDomain(t)
	model := initialBoundModel(t)
	var err error
	model, err = model.StartInitialAdmission(model.Owner, cmd)
	require.NoError(t, err)
	model, err = model.RecordInitialAdmission(model.Owner, receipt)
	require.NoError(t, err)
	_, main, err := encode(model, MaxEncodedBytes)
	require.NoError(t, err)
	api.mu.Lock()
	api.vm.Status.Phase, api.vm.Status.PodName, api.vm.Status.PodIP = vmv1.VmRunning, "original-runner", "192.0.2.17"
	api.vm.Spec.DSGABootstrap.VMUID, api.vm.Spec.DSGABootstrap.ConfigSecretUID, api.vm.Spec.DSGABootstrap.Ready = model.VMUID, "real-config", true
	api.vm.Annotations[control.ModeAnnotation], api.vm.Annotations[control.JournalAnnotation] = "1:"+model.Incarnation, main
	api.failAfterCommit = true
	api.mu.Unlock()

	original, err := store.Load(ctx)
	require.NoError(t, err)
	next := control.PrewarmCheckpoint{ProtocolVersion: 1, Incarnation: model.Incarnation, Phase: "dispatch_pending", Intent: control.PrewarmIntent{
		ProtocolVersion: 1, Origin: "a4548b83-9c31-43e8-97de-74d1c8bb2312",
		Key: control.Key{Instance: *model.PGInstance, IssuerEpoch: model.Owner.Epoch, Revision: 1, OperationID: control.OperationID{High: 2}},
	}}
	_, err = store.SavePrewarm(ctx, original, model.Owner, next)
	var uncertain *UnconfirmedWrite
	require.ErrorAs(t, err, &uncertain)
	api.mu.Lock()
	api.failAfterCommit = false
	api.mu.Unlock()
	fresh, err := store.Load(ctx)
	require.NoError(t, err)
	stored, err := fresh.Prewarm()
	require.NoError(t, err)
	require.Equal(t, &next, stored)
	require.Equal(t, model, fresh.State())
	foreign := next
	foreign.Intent.Key.Revision++
	foreign.Intent.Key.OperationID.Low++
	_, err = store.SavePrewarm(ctx, fresh, model.Owner, foreign)
	require.Error(t, err)
	next.Phase = "cancel_pending"
	_, err = store.SavePrewarm(ctx, original, model.Owner, next)
	require.Error(t, err)
	fresh, err = store.SavePrewarm(ctx, fresh, model.Owner, next)
	require.NoError(t, err)
	next.Phase = "local_exited"
	fresh, err = store.SavePrewarm(ctx, fresh, model.Owner, next)
	require.NoError(t, err)
	_, err = store.SavePrewarm(ctx, fresh, model.Owner, foreign)
	require.NoError(t, err)
}

func TestScopedPrewarmPlanningCannotDriveLegacyEffects(t *testing.T) {
	model := initialBoundModel(t)
	_, cmd, fact := initialDomain(t)
	var err error
	model, err = model.StartInitialAdmission(model.Owner, cmd)
	require.NoError(t, err)
	model, err = model.RecordInitialAdmission(model.Owner, fact)
	require.NoError(t, err)
	require.NotNil(t, model.PGInstance)
	original := control.PrewarmCheckpoint{
		ProtocolVersion: 1, Incarnation: model.Incarnation, Phase: control.PrewarmProviderPlanning,
		Intent: control.PrewarmIntent{
			ProtocolVersion: 1, Origin: "a4548b83-9c31-43e8-97de-74d1c8bb2312",
			Key: control.Key{Instance: *model.PGInstance, IssuerEpoch: model.Owner.Epoch, Revision: 1, OperationID: control.OperationID{High: 2}},
		},
	}
	require.NoError(t, original.Validate())
	require.True(t, permitsPrewarmTransition(nil, original))
	require.True(t, permitsPrewarmTransition(&original, original))
	for _, phase := range []string{"dispatch_pending", "admitted", "running", "cancel_pending", "stop_requested", "local_exited"} {
		next := original
		next.Phase = phase
		require.False(t, permitsPrewarmTransition(&original, next), phase)
	}
	foreign := original
	foreign.Intent.Key.Revision++
	foreign.Intent.Key.OperationID.Low++
	require.False(t, permitsPrewarmTransition(&original, foreign))
}
