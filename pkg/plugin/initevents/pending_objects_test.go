package initevents

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	core "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/neondatabase/autoscaling/pkg/plugin/reconcile"
)

func TestPendingPodIdentityAfterFailure(t *testing.T) {
	pod := &core.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: "workload", Name: "database", UID: "original-pod"}}
	pod.SetGroupVersionKind(core.SchemeGroupVersion.WithKind("Pod"))
	m := NewInitEventsMiddleware()
	m.AddRequired(pod)
	done := m.Done()
	event := reconcile.ObjectParams{GVK: pod.GroupVersionKind(), UID: pod.UID, Name: pod.Name, Namespace: pod.Namespace}
	_, err := m.Call(zap.NewNop(), event, func(*zap.Logger, reconcile.ObjectParams) (reconcile.Result, error) {
		return reconcile.Result{}, errors.New("permission denied")
	})
	require.Error(t, err)
	require.Equal(t, []PendingObject{{Key: event.Key(), Namespace: "workload", Name: "database"}}, m.PendingObjects())
	select {
	case <-done:
		t.Fatal("an unprotected Pod must still block initial sync")
	default:
	}
	_, err = m.Call(zap.NewNop(), event, func(*zap.Logger, reconcile.ObjectParams) (reconcile.Result, error) {
		return reconcile.Result{}, nil
	})
	require.NoError(t, err)
	require.Empty(t, m.PendingObjects())
	select {
	case <-done:
	default:
		t.Fatal("initial sync did not finish after successful reconciliation")
	}
}
