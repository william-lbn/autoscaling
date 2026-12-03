package hostguard

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
	core "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func TestOrdinaryPlacementFloorPreservesOriginalCharge(t *testing.T) {
	for _, mode := range []string{"valid", "lost-reply", "source-absent", "other-rv", "other-uid", "terminal", "no-finalizer", "other-limit", "missing-row", "wrong-lease"} {
		t.Run(mode, func(t *testing.T) {
			api, owner := newNodeAPI(t)
			ctx := context.Background()
			pod, row := cpuPodAndPlacement("ordinary", 0)
			row.CPUAccountingVersion = 0
			pod.Status.Phase = core.PodRunning
			before, err := owner.InitializeAllocations(ctx, "node-rv-1", 1<<30, allocationProfile(), []Placement{row})
			require.NoError(t, err)
			legacy := before.State()
			legacy.ProtocolVersion = 5
			legacy.Sequence++
			before, err = owner.write(ctx, before.node, legacy, false)
			require.NoError(t, err)
			original := before.State()
			versions := map[string]string{row.PodUID: pod.ResourceVersion}
			api.mu.Lock()
			switch mode {
			case "lost-reply":
				api.loseReply = true
			case "other-rv":
				pod.ResourceVersion = "after-list"
			case "other-uid":
				pod.UID = "another"
			case "terminal":
				pod.Status.Phase = core.PodFailed
			case "no-finalizer":
				pod.Finalizers = nil
			case "other-limit":
				pod.Spec.Containers[0].Resources.Limits[core.ResourceMemory] = resource.MustParse("1Gi")
			case "missing-row":
				versions = map[string]string{}
			}
			if mode != "source-absent" {
				api.pods[row.Namespace+"/"+row.PodName] = pod
			}
			api.mu.Unlock()
			actor := owner
			if mode == "wrong-lease" {
				actor = api.store(t, "other-owner")
			}
			_, err = actor.UpgradeOrdinaryPlacementFloor(ctx, before, versions)
			if mode == "valid" {
				require.NoError(t, err)
			} else {
				require.Error(t, err)
			}
			actual, err := owner.Load(ctx)
			require.NoError(t, err)
			if mode == "valid" || mode == "lost-reply" {
				original.ProtocolVersion = 10
				original.Sequence++
			}
			require.Equal(t, original, actual.State())
			podAfter, err := owner.core.Pods(row.Namespace).Get(ctx, row.PodName, metav1.GetOptions{})
			if mode == "source-absent" {
				require.Error(t, err)
			} else {
				require.NoError(t, err)
				require.Equal(t, pod.UID, podAfter.UID)
			}
		})
	}
}
