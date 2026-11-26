package hostguard

import (
	"context"
	"encoding/json"
	"github.com/stretchr/testify/require"
	core "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func podSurfaceFixture() *core.Pod {
	return &core.Pod{TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "Pod"}, ObjectMeta: metav1.ObjectMeta{Name: "pod", Namespace: "ns", UID: "original", ResourceVersion: "17"},
		Spec: core.PodSpec{Containers: []core.Container{{Name: "runner", Resources: core.ResourceRequirements{
			Requests: core.ResourceList{core.ResourceCPU: resource.MustParse("1"), core.ResourceMemory: resource.MustParse("1Gi")},
			Limits:   core.ResourceList{core.ResourceCPU: resource.MustParse("1"), core.ResourceMemory: resource.MustParse("1Gi")}}}}}}
}

func TestHostRawPodSurfaceRejectsTypedSDKLossAndResizeUnknown(t *testing.T) {
	for _, mode := range []string{"valid", "pod-level", "future-resource-field", "dynamic", "extended-resource", "restart-rules", "different-rv", "resize-condition", "allocated-bigger", "actuated-bigger", "oversized"} {
		t.Run(mode, func(t *testing.T) {
			original := podSurfaceFixture()
			raw, err := json.Marshal(original)
			require.NoError(t, err)
			var object map[string]any
			require.NoError(t, json.Unmarshal(raw, &object))
			spec := object["spec"].(map[string]any)
			container := spec["containers"].([]any)[0].(map[string]any)
			switch mode {
			case "pod-level":
				spec["resources"] = map[string]any{"requests": map[string]any{"cpu": "2", "memory": "2Gi"}}
			case "future-resource-field":
				container["resources"].(map[string]any)["futureBudget"] = map[string]any{"cpu": "8"}
			case "dynamic":
				spec["resourceClaims"] = []any{map[string]any{"name": "outside"}}
			case "extended-resource":
				container["resources"].(map[string]any)["requests"].(map[string]any)["vendor.example/dma"] = "1"
			case "restart-rules":
				container["restartPolicyRules"] = []any{map[string]any{"action": "RestartAllContainers"}}
			case "different-rv":
				object["metadata"].(map[string]any)["resourceVersion"] = "18"
			case "resize-condition":
				original.Status.Conditions = []core.PodCondition{{Type: core.PodConditionType("PodResizePending"), Status: core.ConditionTrue}}
			case "allocated-bigger":
				original.Status.ContainerStatuses = []core.ContainerStatus{{Name: "runner", AllocatedResources: core.ResourceList{core.ResourceCPU: resource.MustParse("2"), core.ResourceMemory: resource.MustParse("1Gi")}}}
			case "actuated-bigger":
				resources := original.Spec.Containers[0].Resources.DeepCopy()
				resources.Limits[core.ResourceMemory] = resource.MustParse("2Gi")
				original.Status.ContainerStatuses = []core.ContainerStatus{{Name: "runner", Resources: resources}}
			}
			raw, err = json.Marshal(object)
			require.NoError(t, err)
			if mode == "oversized" {
				raw = []byte(strings.Repeat(" ", (1<<20)+1))
			}
			err = InspectPodResourceSurface(raw, original)
			if mode == "valid" {
				require.NoError(t, err)
			} else {
				require.Error(t, err)
			}
			if mode == "pod-level" {
				var dropped core.Pod
				require.NoError(t, json.Unmarshal(raw, &dropped))
				require.NoError(t, InspectPodResourceSurface(mustSurfaceJSON(t, dropped), &dropped), "typed reserialization alone would silently lose the real new field")
				require.Error(t, InspectPodResourceSurface(raw, &dropped), "original raw surface is mandatory")
			}
		})
	}
}
func mustSurfaceJSON(t *testing.T, pod core.Pod) []byte {
	t.Helper()
	raw, err := json.Marshal(pod)
	require.NoError(t, err)
	return raw
}

func TestHostRawPodReaderUsesOriginalAPIPathAndSameRV(t *testing.T) {
	for _, changed := range []bool{false, true} {
		t.Run(map[bool]string{false: "same", true: "changed"}[changed], func(t *testing.T) {
			var calls atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				require.Equal(t, "/api/v1/namespaces/ns/pods/pod", r.URL.Path)
				require.Equal(t, http.MethodGet, r.Method)
				pod := podSurfaceFixture()
				if calls.Add(1) == 2 && changed {
					pod.ResourceVersion = "18"
				}
				w.Header().Set("Content-Type", "application/json")
				require.NoError(t, json.NewEncoder(w).Encode(pod))
			}))
			defer server.Close()
			client, err := kubernetes.NewForConfig(&rest.Config{Host: server.URL})
			require.NoError(t, err)
			pod, err := ReadResourceVerifiedPod(context.Background(), client.CoreV1(), "ns", "pod")
			if changed {
				require.Error(t, err)
				require.Nil(t, pod)
			} else {
				require.NoError(t, err)
				require.EqualValues(t, "original", pod.UID)
			}
			require.EqualValues(t, 2, calls.Load())
		})
	}
}
