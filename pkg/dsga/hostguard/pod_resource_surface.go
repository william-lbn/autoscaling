package hostguard

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	core "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	coreclient "k8s.io/client-go/kubernetes/typed/core/v1"
	"reflect"
	"strings"
	"time"
)

// InspectPodResourceSurface检查原API JSON，不把锁定1.31 typed SDK丢掉的新字段当0。
// 这是已支持预算面的检查，不自证kubelet已分配或整个调度域物理资格。
func InspectPodResourceSurface(raw []byte, pod *core.Pod) error {
	if len(raw) == 0 || len(raw) > 1<<20 || pod == nil || pod.UID == "" || pod.ResourceVersion == "" {
		return fmt.Errorf("complete bounded original Pod resource surface required")
	}
	var object struct {
		APIVersion string                     `json:"apiVersion"`
		Kind       string                     `json:"kind"`
		Metadata   metav1.ObjectMeta          `json:"metadata"`
		Spec       map[string]json.RawMessage `json:"spec"`
		Status     map[string]json.RawMessage `json:"status"`
	}
	if err := json.Unmarshal(raw, &object); err != nil {
		return err
	}
	if object.APIVersion != "v1" || object.Kind != "Pod" || object.Metadata.UID != pod.UID ||
		object.Metadata.ResourceVersion != pod.ResourceVersion || object.Metadata.Name != pod.Name || object.Metadata.Namespace != pod.Namespace || object.Spec == nil {
		return fmt.Errorf("raw Pod is not the same original UID/resourceVersion")
	}
	// 本版本不执行Pod-level预算覆盖/DRA/新重启规则；必须显式拒绝，而不是静默
	// 使用容器合计代替Kubernetes1.36的另一套有效资源面。
	if _, present := object.Spec["resources"]; present {
		return fmt.Errorf("Pod-level spec.resources is outside this frozen resource semantics profile")
	}
	if value, present := object.Spec["resourceClaims"]; present && !emptyResourceValue(value) {
		return fmt.Errorf("dynamic Pod resource claims are not modeled by this Host profile")
	}
	for _, kind := range []struct {
		name       string
		containers []core.Container
	}{{"containers", pod.Spec.Containers}, {"initContainers", pod.Spec.InitContainers}} {
		var rows []map[string]json.RawMessage
		if value, present := object.Spec[kind.name]; present {
			if err := json.Unmarshal(value, &rows); err != nil {
				return err
			}
		}
		if len(rows) != len(kind.containers) {
			return fmt.Errorf("original Pod container resource set changed")
		}
		for i, row := range rows {
			var name string
			if err := json.Unmarshal(row["name"], &name); err != nil || name != kind.containers[i].Name {
				return fmt.Errorf("original Pod container identity differs")
			}
			for _, unsupported := range []string{"restartPolicyRules", "resourcesAllocated", "resourceClaims"} {
				if _, present := row[unsupported]; present {
					return fmt.Errorf("unmodeled Pod container resource/lifetime field: %s", unsupported)
				}
			}
			value, present := row["resources"]
			if !present {
				value = []byte(`{}`)
			}
			decoded, err := inspectResourceRequirements(value)
			if err != nil {
				return err
			}
			if !sameResourceList(decoded.Requests, kind.containers[i].Resources.Requests) ||
				!sameResourceList(decoded.Limits, kind.containers[i].Resources.Limits) {
				return fmt.Errorf("raw and typed Pod resource requirements differ")
			}
		}
	}
	if value, present := object.Spec["overhead"]; present {
		var overhead core.ResourceList
		if err := json.Unmarshal(value, &overhead); err != nil {
			return err
		}
		if err := supportedResources(overhead); err != nil {
			return err
		}
		if !sameResourceList(overhead, pod.Spec.Overhead) {
			return fmt.Errorf("raw Pod overhead differs from typed source")
		}
	}
	for _, unsupported := range []string{"allocatedResources", "resources"} {
		if value, present := object.Status[unsupported]; present && !emptyResourceValue(value) {
			return fmt.Errorf("unmodeled Pod-level allocated resource surface")
		}
	}
	for _, kind := range []string{"containerStatuses", "initContainerStatuses"} {
		var rows []map[string]json.RawMessage
		if value, present := object.Status[kind]; present {
			if err := json.Unmarshal(value, &rows); err != nil {
				return err
			}
		}
		for _, row := range rows {
			if value, present := row["resources"]; present && !emptyResourceValue(value) {
				if _, err := inspectResourceRequirements(value); err != nil {
					return err
				}
			}
			if value, present := row["allocatedResources"]; present && !emptyResourceValue(value) {
				var allocated core.ResourceList
				if err := json.Unmarshal(value, &allocated); err != nil {
					return err
				}
				if err := supportedResources(allocated); err != nil {
					return err
				}
			}
		}
	}
	if value, present := object.Status["resize"]; present {
		var status string
		if json.Unmarshal(value, &status) != nil || status != "" {
			return fmt.Errorf("original Pod resize state is not settled in this fixed profile")
		}
	}
	for _, condition := range pod.Status.Conditions {
		if (string(condition.Type) == "PodResizePending" || string(condition.Type) == "PodResizeInProgress") && condition.Status == core.ConditionTrue {
			return fmt.Errorf("original Pod resource resize remains pending")
		}
	}
	// allocatedResources/Resources可能在resize过程中高于desired；初次全量恢复
	// 不得只按更小spec补账。要求稳定相等，任何未知保持原账不获新资格。
	for _, kind := range []struct {
		statuses   []core.ContainerStatus
		containers []core.Container
	}{{pod.Status.ContainerStatuses, pod.Spec.Containers}, {pod.Status.InitContainerStatuses, pod.Spec.InitContainers}} {
		for _, status := range kind.statuses {
			var original *core.Container
			for i := range kind.containers {
				if kind.containers[i].Name == status.Name {
					original = &kind.containers[i]
					break
				}
			}
			if original == nil {
				return fmt.Errorf("Pod allocated resources refer to an unknown original container")
			}
			if status.AllocatedResources != nil && !sameResourceList(status.AllocatedResources, original.Resources.Requests) {
				return fmt.Errorf("original Pod allocated request differs from desired")
			}
			if status.Resources != nil && (!sameResourceList(status.Resources.Requests, original.Resources.Requests) || !sameResourceList(status.Resources.Limits, original.Resources.Limits)) {
				return fmt.Errorf("original Pod actuated resources differ from desired")
			}
		}
	}
	return nil
}

func emptyResourceValue(raw json.RawMessage) bool {
	value := string(bytes.TrimSpace(raw))
	return value == "null" || value == "[]" || value == "{}"
}
func supportedResources(values core.ResourceList) error {
	for name := range values {
		if name != core.ResourceCPU && name != core.ResourceMemory && name != core.ResourceEphemeralStorage && !strings.HasPrefix(string(name), "hugepages-") {
			return fmt.Errorf("unmodeled Host resource dimension: %s", name)
		}
	}
	return nil
}
func inspectResourceRequirements(raw json.RawMessage) (core.ResourceRequirements, error) {
	var fields map[string]json.RawMessage
	var resources core.ResourceRequirements
	if err := json.Unmarshal(raw, &fields); err != nil {
		return resources, err
	}
	for key, value := range fields {
		if key == "requests" || key == "limits" {
			continue
		}
		if key == "claims" && emptyResourceValue(value) {
			continue
		}
		return resources, fmt.Errorf("unmodeled container resource requirements field: %s", key)
	}
	if err := json.Unmarshal(raw, &resources); err != nil {
		return resources, err
	}
	if len(resources.Claims) != 0 {
		return resources, fmt.Errorf("dynamic container resource claims are unsupported")
	}
	if err := supportedResources(resources.Requests); err != nil {
		return resources, err
	}
	if err := supportedResources(resources.Limits); err != nil {
		return resources, err
	}
	return resources, nil
}
func sameResourceList(a, b core.ResourceList) bool {
	for key, value := range a {
		other := b[key]
		if value.Cmp(other) != 0 {
			return false
		}
	}
	for key, value := range b {
		other := a[key]
		if value.Cmp(other) != 0 {
			return false
		}
	}
	return true
}

// ReadResourceVerifiedPod只有原Core API派生路径；没有调用方URL，也不使用cache
// 补缺。raw必须同GET的UID/RV，读取期间变化就pending，不能跨版本拼接。
func ReadResourceVerifiedPod(ctx context.Context, client coreclient.CoreV1Interface, namespace, name string) (*core.Pod, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if client == nil || namespace == "" || name == "" {
		return nil, fmt.Errorf("original Pod API source required")
	}
	pod, err := client.Pods(namespace).Get(ctx, name, metav1.GetOptions{})
	if err != nil {
		return nil, err
	}
	rest := client.RESTClient()
	if rest == nil || reflect.ValueOf(rest).Kind() == reflect.Pointer && reflect.ValueOf(rest).IsNil() {
		return nil, fmt.Errorf("original raw Pod API source is unavailable")
	}
	raw, err := rest.Get().Namespace(namespace).Resource("pods").Name(name).SetHeader("Accept", "application/json").DoRaw(ctx)
	if err != nil {
		return nil, err
	}
	if err = InspectPodResourceSurface(raw, pod); err != nil {
		return nil, err
	}
	return pod, nil
}
