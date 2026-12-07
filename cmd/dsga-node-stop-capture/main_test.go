package main

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/neondatabase/autoscaling/pkg/dsga/hostguard"
	"github.com/stretchr/testify/require"
	core "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func TestCapturePreservesPrivateReceipt(t *testing.T) {
	dest := filepath.Join(t.TempDir(), "capture.json")
	sha, err := persist(dest, map[string]int{"a": 1})
	require.NoError(t, err)
	require.Len(t, sha, 64)
	info, err := os.Stat(dest)
	require.NoError(t, err)
	require.Zero(t, info.Mode().Perm()&0077)
	_, err = persist(dest, map[string]int{"other": 1})
	require.Error(t, err)
	raw, err := os.ReadFile(dest)
	require.NoError(t, err)
	require.JSONEq(t, `{"a":1}`, string(raw))
}
func TestCaptureContractStrictShape(t *testing.T) {
	for _, raw := range []string{`{"typo":true}`, `{}{}`, `{"target":{"other":"value"}}`} {
		var v contract
		require.Error(t, decode([]byte(raw), &v))
	}
}

func TestCaptureReportsBoundedNativeFailure(t *testing.T) {
	for _, code := range []string{"runtime_inventory:cri_version_not_bound", retryableNodeReadCode, "cli_identity:source_access_denied"} {
		require.Equal(t, code, nativeReadFailure(&exec.ExitError{Stderr: []byte(code + "\n")}))
	}
	for _, stderr := range []string{"secret credentials\n", "capture:source_contract_failed\nsecret\n", "kernel_inventory:unknown"} {
		require.Equal(t, "capture:source_unavailable", nativeReadFailure(&exec.ExitError{Stderr: []byte(stderr)}))
	}
}

func TestCaptureJoinsNativeAndAPISourcesBeforePersisting(t *testing.T) {
	rawPod, err := os.ReadFile("../../pkg/dsga/hostguard/testdata/first-init-start-error.json")
	require.NoError(t, err)
	var pod core.Pod
	require.NoError(t, json.Unmarshal(rawPod, &pod))
	owner := metav1.GetControllerOf(&pod)
	require.NotNil(t, owner)
	placement := hostguard.Placement{Namespace: pod.Namespace, PodName: pod.Name, PodUID: string(pod.UID),
		VMName: owner.Name, VMUID: string(owner.UID), Incarnation: strings.Repeat("a", 32), Managed: true,
		MemoryBytes: 8 << 30, HostOverheadBytes: 3 << 30, PodMemoryLimitBytes: 11 << 30}
	bind := hostguard.Binding{NodeName: pod.Spec.NodeName, NodeUID: "reference-node-uid", Namespace: pod.Namespace,
		LeaseName: "host-lease", LeaseUID: "reference-lease-uid"}
	policy := hostguard.NodeStopRuntimePolicy{RuntimeExecutable: "/opt/rke/containerd", RuntimeSHA256: strings.Repeat("e", 64),
		RuntimeVersion: "2.3.7-k3s1", KubeletExecutable: "/opt/rke/kubelet", KubeletSHA256: strings.Repeat("f", 64),
		KubeletVersion: "Kubernetes v1.36.6+rke2r1", NodeKubeletVersion: "v1.36.6+rke2r1",
		CRIEndpoint: "unix:///run/k3s/containerd/containerd.sock", ResolvedSocket: "/run/k3s/containerd/containerd.sock"}
	node := &core.Node{ObjectMeta: metav1.ObjectMeta{Name: bind.NodeName, UID: bind.NodeUID},
		Status: core.NodeStatus{NodeInfo: core.NodeSystemInfo{BootID: "reference-boot", KubeletVersion: policy.NodeKubeletVersion,
			ContainerRuntimeVersion: "containerd://" + policy.RuntimeVersion}}}
	liveUID, liveCID, liveSID := "12345678-1234-4234-8234-123456789abc", strings.Repeat("b", 64), strings.Repeat("c", 64)
	oldCID, oldSID := strings.TrimPrefix(pod.Status.InitContainerStatuses[0].ContainerID, "containerd://"), strings.Repeat("d", 64)
	live := &core.Pod{ObjectMeta: metav1.ObjectMeta{UID: "12345678-1234-4234-8234-123456789abc"},
		Status: core.PodStatus{ContainerStatuses: []core.ContainerStatus{{ContainerID: "containerd://" + liveCID,
			State: core.ContainerState{Running: &core.ContainerStateRunning{}}}}}}
	facts := hostguard.OrdinaryStopPodFacts{Namespace: pod.Namespace, Name: pod.Name, UID: string(pod.UID),
		NodeName: pod.Spec.NodeName, Phase: pod.Status.Phase}
	facts.SpecSHA256, err = hostguard.OrdinaryPodSpecSHA(&pod)
	require.NoError(t, err)
	facts.StatusSHA256, err = hostguard.OrdinaryPodStatusSHA(&pod)
	require.NoError(t, err)
	before := observed{node: node, pod: &pod, control: live, placement: placement, origin: strings.Repeat("a", 32),
		facts: facts, endpoint: policy.CRIEndpoint}
	c := contract{Binding: bind, Policy: policy, Target: namedPod{Namespace: pod.Namespace, Name: pod.Name, UID: string(pod.UID)}}
	ns := map[string]string{"pid": "4026531836", "mount": "4026531841", "cgroup": "4026531835"}
	liveGroup := "/kubepods/pod" + liveUID
	peer := map[string]any{"pid": 3, "start_ticks": 100, "executable": policy.RuntimeExecutable,
		"sha256": policy.RuntimeSHA256, "socket_device": 1, "socket_inode": 2}
	runtimeIdentity := map[string]any{"observed_identity": policy, "peer_before": peer, "peer_after": peer,
		"cri_name": "containerd", "cri_version": policy.RuntimeVersion, "cri_api": "v1", "task_list_exit": 0,
		"task_ids": []string{liveCID}}
	native := map[string]any{
		"boot_before": "reference-boot", "boot_after": "reference-boot", "self_pid": 4,
		"kubelet": map[string]any{"pid": 2, "birth_before": "102", "birth_after": "102", "exe": policy.KubeletExecutable,
			"exe_sha256": policy.KubeletSHA256, "version": policy.KubeletVersion, "endpoint": policy.CRIEndpoint,
			"resolved_socket": policy.ResolvedSocket},
		"self_ns": ns, "init_ns": ns, "kubelet_ns": ns, "mount": map[string]string{"root": "/", "point": "/sys/fs/cgroup", "fs_type": "cgroup2"},
		"runtime_identity": runtimeIdentity,
		"runtime": map[string]any{"cri_container_exit": 0, "cri_sandbox_exit": 0, "ctr_exit": 0, "ctr_namespace": "k8s.io",
			"containers": []map[string]any{{"id": oldCID, "pod_uid": string(pod.UID), "sandbox_id": oldSID, "state": 2},
				{"id": liveCID, "pod_uid": liveUID, "sandbox_id": liveSID, "state": 1}},
			"sandboxes": []map[string]any{{"id": oldSID, "pod_uid": string(pod.UID), "state": 1},
				{"id": liveSID, "pod_uid": liveUID, "state": 0}},
			"ctr_container_ids": []string{oldCID, liveCID}},
		"cgroup_dirs": []string{"/", liveGroup}, "walk_errors": []string{}, "walk_truncated": false,
		"proc_enumerated": []int{1, 2, 3, 4, 5}, "proc_errors": []string{}, "issues": []string{},
		"processes": []map[string]any{{"pid": 1, "cgroup_paths": []string{"/"}}, {"pid": 2, "cgroup_paths": []string{"/"}},
			{"pid": 3, "cgroup_paths": []string{"/"}}, {"pid": 4, "cgroup_paths": []string{"/"}}, {"pid": 5, "cgroup_paths": []string{liveGroup}}},
		"live": map[string]string{"uid": liveUID, "container_id": liveCID, "sandbox_id": liveSID},
	}
	wire := func() []byte {
		t.Helper()
		value, err := json.Marshal(native)
		require.NoError(t, err)
		return value
	}
	source, err := join(c, before, before, wire())
	require.NoError(t, err)
	require.Equal(t, hostguard.ManagedPreBirthStopScope, source.Scope)
	require.Equal(t, string(bind.NodeUID), source.Probe.NodeUID)
	require.Equal(t, policy.NodeKubeletVersion, source.Probe.RuntimeIdentity.NodeKubeletAfter)
	require.Equal(t, "containerd://"+policy.RuntimeVersion, source.Probe.RuntimeIdentity.NodeRuntimeBefore)
	require.Equal(t, []string{liveCID}, source.Probe.RuntimeIdentity.TaskIDs)
	dest := filepath.Join(t.TempDir(), "native-and-api.json")
	sum, err := persist(dest, source)
	require.NoError(t, err)
	require.Len(t, sum, 64)
	saved, err := os.ReadFile(dest)
	require.NoError(t, err)
	var recovered hostguard.OrdinaryStopSource
	require.NoError(t, decode(saved, &recovered))
	require.NoError(t, recovered.Validate())
	require.Contains(t, string(saved), `"birth_before":"102"`)

	native["node_name"] = node.Name
	_, err = join(c, before, before, wire())
	require.ErrorContains(t, err, "supplied API field node_name")
	delete(native, "node_name")
	runtimeIdentity["node_runtime_before"] = node.Status.NodeInfo.ContainerRuntimeVersion
	_, err = join(c, before, before, wire())
	require.ErrorContains(t, err, "supplied API field node_runtime_before")
	delete(runtimeIdentity, "node_runtime_before")
	delete(native, "walk_truncated")
	_, err = join(c, before, before, wire())
	require.ErrorContains(t, err, "missing DSGA field")
}
