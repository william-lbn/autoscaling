package hostguard

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	core "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
)

func firstInitFixture(t *testing.T) (*core.Pod, OrdinaryStopSource, *Store, *Snapshot) {
	t.Helper()
	raw, err := os.ReadFile("testdata/first-init-start-error.json")
	require.NoError(t, err)
	var pod core.Pod
	require.NoError(t, json.Unmarshal(raw, &pod))
	v := ordinarySourceValidationFixture()
	v.ProtocolVersion = 2
	v.Scope = ManagedPreBirthStopScope
	o := metav1.GetControllerOf(&pod)
	require.NotNil(t, o)
	p := &v.Placement
	p.Managed = true
	p.PodUID = string(pod.UID)
	p.PodName = pod.Name
	p.Namespace = pod.Namespace
	p.VMName = o.Name
	p.VMUID = string(o.UID)
	p.Incarnation = strings.Repeat("a", 32)
	p.PodMemoryLimitBytes = 11 << 30
	v.Binding.NodeName = pod.Spec.NodeName
	v.Before.Namespace = p.Namespace
	v.Before.Name = p.PodName
	v.Before.UID = p.PodUID
	v.Before.NodeName = v.Binding.NodeName
	v.Before.StatusSHA256, err = OrdinaryPodStatusSHA(&pod)
	require.NoError(t, err)
	v.Before.SpecSHA256, err = OrdinaryPodSpecSHA(&pod)
	require.NoError(t, err)
	v.After = v.Before
	v.ContainerNames = []string{"init/init", "init/init-kernel", "app/neonvm-runner"}
	probe := &v.Probe
	probe.NodeName = v.Binding.NodeName
	probe.APINodeBefore.Name = v.Binding.NodeName
	probe.APINodeAfter.Name = v.Binding.NodeName
	policy := NodeStopRuntimePolicy{KubeletExecutable: "/opt/site/kubelet", KubeletSHA256: strings.Repeat("1", 64), KubeletVersion: "Kubernetes v1.36.6+rke2r1", NodeKubeletVersion: "v1.36.6+rke2r1", RuntimeExecutable: "/opt/site/containerd", RuntimeSHA256: strings.Repeat("2", 64), RuntimeVersion: "2.3.7-k3s1", CRIEndpoint: "unix:///run/site/containerd.sock", ResolvedSocket: "/run/site/containerd.sock"}
	probe.Kubelet.Exe = policy.KubeletExecutable
	probe.Kubelet.ExeSHA256 = policy.KubeletSHA256
	probe.Kubelet.Version = policy.KubeletVersion
	probe.Kubelet.Endpoint = policy.CRIEndpoint
	probe.Kubelet.ResolvedSocket = policy.ResolvedSocket
	peer := NodeStopPeer{PID: 3, StartTicks: 24, Executable: policy.RuntimeExecutable, SHA256: policy.RuntimeSHA256, SocketDevice: 11, SocketInode: 120}
	zero := int32(0)
	probe.RuntimeIdentity = &NodeStopRuntimeObservation{Policy: policy, PeerBefore: peer, PeerAfter: peer, NodeKubeletBefore: policy.NodeKubeletVersion, NodeKubeletAfter: policy.NodeKubeletVersion, NodeRuntimeBefore: "containerd://" + policy.RuntimeVersion, NodeRuntimeAfter: "containerd://" + policy.RuntimeVersion, CRIName: "containerd", CRIVersion: policy.RuntimeVersion, CRIAPI: "v1", TaskListExit: &zero, TaskIDs: []string{probe.Live.ContainerID}}
	node := &core.Node{ObjectMeta: metav1.ObjectMeta{Name: v.Binding.NodeName, UID: types.UID(v.Binding.NodeUID)}, Status: core.NodeStatus{NodeInfo: core.NodeSystemInfo{BootID: probe.BootBefore, KubeletVersion: policy.NodeKubeletVersion, ContainerRuntimeVersion: "containerd://" + policy.RuntimeVersion}}}
	return &pod, v, &Store{binding: v.Binding, stopRuntime: &policy}, &Snapshot{node: node}
}

func TestOriginalFirstInitPhysicalStop(t *testing.T) {
	for _, cause := range []string{"original-status", "foreign-owner", "not-deleting", "wrong-later-init", "started-time", "later-container-created", "running-runner", "previous-runner", "init-restart", "unexpected-init-exit", "no-image", "ephemeral", "missing-status", "missing-id", "status-change", "missing-policy", "policy-executable", "node-runtime", "node-boot", "socket-replaced", "cri-version", "runtime-process", "missing-peer", "live-task-missing", "target-task", "unknown-task", "task-read-error", "other-target-container", "orphan-sandbox", "physical-cgroup", "partial-process-walk", "old-source", "unpublished-scope"} {
		t.Run(cause, func(t *testing.T) {
			p, v, s, n := firstInitFixture(t)
			probe := &v.Probe
			obs := probe.RuntimeIdentity
			id := strings.TrimPrefix(p.Status.InitContainerStatuses[0].ContainerID, "containerd://")
			switch cause {
			case "foreign-owner":
				p.OwnerReferences[0].UID = "foreign"
			case "not-deleting":
				p.DeletionTimestamp = nil
			case "wrong-later-init":
				p.Status.InitContainerStatuses[1].Name = "other"
			case "started-time":
				p.Status.InitContainerStatuses[0].State.Terminated.StartedAt = metav1.NewTime(time.Now())
			case "later-container-created":
				p.Status.InitContainerStatuses[1].ContainerID = "containerd://" + strings.Repeat("5", 64)
			case "running-runner":
				p.Status.ContainerStatuses[0].State.Running = &core.ContainerStateRunning{}
			case "previous-runner":
				p.Status.ContainerStatuses[0].LastTerminationState.Terminated = &core.ContainerStateTerminated{}
			case "init-restart":
				p.Status.InitContainerStatuses[0].RestartCount++
			case "unexpected-init-exit":
				p.Status.InitContainerStatuses[0].State.Terminated.Reason = "Error"
			case "no-image":
				p.Status.InitContainerStatuses[0].ImageID = ""
			case "ephemeral":
				p.Spec.EphemeralContainers = []core.EphemeralContainer{{}}
			case "missing-status":
				p.Status.InitContainerStatuses = nil
			case "missing-id":
				p.Status.InitContainerStatuses[0].ContainerID = ""
			case "status-change":
				p.Status.Message = "updated"
			case "missing-policy":
				s.stopRuntime = nil
			case "policy-executable":
				s.stopRuntime.RuntimeSHA256 = strings.Repeat("5", 64)
			case "node-runtime":
				n.node.Status.NodeInfo.ContainerRuntimeVersion = "containerd://foreign"
			case "node-boot":
				n.node.Status.NodeInfo.BootID = "other-boot"
			case "socket-replaced":
				obs.PeerAfter.SocketInode++
			case "cri-version":
				obs.CRIVersion = "wrong"
			case "runtime-process":
				obs.PeerAfter.StartTicks++
			case "missing-peer":
				obs.PeerBefore.PID = 99
				obs.PeerAfter.PID = 99
			case "live-task-missing":
				obs.TaskIDs = nil
			case "target-task":
				probe.Runtime.CTRContainerIDs = append(probe.Runtime.CTRContainerIDs, id)
				obs.TaskIDs = append(obs.TaskIDs, id)
			case "unknown-task":
				obs.TaskIDs = append(obs.TaskIDs, strings.Repeat("7", 64))
			case "task-read-error":
				obs.TaskListExit = nil
			case "other-target-container":
				exited := int32(2)
				probe.Runtime.Containers = append(probe.Runtime.Containers, OrdinaryStopContainer{ID: strings.Repeat("5", 64), PodUID: v.Placement.PodUID, SandboxID: strings.Repeat("b", 64), State: &exited})
			case "orphan-sandbox":
				ready := int32(0)
				probe.Runtime.Sandboxes = append(probe.Runtime.Sandboxes, OrdinaryStopSandbox{ID: strings.Repeat("6", 64), PodUID: v.Placement.PodUID, State: &ready})
			case "physical-cgroup":
				probe.CgroupDirs = append(probe.CgroupDirs, "/kubepods/pod"+v.Placement.PodUID)
			case "partial-process-walk":
				probe.ProcErrors = []string{"unavailable"}
			case "old-source":
				v.ProtocolVersion = 1
				probe.RuntimeIdentity = nil
			case "unpublished-scope":
				v.Scope = UnpublishedBootStopScope
			}
			isOriginal := v.Validate() == nil && s.inspectConfiguredNodeStop(v, n, p) == nil && ManagedPreBirthNodeStopPod(p, v.Placement)
			if cause == "original-status" {
				require.NoError(t, v.Validate())
				require.NoError(t, s.inspectConfiguredNodeStop(v, n, p))
				require.True(t, isOriginal)
				require.False(t, ManagedPreBirthEvictedPod(p, v.Placement))
				_, err := TerminalPodDigest(p)
				require.Error(t, err)
			} else {
				require.False(t, isOriginal)
			}
		})
	}
}
