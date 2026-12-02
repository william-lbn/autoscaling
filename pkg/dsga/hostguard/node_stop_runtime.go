package hostguard

import (
	"fmt"
	vmv1 "github.com/neondatabase/autoscaling/neonvm/apis/neonvm/v1"
	"path"
	"slices"
	"strings"
	"time"

	core "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// NodeStopRuntimePolicy is accepted only from the Scheduler's site-owned
// startup configuration for one original Node/Lease domain. The source
// ConfigMap's observations cannot select or override this policy.
type NodeStopRuntimePolicy struct {
	KubeletExecutable  string `json:"kubelet_executable"`
	KubeletSHA256      string `json:"kubelet_sha256"`
	KubeletVersion     string `json:"kubelet_version"`
	NodeKubeletVersion string `json:"node_kubelet_version"`
	RuntimeExecutable  string `json:"runtime_executable"`
	RuntimeSHA256      string `json:"runtime_sha256"`
	RuntimeVersion     string `json:"runtime_version"`
	CRIEndpoint        string `json:"cri_endpoint"`
	ResolvedSocket     string `json:"resolved_socket"`
}

func (p NodeStopRuntimePolicy) Validate() error {
	for _, value := range []string{p.KubeletExecutable, p.RuntimeExecutable, p.ResolvedSocket, strings.TrimPrefix(p.CRIEndpoint, "unix://")} {
		if !path.IsAbs(value) || value == "/" || path.Clean(value) != value || strings.ContainsAny(value, "\x00\r\n") {
			return fmt.Errorf("invalid configured Node stop executable/socket path")
		}
	}
	if !strings.HasPrefix(p.CRIEndpoint, "unix:///") || !retirementDigest(p.KubeletSHA256) || !retirementDigest(p.RuntimeSHA256) ||
		!strings.HasPrefix(p.KubeletVersion, "Kubernetes v") || !strings.HasPrefix(p.NodeKubeletVersion, "v") || p.RuntimeVersion == "" ||
		strings.ContainsAny(p.NodeKubeletVersion+p.RuntimeVersion, " /\r\n\x00") {
		return fmt.Errorf("invalid configured kubelet or CRI server identity")
	}
	return nil
}

// The trusted node observer must collect process births and SO_PEERCRED on
// the same resolved Unix socket before and after the complete physical scan.
// The live control joins a running CRI container and a containerd task.
type NodeStopRuntimeObservation struct {
	Policy            NodeStopRuntimePolicy `json:"observed_identity"`
	PeerBefore        NodeStopPeer          `json:"peer_before"`
	PeerAfter         NodeStopPeer          `json:"peer_after"`
	NodeKubeletBefore string                `json:"node_kubelet_before"`
	NodeKubeletAfter  string                `json:"node_kubelet_after"`
	NodeRuntimeBefore string                `json:"node_runtime_before"`
	NodeRuntimeAfter  string                `json:"node_runtime_after"`
	CRIName           string                `json:"cri_name"`
	CRIVersion        string                `json:"cri_version"`
	CRIAPI            string                `json:"cri_api"`
	TaskListExit      *int32                `json:"task_list_exit"`
	TaskIDs           []string              `json:"task_ids"`
}
type NodeStopPeer struct {
	PID          uint32 `json:"pid"`
	StartTicks   uint64 `json:"start_ticks"`
	Executable   string `json:"executable"`
	SHA256       string `json:"sha256"`
	SocketDevice uint64 `json:"socket_device"`
	SocketInode  uint64 `json:"socket_inode"`
}

func (v OrdinaryStopSource) validateRuntimeIdentity() error {
	p := v.Probe
	k := p.Kubelet
	obs := p.RuntimeIdentity
	if v.ProtocolVersion == 1 {
		if obs != nil || k.Exe != "/usr/local/bin/kubelet" || k.Version != "Kubernetes v1.31.2" ||
			(k.Endpoint != "unix:///run/containerd/containerd.sock" && k.Endpoint != "unix:///var/run/containerd/containerd.sock") ||
			k.ResolvedSocket != "/run/containerd/containerd.sock" {
			return fmt.Errorf("historical Node stop kubelet identity differs")
		}
		return nil
	}
	if v.ProtocolVersion != 2 || v.Scope != ManagedPreBirthStopScope || obs == nil || obs.Policy.Validate() != nil {
		return fmt.Errorf("original managed pre-birth stop runtime identity is absent")
	}
	s := obs.Policy
	peer := obs.PeerBefore
	if k.Exe != s.KubeletExecutable || k.ExeSHA256 != s.KubeletSHA256 || k.Version != s.KubeletVersion ||
		k.Endpoint != s.CRIEndpoint || k.ResolvedSocket != s.ResolvedSocket ||
		peer != obs.PeerAfter || peer.PID == 0 || peer.PID == k.PID || !slices.Contains(p.ProcEnumerated, peer.PID) || peer.StartTicks == 0 || peer.SocketDevice == 0 || peer.SocketInode == 0 ||
		peer.Executable != s.RuntimeExecutable || peer.SHA256 != s.RuntimeSHA256 ||
		obs.CRIName != "containerd" || obs.CRIAPI != "v1" || obs.CRIVersion != s.RuntimeVersion ||
		obs.NodeKubeletBefore != s.NodeKubeletVersion || obs.NodeKubeletAfter != obs.NodeKubeletBefore ||
		obs.NodeRuntimeBefore != "containerd://"+s.RuntimeVersion || obs.NodeRuntimeAfter != obs.NodeRuntimeBefore ||
		obs.TaskListExit == nil || *obs.TaskListExit != 0 || len(obs.TaskIDs) == 0 || !slices.Contains(obs.TaskIDs, p.Live.ContainerID) {
		return fmt.Errorf("original node process, CRI peer, or live task control changed")
	}
	seen := map[string]bool{}
	for _, id := range obs.TaskIDs {
		if !ordinaryID(id) || seen[id] || !slices.Contains(p.Runtime.CTRContainerIDs, id) {
			return fmt.Errorf("invalid containerd task inventory")
		}
		seen[id] = true
	}
	for _, c := range p.Runtime.Containers {
		if c.PodUID == v.Placement.PodUID && seen[c.ID] {
			return fmt.Errorf("original failed Pod still has a containerd task")
		}
	}
	return nil
}

// Only the first regular init container's native StartError is admitted.
// No later container or previous attempt may have an execution identity.
// This predicate alone never releases a reservation.
func FirstInitStartError(pod *core.Pod, p Placement) bool {
	if !originalDeletingManagedPod(pod, p) || pod.Status.Reason != "" || len(pod.Spec.InitContainers) == 0 ||
		len(pod.Status.InitContainerStatuses) != len(pod.Spec.InitContainers) || len(pod.Status.ContainerStatuses) != 1 {
		return false
	}
	for i, c := range pod.Spec.InitContainers {
		s := pod.Status.InitContainerStatuses[i]
		if c.RestartPolicy != nil || s.Name != c.Name || !withoutPriorAttempt(s) {
			return false
		}
		if i > 0 {
			if !neverCreated(s) {
				return false
			}
			continue
		}
		t := s.State.Terminated
		if t == nil || s.State.Running != nil || s.State.Waiting != nil || t.Reason != "StartError" || t.ExitCode != 128 ||
			!strings.HasPrefix(s.ContainerID, "containerd://") || !ordinaryID(strings.TrimPrefix(s.ContainerID, "containerd://")) ||
			t.ContainerID != s.ContainerID || (!t.StartedAt.IsZero() && !t.StartedAt.Time.Equal(time.Unix(0, 0))) || t.FinishedAt.IsZero() ||
			!t.FinishedAt.Time.After(time.Unix(0, 0)) || s.ImageID == "" {
			return false
		}
	}
	app := pod.Status.ContainerStatuses[0]
	return app.Name == "neonvm-runner" && withoutPriorAttempt(app) && neverCreated(app)
}
func withoutPriorAttempt(s core.ContainerStatus) bool {
	return !s.Ready && (s.Started == nil || !*s.Started) && s.RestartCount == 0 && s.LastTerminationState == (core.ContainerState{})
}
func neverCreated(s core.ContainerStatus) bool {
	return s.ContainerID == "" && s.ImageID == "" && s.State.Terminated == nil && s.State.Running == nil && s.State.Waiting != nil && s.State.Waiting.Reason == "PodInitializing"
}

func (s *Store) inspectConfiguredNodeStop(v OrdinaryStopSource, snapshot *Snapshot, pod *core.Pod) error {
	if v.ProtocolVersion == 1 {
		if FirstInitStartError(pod, v.Placement) {
			return fmt.Errorf("first-init StartError requires a site-bound node stop source")
		}
		return nil
	}
	if s.stopRuntime == nil || snapshot.node == nil || v.Probe.RuntimeIdentity == nil || *s.stopRuntime != v.Probe.RuntimeIdentity.Policy ||
		snapshot.node.UID != s.binding.NodeUID || snapshot.node.Name != s.binding.NodeName ||
		snapshot.node.Status.NodeInfo.BootID != v.Probe.BootBefore || snapshot.node.Status.NodeInfo.KubeletVersion != s.stopRuntime.NodeKubeletVersion ||
		snapshot.node.Status.NodeInfo.ContainerRuntimeVersion != "containerd://"+s.stopRuntime.RuntimeVersion ||
		!FirstInitStartError(pod, v.Placement) {
		return fmt.Errorf("site-approved Node stop runtime or original init failure does not match")
	}
	sha, err := OrdinaryPodStatusSHA(pod)
	if err != nil || v.Before.StatusSHA256 != sha {
		return fmt.Errorf("original init status changed since physical capture")
	}
	id := strings.TrimPrefix(pod.Status.InitContainerStatuses[0].ContainerID, "containerd://")
	if slices.Contains(v.Probe.RuntimeIdentity.TaskIDs, id) {
		return fmt.Errorf("original first init task still exists")
	}
	for _, c := range v.Probe.Runtime.Containers {
		if c.PodUID == v.Placement.PodUID && c.ID != id {
			return fmt.Errorf("additional target container contradicts first-init failure")
		}
	}
	return nil
}

// The immutable UID/owner and deletion barriers also apply to the historical
// evicted-Pod path, whose runtime and receipt format remain unchanged.
func originalDeletingManagedPod(pod *core.Pod, p Placement) bool {
	if pod == nil || pod.ResourceVersion == "" || pod.DeletionTimestamp == nil || pod.Spec.RestartPolicy != core.RestartPolicyNever ||
		pod.Status.Phase != core.PodFailed || pod.Spec.NodeName == "" || len(pod.Spec.EphemeralContainers) != 0 ||
		len(pod.Status.EphemeralContainerStatuses) != 0 || len(pod.Spec.Containers) != 1 || pod.Spec.Containers[0].Name != "neonvm-runner" ||
		pod.Namespace != p.Namespace || pod.Name != p.PodName || string(pod.UID) != p.PodUID || len(pod.OwnerReferences) != 1 {
		return false
	}
	owner := metav1.GetControllerOf(pod)
	return owner != nil && owner.APIVersion == "vm.neon.tech/v1" && owner.Kind == "VirtualMachine" && owner.Name == p.VMName && string(owner.UID) == p.VMUID
}
func ManagedPreBirthNodeStopPod(pod *core.Pod, p Placement) bool {
	return ManagedPreBirthEvictedPod(pod, p) || FirstInitStartError(pod, p)
}

// FirstInitStopRetirement may close the original Pod while the failed VM and
// its project are retained. Its immutable source must use runtime protocol v2.
const FirstInitStopRetirement uint32 = 6

func (r Retirement) preBirthNodeStop() bool {
	return r.ProtocolVersion == 4 || r.ProtocolVersion == FirstInitStopRetirement
}

// AllowsOriginalVMClosure checks the VM side only. The host transaction also
// rereads the original Pod, its immutable node attestation, the journal digest
// and both Runner birth objects before releasing the exact original placement.
func (r Retirement) AllowsOriginalVMClosure(vm *vmv1.VirtualMachine) bool {
	if vm == nil {
		return false
	}
	if r.ProtocolVersion != FirstInitStopRetirement {
		return vm.DeletionTimestamp != nil
	}
	p := r.Placement
	held, err := vm.DSGABootstrapHeld()
	return err == nil && !held && vm.Spec.DSGABootstrap != nil && vm.Spec.DSGABootstrap.Ready &&
		vm.Namespace == p.Namespace && vm.Name == p.VMName && string(vm.UID) == p.VMUID &&
		vm.Spec.DSGABootstrap.Incarnation == p.Incarnation && vm.ResourceVersion != "" &&
		vm.Status.Phase == vmv1.VmFailed && vm.Status.PodName == p.PodName && vm.Status.RestartCount == 0 &&
		(vm.Status.Node == "" || vm.Status.Node == r.Binding.NodeName)
}
