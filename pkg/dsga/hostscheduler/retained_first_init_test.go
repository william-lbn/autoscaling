package hostscheduler

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/neondatabase/autoscaling/internal/dsgatest"
	vmv1 "github.com/neondatabase/autoscaling/neonvm/apis/neonvm/v1"
	"github.com/neondatabase/autoscaling/pkg/dsga/budget"
	"github.com/neondatabase/autoscaling/pkg/dsga/hostguard"
	"github.com/stretchr/testify/require"
	core "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func TestRetainedFailedFirstInitClosesOnlyOriginalPod(t *testing.T) {
	data, err := os.ReadFile("../hostguard/testdata/first-init-start-error.json")
	require.NoError(t, err)
	var actual core.Pod
	require.NoError(t, json.Unmarshal(data, &actual))
	for _, mode := range []string{"terminal", "running-vm", "another-pod", "restarted", "foreign-node", "wrong-policy", "registered-birth", "later-container-created", "missing-source", "lost-node-reply"} {
		t.Run(mode, func(t *testing.T) {
			s, f, n, claims, p := preBirthRetirementFixture(t)
			_, _, _, _, _, cm := ordinaryTrustedStopFixture(t)
			var source hostguard.OrdinaryStopSource
			require.NoError(t, json.Unmarshal([]byte(cm.Data[hostguard.OrdinaryStopSourceKey]), &source))
			ctx := context.Background()
			d := s.domains[n.Binding.NodeName]
			before, err := d.store.Load(ctx)
			require.NoError(t, err)
			row, err := before.State().Placement(string(p.UID))
			require.NoError(t, err)
			policy := hostguard.NodeStopRuntimePolicy{KubeletExecutable: "/opt/site/kubelet", KubeletSHA256: strings.Repeat("1", 64), KubeletVersion: "Kubernetes v1.36.6+rke2r1", NodeKubeletVersion: "v1.36.6+rke2r1", RuntimeExecutable: "/opt/site/containerd", RuntimeSHA256: strings.Repeat("2", 64), RuntimeVersion: "2.3.7-k3s1", CRIEndpoint: "unix:///run/site/containerd.sock", ResolvedSocket: "/run/site/containerd.sock"}
			f.Mutate(func(f *dsgatest.SchedulerAPI) {
				vm := f.VMs["testing/vm"]
				vm.DeletionTimestamp = nil
				vm.Status.Phase = vmv1.VmFailed
				p = f.Pods["testing/runner"]
				p.Spec.InitContainers = actual.DeepCopy().Spec.InitContainers
				p.Status = *actual.Status.DeepCopy()
				for i := range p.Spec.InitContainers {
					p.Spec.InitContainers[i].Resources = *p.Spec.Containers[0].Resources.DeepCopy()
				}
				f.Node.Status.NodeInfo.BootID = source.Probe.BootBefore
				f.Node.Status.NodeInfo.KubeletVersion = policy.NodeKubeletVersion
				f.Node.Status.NodeInfo.ContainerRuntimeVersion = "containerd://" + policy.RuntimeVersion
				switch mode {
				case "running-vm":
					vm.Status.Phase = vmv1.VmRunning
				case "another-pod":
					vm.Status.PodName = "next"
				case "restarted":
					vm.Status.RestartCount++
				case "foreign-node":
					vm.Status.Node = "another"
				case "later-container-created":
					p.Status.ContainerStatuses[0].ContainerID = "containerd://" + strings.Repeat("3", 64)
				case "lost-node-reply":
					f.LoseNodeReply = true
				}
				p = p.DeepCopy()
			})
			if mode == "registered-birth" {
				retainedUnpublishedRunnerFixture(t, claims, row, n, false)
			}
			source.ProtocolVersion = 2
			source.Scope = hostguard.ManagedPreBirthStopScope
			source.Binding, source.Origin, source.Placement = n.Binding, before.State().Origin, row
			source.ContainerNames = []string{"init/init", "init/init-kernel", "app/neonvm-runner"}
			source.Before = hostguard.OrdinaryStopPodFacts{Namespace: p.Namespace, Name: p.Name, UID: string(p.UID), NodeName: p.Spec.NodeName, Phase: p.Status.Phase, SpecSHA256: ordinaryTestCanonical(t, p.Spec), StatusSHA256: ordinaryTestCanonical(t, p.Status)}
			source.After = source.Before
			probe := &source.Probe
			kl := &probe.Kubelet
			kl.Exe, kl.ExeSHA256, kl.Version, kl.Endpoint, kl.ResolvedSocket = policy.KubeletExecutable, policy.KubeletSHA256, policy.KubeletVersion, policy.CRIEndpoint, policy.ResolvedSocket
			peer := hostguard.NodeStopPeer{PID: 99, StartTicks: 23, Executable: policy.RuntimeExecutable, SHA256: policy.RuntimeSHA256, SocketDevice: 3, SocketInode: 8}
			probe.ProcEnumerated = append(probe.ProcEnumerated, peer.PID)
			probe.Processes = append(probe.Processes, hostguard.OrdinaryStopProcess{PID: peer.PID, CgroupPaths: []string{"/system.slice/runtime.service"}})
			zero := int32(0)
			probe.RuntimeIdentity = &hostguard.NodeStopRuntimeObservation{Policy: policy, PeerBefore: peer, PeerAfter: peer, NodeKubeletBefore: policy.NodeKubeletVersion, NodeKubeletAfter: policy.NodeKubeletVersion, NodeRuntimeBefore: "containerd://" + policy.RuntimeVersion, NodeRuntimeAfter: "containerd://" + policy.RuntimeVersion, CRIName: "containerd", CRIVersion: policy.RuntimeVersion, CRIAPI: "v1", TaskListExit: &zero, TaskIDs: []string{probe.Live.ContainerID}}
			require.NoError(t, source.Validate())
			raw, err := json.Marshal(source)
			require.NoError(t, err)
			cm = cm.DeepCopy()
			cm.Name = hostguard.OrdinaryStopClaimName(string(p.UID))
			cm.Annotations[hostguard.OrdinaryStopSourceMarker] = source.Scope
			cm.Data[hostguard.OrdinaryStopSourceKey] = string(raw)
			if mode != "missing-source" {
				require.NoError(t, claims.Tracker().Create(core.SchemeGroupVersion.WithResource("configmaps"), cm, cm.Namespace))
			}
			ref := hostguard.OrdinaryStopReference{Claim: budget.ObjectRef{Name: cm.Name, UID: string(cm.UID)}, SHA256: ordinaryTestHash(raw), SpecSHA256: source.Before.SpecSHA256}
			refBytes, err := json.Marshal(ref)
			require.NoError(t, err)
			f.Mutate(func(f *dsgatest.SchedulerAPI) {
				p = f.Pods["testing/runner"]
				p.Annotations[hostguard.OrdinaryStopSourceAnnotation] = string(refBytes)
				p = p.DeepCopy()
			})
			if mode == "wrong-policy" {
				policy.RuntimeSHA256 = strings.Repeat("9", 64)
			}
			d.store, err = hostguard.NewStoreWithStopRuntime(s.core, f.Core.CoordinationV1(), n.Binding, s.holder, &policy)
			require.NoError(t, err)
			s.domains[n.Binding.NodeName] = d
			err = s.retirePod(ctx, d, p)
			if mode == "lost-node-reply" {
				err = s.retirePod(ctx, d, p)
			}
			ok := mode == "terminal" || mode == "lost-node-reply"
			after, readErr := d.store.Load(ctx)
			require.NoError(t, readErr)
			vm, readErr := s.vm.NeonvmV1().VirtualMachines(p.Namespace).Get(ctx, row.VMName, metav1.GetOptions{})
			require.NoError(t, readErr)
			require.Nil(t, vm.DeletionTimestamp)
			require.Equal(t, row.VMUID, string(vm.UID))
			seen, readErr := s.core.Pods(p.Namespace).Get(ctx, p.Name, metav1.GetOptions{})
			require.NoError(t, readErr)
			if !ok {
				require.Error(t, err)
				require.Equal(t, before.State(), after.State())
				require.Contains(t, seen.Finalizers, hostguard.PodProtectionFinalizer)
				require.Empty(t, vm.Annotations[hostguard.VMRetirementAnnotation])
				return
			}
			require.NoError(t, err)
			_, err = after.State().Placement(row.PodUID)
			require.Error(t, err)
			intent, err := hostguard.InspectRetirement(seen)
			require.NoError(t, err)
			require.Equal(t, hostguard.FirstInitStopRetirement, intent.ProtocolVersion)
			require.Equal(t, &ref, intent.ManagedPreBirthStopSource)
			require.NotContains(t, seen.Finalizers, hostguard.PodProtectionFinalizer)
			require.NotEmpty(t, vm.Annotations[hostguard.VMRetirementAnnotation])
		})
	}
}
