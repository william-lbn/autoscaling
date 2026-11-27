package journal

import (
	"context"
	"encoding/json"
	vmv1 "github.com/neondatabase/autoscaling/neonvm/apis/neonvm/v1"
	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
	"github.com/stretchr/testify/require"
	core "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	"testing"
)

func migrationStoreFixture(t *testing.T) (*storeAPI, *Store, *Snapshot, vmv1.DSGAMigrationRequest, vmv1.DSGAObjectReference, MigrationSource) {
	t.Helper()
	api, store := newStoreAPI(t)
	initializeStore(t, api, store)
	model, request, crd, source := migrationFixture(t)
	_, encoded, err := encode(model, MaxEncodedBytes)
	require.NoError(t, err)
	api.change(func(vm *vmv1.VirtualMachine) {
		vm.Annotations[control.JournalAnnotation] = encoded
		vm.Generation = source.VMGeneration
		vm.Status.Phase = vmv1.VmRunning
		vm.Status.PodName = source.RunnerPod.Name
		vm.Status.Node = source.Node.Name
		vm.Spec.DSGABootstrap.RuntimeContractVersion = 1
		mode := vmv1.CpuScalingModeSysfs
		vm.Spec.CpuScalingMode = &mode
		vm.Spec.Guest.CPUs = vmv1.CPUs{Min: 500, Use: 500, Max: 2000}
		vm.Spec.PodResources = core.ResourceRequirements{Requests: core.ResourceList{core.ResourceCPU: resource.MustParse("2")}, Limits: core.ResourceList{core.ResourceCPU: resource.MustParse("2"), core.ResourceMemory: resource.MustParse("9Gi")}}
	})
	snapshot, err := store.Load(context.Background())
	require.NoError(t, err)
	raw, err := json.Marshal(snapshot.VirtualMachine().Spec)
	require.NoError(t, err)
	source.FrozenVMSpecSHA256 = rawDigest(raw)
	return api, store, snapshot, request, crd, source
}

func TestMigrationStoreLostAcceptRecoversOriginalUIDBeforeSourceRequalification(t *testing.T) {
	api, store, snapshot, request, crd, source := migrationStoreFixture(t)
	ctx := context.Background()
	api.mu.Lock()
	api.failAfterCommit = true
	api.mu.Unlock()
	_, _, err := store.BeginMigration(ctx, snapshot, snapshot.State().Owner, request, crd, source)
	var unknown *UnconfirmedWrite
	require.ErrorAs(t, err, &unknown)
	restarted := api.client(t)
	recovered, err := restarted.Load(ctx)
	require.NoError(t, err)
	require.NotNil(t, recovered.State().Migration)
	require.Equal(t, crd, recovered.State().Migration.Migration)
	// 新generation只表示排队意图，已接受Source不被新spec改写。即使源读取已经
	// 不可用，原Begin重放仍只返回原事实；新申请/新派发不能据此获得执行权。
	api.change(func(vm *vmv1.VirtualMachine) {
		vm.Generation++
		vm.Spec.Guest.CPUs.Use = 1500
		vm.Status.Phase = vmv1.VmMigrating
	})
	recovered, err = restarted.Load(ctx)
	require.NoError(t, err)
	before := recovered.ResourceVersion()
	result, d, err := restarted.BeginMigration(ctx, recovered, recovered.State().Owner, request, crd, MigrationSource{})
	require.NoError(t, err)
	require.Equal(t, Replayed, d)
	require.Equal(t, before, result.ResourceVersion())
	require.Equal(t, source, result.State().Migration.Source)
	newer := request
	newer.RequestID = "another-product-operation"
	name, err := newer.MigrationName()
	require.NoError(t, err)
	_, d, err = restarted.BeginMigration(ctx, result, result.State().Owner, newer, vmv1.DSGAObjectReference{Name: name, UID: "different-crd"}, MigrationSource{})
	require.NoError(t, err)
	require.Equal(t, Busy, d)
}

func TestMigrationStoreRejectsChangedOriginalSourceWithoutAnyCAS(t *testing.T) {
	for _, mode := range []string{"generation", "goal", "profile", "pod", "node"} {
		t.Run(mode, func(t *testing.T) {
			api, store, snapshot, request, crd, source := migrationStoreFixture(t)
			switch mode {
			case "generation":
				source.VMGeneration++
				source.CPU.Generation++
			case "goal":
				source.CPU.TargetMillicores = 1000
				source.CPU.QuotaUS = 100000
			case "profile":
				source.FrozenVMSpecSHA256 = source.QEMUABISHA256
			case "pod":
				source.RunnerPod.Name = "replacement"
			case "node":
				source.Node.Name = "replacement"
			}
			api.mu.Lock()
			before := api.patches
			api.mu.Unlock()
			_, d, err := store.BeginMigration(context.Background(), snapshot, snapshot.State().Owner, request, crd, source)
			require.Error(t, err)
			require.NotEqual(t, Accepted, d)
			api.mu.Lock()
			require.Equal(t, before, api.patches)
			api.mu.Unlock()
		})
	}
}
