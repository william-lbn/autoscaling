package owner

import (
	"bytes"
	"compress/zlib"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	jsonpatch "github.com/evanphx/json-patch/v5"
	vmv1 "github.com/neondatabase/autoscaling/neonvm/apis/neonvm/v1"
	vmfake "github.com/neondatabase/autoscaling/neonvm/client/clientset/versioned/fake"
	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
	"github.com/neondatabase/autoscaling/pkg/dsga/budget"
	"github.com/neondatabase/autoscaling/pkg/dsga/journal"
	"github.com/neondatabase/autoscaling/pkg/dsga/pgexec"
	"github.com/neondatabase/autoscaling/pkg/dsga/vmguard"
	"github.com/stretchr/testify/require"
	coordination "k8s.io/api/coordination/v1"
	core "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	kubefake "k8s.io/client-go/kubernetes/fake"
	kt "k8s.io/client-go/testing"
	"os"
	"strings"
	"testing"
	"time"
)

type sourceClosureFixture struct {
	session   *Session
	core      *kubefake.Clientset
	vms       *vmfake.Clientset
	model     journal.Model
	birth     vmguard.Birth
	seal      vmguard.MigrationSourceSeal
	loseReply bool
}

func originalClosureFixture(t *testing.T, sealPresent bool) *sourceClosureFixture {
	t.Helper()
	raw, err := os.ReadFile("../journal/testdata/migration-no-resume.json")
	require.NoError(t, err)
	var fixture struct {
		Model journal.Model `json:"model"`
	}
	require.NoError(t, json.Unmarshal(raw, &fixture))
	m := fixture.Model
	b := journal.Binding{Namespace: "testing", Name: "vm-name", VMUID: types.UID(m.VMUID), Incarnation: m.Incarnation}
	h := strings.Repeat("b", 64)
	m.Migration.Source.Birth.Name = vmguard.BindingName(b)
	m.Migration.Request.SourceBirth = m.Migration.Source.Birth
	m.Migration.SourceRouteClosureSHA256 = h
	modelRaw, err := json.Marshal(m)
	require.NoError(t, err)
	// fixture进入原Store也必须使用原zlib-v1完整envelope，不能把裸Model当账本。
	require.NoError(t, m.Validate())
	var zipped bytes.Buffer
	writer := zlib.NewWriter(&zipped)
	_, err = writer.Write(modelRaw)
	require.NoError(t, err)
	require.NoError(t, writer.Close())
	hash := sha256.Sum256(modelRaw)
	wireRaw, err := json.Marshal(map[string]any{"version": uint32(1), "encoding": "zlib-v1", "incarnation": m.Incarnation, "sha256": hex.EncodeToString(hash[:]), "data": zipped.Bytes()})
	require.NoError(t, err)

	cpu := m.Migration.Source.CPU
	yes := true
	vm := &vmv1.VirtualMachine{ObjectMeta: metav1.ObjectMeta{Namespace: b.Namespace, Name: b.Name, UID: b.VMUID, ResourceVersion: "1", Generation: m.Migration.Source.VMGeneration, Annotations: map[string]string{control.ModeAnnotation: "1:" + b.Incarnation, control.JournalAnnotation: string(wireRaw)}}, Spec: vmv1.VirtualMachineSpec{DSGABootstrap: &vmv1.DSGABootstrap{ProtocolVersion: 1, RuntimeContractVersion: 1, VMUID: m.VMUID, Incarnation: m.Incarnation, ComputeInstanceID: m.PGInstance.ComputeInstanceID, ConfigSecretUID: "config-uid", Ready: true}, Guest: vmv1.Guest{CPUs: vmv1.CPUs{Min: 500, Use: vmv1.MilliCPU(cpu.TargetMillicores), Max: vmv1.MilliCPU(cpu.MaximumMillicores)}}, PodResources: core.ResourceRequirements{Requests: core.ResourceList{core.ResourceCPU: *resource.NewMilliQuantity(int64(cpu.CommittedMillicores), resource.DecimalSI)}, Limits: core.ResourceList{core.ResourceCPU: *resource.NewMilliQuantity(int64(cpu.CommittedMillicores), resource.DecimalSI)}}}, Status: vmv1.VirtualMachineStatus{Phase: vmv1.VmMigrating}}
	vms := vmfake.NewSimpleClientset(vm)
	store, err := journal.NewStore(vms.NeonvmV1().VirtualMachines(b.Namespace), b)
	require.NoError(t, err)
	stamp := metav1.NewMicroTime(time.Now())
	seconds, transitions := int32(60), int32(0)
	holder := m.Owner.HolderID
	lease := &coordination.Lease{ObjectMeta: metav1.ObjectMeta{Namespace: b.Namespace, Name: journal.LeaseName(b), UID: "owner-lease", ResourceVersion: "1", Annotations: map[string]string{journal.LeaseBindingAnnotation: journal.LeaseMarker(b)}, OwnerReferences: []metav1.OwnerReference{{APIVersion: "vm.neon.tech/v1", Kind: "VirtualMachine", Name: b.Name, UID: b.VMUID, Controller: &yes}}}, Spec: coordination.LeaseSpec{HolderIdentity: &holder, LeaseDurationSeconds: &seconds, LeaseTransitions: &transitions, AcquireTime: &stamp, RenewTime: &stamp}}
	coreClient := kubefake.NewSimpleClientset(lease)
	session := &Session{ctx: context.Background(), client: coreClient.CoordinationV1().Leases(b.Namespace), coord: coreClient.CoordinationV1(), store: store, binding: b, leaseUID: lease.UID, actor: m.Owner, apiTimeout: time.Second}
	born := vmguard.Birth{ProtocolVersion: 1, Identity: vmguard.Identity{VMUID: m.VMUID, Incarnation: m.Incarnation, RunnerPodUID: m.Migration.Source.RunnerPod.UID, RunnerBootID: cpu.Identity.RunnerBootID, NodeUID: m.Migration.Source.Node.UID, MinimumBytes: 1 << 30, MaximumBytes: 4 << 30, BlockBytes: vmguard.VirtioBlockBytes}, StateClaim: budget.ObjectRef{Name: "original-runner-state", UID: "original-state-uid"}}
	require.NoError(t, born.Validate())
	birthRef := budget.ObjectRef{Name: m.Migration.Source.Birth.Name, UID: m.Migration.Source.Birth.UID}
	makeClaim := func(name, uid, kind string, value any) *core.ConfigMap {
		data, err := json.Marshal(value)
		require.NoError(t, err)
		return &core.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: b.Namespace, Name: name, UID: types.UID(uid), ResourceVersion: "1", Labels: map[string]string{vmguard.ClaimLabel: kind}, Finalizers: []string{vmguard.ProtectionFinalizer}, OwnerReferences: []metav1.OwnerReference{{APIVersion: "vm.neon.tech/v1", Kind: "VirtualMachine", Name: b.Name, UID: b.VMUID, Controller: &yes, BlockOwnerDeletion: &yes}}}, Immutable: &yes, Data: map[string]string{vmguard.ClaimKey: string(data)}}
	}
	_, err = coreClient.CoreV1().ConfigMaps(b.Namespace).Create(context.Background(), makeClaim(birthRef.Name, birthRef.UID, "binding-v1", born), metav1.CreateOptions{})
	require.NoError(t, err)
	accepted, err := json.Marshal(m.Migration.Source)
	require.NoError(t, err)
	intent := vmguard.MigrationSourceQuitIntent{ProtocolVersion: 1, Identity: born.Identity, BirthClaim: birthRef, StateClaim: born.StateClaim, Migration: m.Migration.Migration, Owner: m.Owner, LeaseUID: string(lease.UID), NoResumeSequence: m.Migration.SourceNoResumeIntentSequence, SourceRouteClosureSHA256: h, AcceptedSourceSHA256: vmguard.SourceDigest(accepted), LaunchNonce: strings.Repeat("a", 32), CommandSHA256: h, ContainerID: "containerd://original", QEMUPID: cpu.QEMUPID, QEMUStartTicks: cpu.QEMUStartTicks, RecordSequence: 7, RecordSHA256: h, InitialCompleteSHA256: h, MigrationCompleted: json.RawMessage(`{"status":"completed"}`), SourcePostMigrate: json.RawMessage(`{"status":"postmigrate","running":false}`)}
	exited := vmguard.ProcessExit{ProtocolVersion: 1, Identity: born.Identity, BirthClaim: birthRef, StateClaim: born.StateClaim, LaunchNonce: intent.LaunchNonce, CommandSHA256: h, ProcessID: cpu.QEMUPID, RecordSequence: intent.RecordSequence, RecordSHA256: h, ContainerID: intent.ContainerID}
	seal := vmguard.MigrationSourceSeal{ProtocolVersion: 1, Intent: intent, Exit: exited, ExitClaim: budget.ObjectRef{Name: vmguard.ExitClaimName(b, born), UID: "original-exit-uid"}}
	require.NoError(t, seal.Validate())
	if sealPresent {
		for _, cm := range []*core.ConfigMap{makeClaim(seal.ExitClaim.Name, seal.ExitClaim.UID, "process-exit-v1", exited), makeClaim(vmguard.MigrationSourceSealName(b, born, intent.Migration), "original-seal-uid", "migration-source-seal-v1", seal)} {
			_, err = coreClient.CoreV1().ConfigMaps(b.Namespace).Create(context.Background(), cm, metav1.CreateOptions{})
			require.NoError(t, err)
		}
	}
	f := &sourceClosureFixture{session: session, core: coreClient, vms: vms, model: m, birth: born, seal: seal}
	vms.PrependReactor("patch", "virtualmachines", func(action kt.Action) (bool, runtime.Object, error) {
		current, err := vms.Tracker().Get(vmv1.SchemeGroupVersion.WithResource("virtualmachines"), b.Namespace, b.Name)
		if err != nil {
			return true, nil, err
		}
		encoded, err := json.Marshal(current)
		if err != nil {
			return true, nil, err
		}
		patch, err := jsonpatch.DecodePatch(action.(kt.PatchAction).GetPatch())
		if err != nil {
			return true, nil, err
		}
		updated, err := patch.Apply(encoded)
		if err != nil {
			return true, nil, err
		}
		var next vmv1.VirtualMachine
		if err = json.Unmarshal(updated, &next); err != nil {
			return true, nil, err
		}
		next.ResourceVersion = "2"
		if err = vms.Tracker().Update(vmv1.SchemeGroupVersion.WithResource("virtualmachines"), &next, b.Namespace); err != nil {
			return true, nil, err
		}
		if f.loseReply {
			f.loseReply = false
			return true, nil, errors.New("fixture committed source seal CAS lost reply")
		}
		return true, &next, nil
	})
	require.NoError(t, session.Check(context.Background()))
	return f
}

// Kube/Owner/CAS来源模型，无PG/Root/QMP客户端，也不宣称真实跨Host资格。

func TestOwnerSourceClosureRecordsOnlyOriginalSeal(t *testing.T) {
	f := originalClosureFixture(t, true)
	uid := f.model.Migration.Source.RunnerPod.UID
	state, handled, err := f.session.AdvanceMigrationSourceClosure(context.Background(), f.core.CoreV1(), uid)
	require.NoError(t, err)
	require.True(t, handled)
	require.True(t, state.SourceSealed)
	require.Equal(t, pgexec.Recorded, state.Progress)
	current, err := f.session.store.Load(context.Background())
	require.NoError(t, err)
	op := current.State().Migration
	require.NotNil(t, op.SourceExit)
	require.Zero(t, op.TargetMayHaveRunSequence)
	require.Nil(t, current.State().RuntimeBinding)
	require.Equal(t, f.model.Migration.Source, op.Source)
	state, handled, err = f.session.AdvanceMigrationSourceClosure(context.Background(), f.core.CoreV1(), uid)
	require.NoError(t, err)
	require.True(t, handled)
	require.Equal(t, pgexec.ExternalStep, state.Progress)
	patches := 0
	for _, a := range f.vms.Actions() {
		if a.GetVerb() == "patch" {
			patches++
		}
	}
	require.Equal(t, 1, patches)
}
func TestOwnerSourceClosureCASReplyLossStaysUnknownUntilOriginalReadback(t *testing.T) {
	f := originalClosureFixture(t, true)
	f.loseReply = true
	uid := f.model.Migration.Source.RunnerPod.UID
	state, handled, err := f.session.AdvanceMigrationSourceClosure(context.Background(), f.core.CoreV1(), uid)
	require.True(t, handled)
	var unconfirmed *journal.UnconfirmedWrite
	require.ErrorAs(t, err, &unconfirmed)
	require.False(t, state.SourceSealed)
	state, handled, err = f.session.AdvanceMigrationSourceClosure(context.Background(), f.core.CoreV1(), uid)
	require.NoError(t, err)
	require.True(t, handled)
	require.True(t, state.SourceSealed)
	require.Equal(t, pgexec.ExternalStep, state.Progress)
	current, err := f.session.store.Load(context.Background())
	require.NoError(t, err)
	require.Zero(t, current.State().Migration.TargetMayHaveRunSequence)
	require.Nil(t, current.State().RuntimeBinding)
	patches := 0
	for _, a := range f.vms.Actions() {
		if a.GetVerb() == "patch" {
			patches++
		}
	}
	require.Equal(t, 1, patches, "lost reply must not cause a second source seal write")
}
func TestOwnerSourceClosureMissingSealAndForeignPodRetainOriginalWAL(t *testing.T) {
	f := originalClosureFixture(t, false)
	uid := f.model.Migration.Source.RunnerPod.UID
	for _, pod := range []string{uid, "replacement-source-pod"} {
		_, handled, err := f.session.AdvanceMigrationSourceClosure(context.Background(), f.core.CoreV1(), pod)
		require.True(t, handled)
		require.Error(t, err)
	}
	current, err := f.session.store.Load(context.Background())
	require.NoError(t, err)
	require.Equal(t, f.model.Migration, current.State().Migration)
	for _, a := range f.vms.Actions() {
		require.NotEqual(t, "patch", a.GetVerb())
	}
}
func TestOwnerSourceClosureRejectsReplacedExitSourceAndLostLease(t *testing.T) {
	for _, kind := range []string{"exit-uid", "lease-holder"} {
		t.Run(kind, func(t *testing.T) {
			f := originalClosureFixture(t, true)
			b := f.session.binding
			if kind == "exit-uid" {
				cm, err := f.core.CoreV1().ConfigMaps(b.Namespace).Get(context.Background(), f.seal.ExitClaim.Name, metav1.GetOptions{})
				require.NoError(t, err)
				cm.UID = "replacement-exit"
				require.NoError(t, f.core.Tracker().Update(core.SchemeGroupVersion.WithResource("configmaps"), cm, b.Namespace))
			} else {
				lease, err := f.core.CoordinationV1().Leases(b.Namespace).Get(context.Background(), journal.LeaseName(b), metav1.GetOptions{})
				require.NoError(t, err)
				holder := "replacement-holder"
				lease.Spec.HolderIdentity = &holder
				require.NoError(t, f.core.Tracker().Update(coordination.SchemeGroupVersion.WithResource("leases"), lease, b.Namespace))
			}
			_, _, err := f.session.AdvanceMigrationSourceClosure(context.Background(), f.core.CoreV1(), f.model.Migration.Source.RunnerPod.UID)
			require.Error(t, err)
			for _, a := range f.vms.Actions() {
				require.NotEqual(t, "patch", a.GetVerb())
			}
		})
	}
}
func TestOwnerSourceClosureRunsWithoutPGAndHonorsCancellation(t *testing.T) {
	f := originalClosureFixture(t, false)
	ctx, cancel := context.WithCancel(context.Background())
	calls := 0
	handled, err := f.session.RunMigrationSourceClosure(ctx, f.core.CoreV1(), f.model.Migration.Source.RunnerPod.UID, time.Millisecond, func(state MigrationSourceClosureState, err error) {
		calls++
		require.Error(t, err)
		require.False(t, state.SourceSealed)
		cancel()
	})
	require.True(t, handled)
	require.ErrorIs(t, err, context.Canceled)
	require.Equal(t, 1, calls)
}
func TestOwnerSourceClosureRejectsUnboundSession(t *testing.T) {
	var session *Session
	_, _, err := session.AdvanceMigrationSourceClosure(context.Background(), kubefake.NewSimpleClientset().CoreV1(), "source")
	require.ErrorIs(t, err, ErrLeadershipLost)
}
