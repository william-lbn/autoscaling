//go:build linux

package resourceguard

import (
	"bytes"
	"context"
	"errors"
	"reflect"
	"testing"
)

func TestCompactArrayStartupScope(t *testing.T) {
	q := arrayRegistryWireFixture()
	if !compactStartupArray(q) {
		t.Fatal("register")
	}
	q.Op = arrayRegistryPopulate
	q.RegistrationNonce[0] = 3
	q.Bytes = (q.StartupBuffers*q.Ranges[0].Element + 4095) &^ 4095
	if !compactStartupArray(q) {
		t.Fatal("startup populate")
	}
	for _, change := range []func(*arrayRegistryWireRequest){
		func(v *arrayRegistryWireRequest) { v.Generation++ },
		func(v *arrayRegistryWireRequest) { v.Revision++ },
		func(v *arrayRegistryWireRequest) { v.Bytes++ },
		func(v *arrayRegistryWireRequest) { v.Op = arrayRegistryRetireBegin; v.Bytes = 0 },
	} {
		v := q
		change(&v)
		if compactStartupArray(v) {
			t.Fatal("non-startup admission")
		}
	}
}
func TestCompactArrayRuntimePolicyOriginal(t *testing.T) {
	source := compactBindingSource(t)
	raw := compactRoleRuntimeFixture(t, source)
	// This fixture has a split template but no enabled native array helper.
	out, e := deriveArrayAuthorityRuntime(raw, source)
	if e != nil || !reflect.DeepEqual(out, arrayAuthorityRuntime{}) {
		t.Fatal("absent helper retained an array capability", out.protocol, e)
	}
}
func checkCompactArrayRuntimePolicy(t *testing.T, raw []byte, source SourceConfig) {
	t.Helper()
	out, e := deriveArrayAuthorityRuntime(raw, source)
	if out.protocol != 1 || e != nil {
		t.Fatal(out.protocol, e)
	}
	assets, e := RenderRuntimePolicyAssets(raw)
	if e != nil || !bytes.Equal(assets["dsga-normal-split.json"], out.splitRaw) {
		t.Fatal("original split file differs")
	}
	role, e := compactInitialRolePolicy(raw, source.Limits)
	if e != nil || role != out.split {
		t.Fatal("role targets differ")
	}
	source.Config.ComputeInstanceID = "changed"
	if out, e = deriveArrayAuthorityRuntime(raw, source); e == nil || !reflect.DeepEqual(out, arrayAuthorityRuntime{}) {
		t.Fatal("stale policy reused")
	}
}
func TestNativeRPCProcessCPU(t *testing.T) {
	if nativeCPUInterval(-1, 2) != -1 || nativeCPUInterval(2, 1) != -1 || nativeCPUInterval(5, 3005) != 3 {
		t.Fatal("CPU interval")
	}
	r := newNativeRPCTiming(context.Background(), "array")
	r.acquired()
	if nativeCPUInterval(r.cpuStart, r.cpuAtLock) < 0 {
		t.Fatal("invalid monotonic process sample")
	}
}

type compactInterruptKernel struct {
	*fixtureKernel
	reads int
}

func (k *compactInterruptKernel) readBoundsInterruptible(id Identity, l Limits, gate *compactBeginGate) (Evidence, error) {
	k.reads++
	gate.enter()
	defer gate.leave()
	return Evidence{}, &kernelBoundsSourceError{step: "cgroup_task_activity", err: errCompactBeginPending}
}
func TestCompactSnapshotSeparateFromAuthority(t *testing.T) {
	g, k, c := fixtureGuard(t)
	live := &compactInterruptKernel{fixtureKernel: k}
	g.kernel = live
	if _, err := g.snapshotBounds(k.id, c.limits()); !errors.Is(err, errCompactBeginPending) {
		t.Fatal(err)
	}
	_, _ = g.kernel.ReadBounds(k.id, c.limits())
	if live.reads != 1 || g.compactBegins.pending() != nil {
		t.Fatal("authority joined interruptible observation")
	}
}

func TestCompactArrayRetryNeverPublishesPartialSnapshot(t *testing.T) {
	var gate compactBeginGate
	var required *compactBeginGate
	if required.shouldYield() || gate.shouldYield() {
		t.Fatal("idle or authoritative observation yielded")
	}
	gate.enter()
	defer gate.leave()
	if required.shouldYield() || !gate.shouldYield() {
		t.Fatal("only read-only snapshot may yield")
	}
}
