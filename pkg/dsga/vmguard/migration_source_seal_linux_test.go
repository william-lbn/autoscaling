//go:build linux

package vmguard

import (
	"context"
	"encoding/json"
	"errors"
	vmv1 "github.com/neondatabase/autoscaling/neonvm/apis/neonvm/v1"
	"github.com/neondatabase/autoscaling/pkg/dsga/budget"
	"github.com/stretchr/testify/require"
	core "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// 真实原文件锁/完整WAL/claim输送；进程及QMP完成材料明确为模型，不能当迁移验收。
func sourceSealFixture(t *testing.T) (*runnerFixture, MigrationSourceSeal) {
	f := runnerBirthFixture(t, true)
	r := f.runner
	raw, err := os.ReadFile(filepath.Join(r.engine.dir, "state.json"))
	require.NoError(t, err)
	var rec record
	require.NoError(t, json.Unmarshal(raw, &rec))
	h := strings.Repeat("b", 64)
	intent := MigrationSourceQuitIntent{ProtocolVersion: 1, Identity: r.birth.Identity, BirthClaim: r.engine.binding, StateClaim: r.birth.StateClaim, Migration: vmv1.DSGAObjectReference{Name: "migration", UID: "migration-uid"}, Owner: f.actor, LeaseUID: "lease-uid", NoResumeSequence: 3, SourceRouteClosureSHA256: h, AcceptedSourceSHA256: h, LaunchNonce: strings.Repeat("a", 32), CommandSHA256: h, ContainerID: "containerd://original", QEMUPID: 1234, QEMUStartTicks: 19, RecordSequence: rec.Sequence, RecordSHA256: SourceDigest(raw), InitialCompleteSHA256: h, MigrationCompleted: json.RawMessage(`{"status":"completed","ram":{"transferred":17}}`), SourcePostMigrate: json.RawMessage(`{"status":"postmigrate","running":false,"singlestep":false}`)}
	exited := ProcessExit{ProtocolVersion: 1, Identity: intent.Identity, BirthClaim: intent.BirthClaim, StateClaim: intent.StateClaim, LaunchNonce: intent.LaunchNonce, CommandSHA256: intent.CommandSHA256, ProcessID: intent.QEMUPID, ExitCode: 0, RecordSequence: intent.RecordSequence, RecordSHA256: intent.RecordSHA256, ContainerID: intent.ContainerID}
	out := MigrationSourceSeal{ProtocolVersion: 1, Intent: intent, Exit: exited, ExitClaim: budget.ObjectRef{Name: ExitClaimName(f.store.Binding(), r.birth), UID: "exit-model-uid"}}
	require.NoError(t, out.Validate())
	return f, out
}
func TestMigrationSourceSealRequiresCompletedPostmigrateAndSameUniqueWait(t *testing.T) {
	_, v := sourceSealFixture(t)
	raw, err := json.Marshal(v)
	require.NoError(t, err)
	var decoded MigrationSourceSeal
	require.NoError(t, json.Unmarshal(raw, &decoded))
	require.Equal(t, v, decoded)
	for _, tc := range []struct {
		name   string
		change func(*MigrationSourceSeal)
	}{
		{"active migration", func(v *MigrationSourceSeal) { v.Intent.MigrationCompleted = json.RawMessage(`{"status":"active"}`) }},
		{"failed migration", func(v *MigrationSourceSeal) { v.Intent.MigrationCompleted = json.RawMessage(`{"status":"failed"}`) }},
		{"running source", func(v *MigrationSourceSeal) {
			v.Intent.SourcePostMigrate = json.RawMessage(`{"status":"postmigrate","running":true}`)
		}},
		{"paused source", func(v *MigrationSourceSeal) {
			v.Intent.SourcePostMigrate = json.RawMessage(`{"status":"paused","running":false}`)
		}},
		{"missing running", func(v *MigrationSourceSeal) { v.Intent.SourcePostMigrate = json.RawMessage(`{"status":"postmigrate"}`) }},
		{"duplicate status", func(v *MigrationSourceSeal) {
			v.Intent.MigrationCompleted = json.RawMessage(`{"status":"active","status":"completed"}`)
		}},
		{"NoStart", func(v *MigrationSourceSeal) { v.Exit.ProtocolVersion = 2; v.Exit.ProcessID = 0 }},
		{"another child", func(v *MigrationSourceSeal) { v.Exit.ProcessID++ }},
		{"another launch", func(v *MigrationSourceSeal) { v.Exit.LaunchNonce = strings.Repeat("c", 32) }},
		{"another record", func(v *MigrationSourceSeal) { v.Exit.RecordSHA256 = strings.Repeat("c", 64) }},
		{"another container", func(v *MigrationSourceSeal) { v.Exit.ContainerID = "containerd://replacement" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var next MigrationSourceSeal
			require.NoError(t, json.Unmarshal(raw, &next))
			tc.change(&next)
			require.Error(t, next.Validate())
		})
	}
}
func TestMigrationSourceSealPublishesOriginalWALAndRejectsChangedExitUID(t *testing.T) {
	f, seal := sourceSealFixture(t)
	ctx := context.Background()
	r := f.runner
	require.NoError(t, r.publishMigrationSourceSeal(ctx, seal.Exit), "ordinary original exit without migration intent remains unchanged")
	s, err := lockState(ctx, r.engine.dir)
	require.NoError(t, err)
	raw, err := json.Marshal(seal.Intent)
	require.NoError(t, err)
	require.NoError(t, s.writeOnce(migrationQuitIntentFile, raw))
	s.close()
	require.NoError(t, r.publishProcessExit(ctx, seal.Exit))
	require.NoError(t, r.publishMigrationSourceSeal(ctx, seal.Exit))
	got, err := ReadMigrationSourceSeal(ctx, f.core.CoreV1(), f.store.Binding(), r.birth, r.engine.binding, seal.Intent.Migration)
	require.NoError(t, err)
	require.Equal(t, seal.Intent, got.Intent)
	require.Equal(t, seal.Exit, got.Exit)
	require.NoError(t, r.publishMigrationSourceSeal(ctx, seal.Exit), "same immutable source can recover a lost reply")
	cm, err := f.core.CoreV1().ConfigMaps(f.store.Binding().Namespace).Get(ctx, got.ExitClaim.Name, metav1.GetOptions{})
	require.NoError(t, err)
	cm.UID = "replacement-exit"
	require.NoError(t, f.core.Tracker().Update(core.SchemeGroupVersion.WithResource("configmaps"), cm, cm.Namespace))
	_, err = ReadMigrationSourceSeal(ctx, f.core.CoreV1(), f.store.Binding(), r.birth, r.engine.binding, seal.Intent.Migration)
	require.Error(t, err, "same-name replacement exit UID cannot preserve the seal")
	rawBad := append(raw[:len(raw):len(raw)], []byte(" ")...)
	s, err = lockState(ctx, r.engine.dir)
	require.NoError(t, err)
	require.Error(t, s.writeOnce(migrationQuitIntentFile, rawBad))
	s.close()
}
func TestMigrationSourceSealMissingLockDoesNotCreateAnything(t *testing.T) {
	f, seal := sourceSealFixture(t)
	require.NoError(t, os.Remove(filepath.Join(f.runner.engine.dir, "lock")))
	require.Error(t, f.runner.publishMigrationSourceSeal(context.Background(), seal.Exit))
	_, err := os.Stat(filepath.Join(f.runner.engine.dir, "lock"))
	require.True(t, errors.Is(err, os.ErrNotExist))
}
func TestMigrationSourceSealNormalRunnerLoopDoesNotAcquireMigration(t *testing.T) {
	f, _ := sourceSealFixture(t)
	handled, err := f.runner.advanceMigrationSource(context.Background())
	require.NoError(t, err)
	require.False(t, handled)
	_, err = os.Stat(filepath.Join(f.runner.engine.dir, migrationQuitIntentFile))
	require.True(t, errors.Is(err, os.ErrNotExist))
}
