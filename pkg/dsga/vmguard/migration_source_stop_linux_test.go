//go:build linux

package vmguard

import (
	"context"
	"encoding/json"
	"github.com/stretchr/testify/require"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func stopSelectionFixture(t *testing.T) (*runnerFixture, migrationSourceStopSelection) {
	f, v := sourceSealFixture(t)
	i := v.Intent
	return f, migrationSourceStopSelection{Identity: i.Identity, BirthClaim: i.BirthClaim, StateClaim: i.StateClaim, Migration: i.Migration, AcceptedSourceSHA256: i.AcceptedSourceSHA256, NoResumeSequence: i.NoResumeSequence, RouteClosureSHA256: i.SourceRouteClosureSHA256, Floor: i.Owner, LeaseUID: i.LeaseUID, RecordSequence: i.RecordSequence, RecordSHA256: i.RecordSHA256, InitialCompleteSHA256: i.InitialCompleteSHA256, CommandSHA256: i.CommandSHA256, LaunchNonce: i.LaunchNonce, ContainerID: i.ContainerID, QEMUPID: i.QEMUPID, QEMUStartTicks: i.QEMUStartTicks}
}
func failedStopObservation() (json.RawMessage, json.RawMessage) {
	return json.RawMessage(`{"status":"failed","error-desc":"fixture source observation"}`), json.RawMessage(`{"status":"running","running":true,"singlestep":false}`)
}
func TestMigrationFailureStopOriginalIntentDurableReplayAndForeignBinding(t *testing.T) {
	f, original := stopSelectionFixture(t)
	migrated, status := failedStopObservation()
	ctx := context.Background()
	s, err := lockState(ctx, f.runner.engine.dir)
	require.NoError(t, err)
	require.NoError(t, persistMigrationSourceStopIntentLocked(s, original, migrated, status))
	before, err := s.readProcessFile(migrationStopIntentFile)
	require.NoError(t, err)
	s.close()
	s, err = lockOriginalMigrationObservation(ctx, f.runner.engine.dir)
	require.NoError(t, err)
	defer s.close()
	paused := json.RawMessage(`{"status":"paused","running":false,"singlestep":false}`)
	require.NoError(t, persistMigrationSourceStopIntentLocked(s, original, migrated, paused))
	after, err := s.readProcessFile(migrationStopIntentFile)
	require.NoError(t, err)
	require.Equal(t, before, after, "recovery retains the original complete stop bytes")
	for _, tc := range []struct {
		name   string
		mutate func(*migrationSourceStopSelection)
	}{
		{"pid", func(v *migrationSourceStopSelection) { v.QEMUPID++ }},
		{"start", func(v *migrationSourceStopSelection) { v.QEMUStartTicks++ }},
		{"floor", func(v *migrationSourceStopSelection) { v.Floor.Epoch++ }},
		{"no-resume-sequence", func(v *migrationSourceStopSelection) { v.NoResumeSequence++ }},
		{"source", func(v *migrationSourceStopSelection) { v.AcceptedSourceSHA256 = strings.Repeat("c", 64) }},
		{"route", func(v *migrationSourceStopSelection) { v.RouteClosureSHA256 = strings.Repeat("c", 64) }},
		{"migration-uid", func(v *migrationSourceStopSelection) { v.Migration.UID = "replacement" }},
		{"container", func(v *migrationSourceStopSelection) { v.ContainerID = "containerd://replacement" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			next := original
			tc.mutate(&next)
			require.Error(t, persistMigrationSourceStopIntentLocked(s, next, migrated, status))
			current, err := s.readProcessFile(migrationStopIntentFile)
			require.NoError(t, err)
			require.Equal(t, before, current)
		})
	}
}
func TestMigrationFailureStopRejectsUnknownStatusBeforeIntent(t *testing.T) {
	f, selection := stopSelectionFixture(t)
	s, err := lockState(context.Background(), f.runner.engine.dir)
	require.NoError(t, err)
	defer s.close()
	migrated, running := failedStopObservation()
	for _, tc := range []struct {
		name         string
		migrate, run json.RawMessage
	}{
		{"active", json.RawMessage(`{"status":"active"}`), running},
		{"completed", json.RawMessage(`{"status":"completed"}`), running},
		{"cancelling", json.RawMessage(`{"status":"cancelling"}`), running},
		{"duplicate", json.RawMessage(`{"status":"failed","status":"completed"}`), running},
		{"paused-true", migrated, json.RawMessage(`{"status":"paused","running":true,"singlestep":false}`)},
		{"running-false", migrated, json.RawMessage(`{"status":"running","running":false,"singlestep":false}`)},
		{"unknown-running", migrated, json.RawMessage(`{"status":"paused","singlestep":false}`)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			require.Error(t, persistMigrationSourceStopIntentLocked(s, selection, tc.migrate, tc.run))
			raw, err := s.readProcessFile(migrationStopIntentFile)
			require.NoError(t, err)
			require.Nil(t, raw)
		})
	}
	require.NoError(t, persistMigrationSourceStopIntentLocked(s, selection, json.RawMessage(`{"status":"cancelled"}`), running))
}
func TestMigrationFailureStopDoesNotFollowReplacedIntentSymlink(t *testing.T) {
	f, selection := stopSelectionFixture(t)
	target := filepath.Join(t.TempDir(), "retained-original")
	require.NoError(t, os.WriteFile(target, []byte("retained"), 0600))
	require.NoError(t, os.Symlink(target, filepath.Join(f.runner.engine.dir, migrationStopIntentFile)))
	s, err := lockState(context.Background(), f.runner.engine.dir)
	require.NoError(t, err)
	defer s.close()
	migrated, status := failedStopObservation()
	require.Error(t, persistMigrationSourceStopIntentLocked(s, selection, migrated, status))
	actual, err := os.ReadFile(target)
	require.NoError(t, err)
	require.Equal(t, "retained", string(actual))
}
