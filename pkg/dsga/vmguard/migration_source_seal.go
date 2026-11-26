package vmguard

import (
	"context"
	"encoding/json"
	"fmt"
	vmv1 "github.com/neondatabase/autoscaling/neonvm/apis/neonvm/v1"
	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
	"github.com/neondatabase/autoscaling/pkg/dsga/budget"
	"github.com/neondatabase/autoscaling/pkg/dsga/journal"
	core "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	coreclient "k8s.io/client-go/kubernetes/typed/core/v1"
)

const migrationSourceSealKind = "migration-source-seal-v1"
const migrationQuitIntentFile = "migration-source-quit-intent.json"

// 这是原Runner自己在真实QMP完成后、quit之前fsync的材料。不是HTTP动作或
// Caller的停机回执；NoResume原VM日志先存在，绝不因此允许cont/回源/退Host持有。
type MigrationSourceQuitIntent struct {
	ProtocolVersion          uint32                   `json:"protocol_version"`
	Identity                 Identity                 `json:"identity"`
	BirthClaim               budget.ObjectRef         `json:"birth_claim"`
	StateClaim               budget.ObjectRef         `json:"state_claim"`
	Migration                vmv1.DSGAObjectReference `json:"migration"`
	Owner                    journal.Owner            `json:"owner"`
	LeaseUID                 string                   `json:"lease_uid"`
	NoResumeSequence         control.Uint64           `json:"no_resume_sequence"`
	SourceRouteClosureSHA256 string                   `json:"source_route_closure_sha256"`
	AcceptedSourceSHA256     string                   `json:"accepted_source_sha256"`
	LaunchNonce              string                   `json:"launch_nonce"`
	CommandSHA256            string                   `json:"command_sha256"`
	ContainerID              string                   `json:"container_id"`
	QEMUPID                  uint32                   `json:"qemu_pid"`
	QEMUStartTicks           uint64                   `json:"qemu_start_ticks"`
	RecordSequence           control.Uint64           `json:"record_sequence"`
	RecordSHA256             string                   `json:"record_sha256"`
	InitialCompleteSHA256    string                   `json:"initial_complete_sha256"`
	MigrationCompleted       json.RawMessage          `json:"migration_completed"`
	SourcePostMigrate        json.RawMessage          `json:"source_postmigrate"`
}

func canonicalMigrationResult(raw []byte) (json.RawMessage, error) {
	if control.ValidateJSON(raw, qmpFrameLimit, 4096) != nil {
		return nil, fmt.Errorf("invalid bounded original QMP observation")
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil || fields == nil {
		return nil, fmt.Errorf("original QMP observation must be object")
	}
	out, err := json.Marshal(fields)
	return out, err
}
func migrationCompletedResult(raw []byte) error {
	canonical, err := canonicalMigrationResult(raw)
	if err != nil {
		return err
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(canonical, &fields) != nil {
		return ErrUnknown
	}
	var status string
	if json.Unmarshal(fields["status"], &status) != nil || status != "completed" {
		return fmt.Errorf("original migration is not actually completed")
	}
	return nil
}
func migrationPostMigrateResult(raw []byte) error {
	canonical, err := canonicalMigrationResult(raw)
	if err != nil {
		return err
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(canonical, &fields) != nil {
		return ErrUnknown
	}
	var status string
	var running bool
	if json.Unmarshal(fields["status"], &status) != nil || status != "postmigrate" || string(fields["running"]) != "false" || json.Unmarshal(fields["running"], &running) != nil || running {
		return fmt.Errorf("original source is not actually stopped postmigrate")
	}
	return nil
}
func (v MigrationSourceQuitIntent) Validate() error {
	if v.ProtocolVersion != 1 || v.Identity.Validate() != nil || v.BirthClaim.Validate() != nil || v.StateClaim.Validate() != nil || v.Migration.Validate() != nil || v.Owner.Validate() != nil || control.ValidateID(v.LeaseUID, "original source Lease") != nil || v.NoResumeSequence == 0 || v.QEMUPID == 0 || v.QEMUStartTicks == 0 || v.RecordSequence == 0 || control.ValidateIncarnation(v.LaunchNonce) != nil || control.ValidateID(v.ContainerID, "original source container") != nil {
		return fmt.Errorf("incomplete original migration quit intent")
	}
	for _, hash := range []string{v.SourceRouteClosureSHA256, v.AcceptedSourceSHA256, v.CommandSHA256, v.RecordSHA256, v.InitialCompleteSHA256} {
		if !digestValid(hash) {
			return fmt.Errorf("incomplete migration quit source digest")
		}
	}
	if migrationCompletedResult(v.MigrationCompleted) != nil || migrationPostMigrateResult(v.SourcePostMigrate) != nil {
		return fmt.Errorf("migration source cannot quit before actual completion/postmigrate")
	}
	return nil
}
func (v *MigrationSourceQuitIntent) UnmarshalJSON(raw []byte) error {
	type plain MigrationSourceQuitIntent
	var out plain
	if err := control.UnmarshalObject(raw, &out); err != nil {
		return err
	}
	*v = MigrationSourceQuitIntent(out)
	return v.Validate()
}

// Seal的Wait只来自原RunQEMU调用的同一exec.Cmd。Exit本身不证明迁移已完成；
// QuitIntent本身也不证明已退出，二者逐字绑定后才可供原Owner封存source。
type MigrationSourceSeal struct {
	ProtocolVersion uint32                    `json:"protocol_version"`
	Intent          MigrationSourceQuitIntent `json:"intent"`
	Exit            ProcessExit               `json:"exit"`
	ExitClaim       budget.ObjectRef          `json:"exit_claim"`
}

func (v MigrationSourceSeal) Validate() error {
	i, e := v.Intent, v.Exit
	if v.ProtocolVersion != 1 || i.Validate() != nil || e.Validate() != nil || e.ProtocolVersion != 1 || v.ExitClaim.Validate() != nil || e.Identity != i.Identity || e.BirthClaim != i.BirthClaim || e.StateClaim != i.StateClaim || e.LaunchNonce != i.LaunchNonce || e.CommandSHA256 != i.CommandSHA256 || e.ContainerID != i.ContainerID || e.ProcessID != i.QEMUPID || e.RecordSequence != i.RecordSequence || e.RecordSHA256 != i.RecordSHA256 {
		return fmt.Errorf("original migration seal lacks same launch/memory WAL and unique Wait")
	}
	return nil
}
func (v *MigrationSourceSeal) UnmarshalJSON(raw []byte) error {
	type plain MigrationSourceSeal
	var out plain
	if err := control.UnmarshalObject(raw, &out); err != nil {
		return err
	}
	*v = MigrationSourceSeal(out)
	return v.Validate()
}
func MigrationSourceSealName(binding journal.Binding, birth Birth, migration vmv1.DSGAObjectReference) string {
	raw, _ := json.Marshal([]any{binding, birth.Identity, migration})
	return "dsga-ms-" + SourceDigest(raw)[:54]
}
func (v MigrationSourceSeal) JournalEvidence(op journal.MigrationOperation) (journal.MigrationSourceExit, error) {
	sourceRaw, err := json.Marshal(op.Source)
	if err != nil || v.Validate() != nil || v.Intent.Migration != op.Migration || v.Intent.NoResumeSequence != op.SourceNoResumeIntentSequence || v.Intent.SourceRouteClosureSHA256 != op.SourceRouteClosureSHA256 || v.Intent.AcceptedSourceSHA256 != SourceDigest(sourceRaw) || v.Intent.BirthClaim.Name != op.Source.Birth.Name || v.Intent.BirthClaim.UID != op.Source.Birth.UID || v.Intent.Identity.RunnerPodUID != op.Source.RunnerPod.UID || v.Intent.Identity.NodeUID != op.Source.Node.UID {
		return journal.MigrationSourceExit{}, fmt.Errorf("migration seal differs from original accepted WAL")
	}

	raw, _ := json.Marshal(v.Exit)
	out := journal.MigrationSourceExit{ProtocolVersion: 1, Birth: vmv1.DSGAObjectReference{Name: v.Intent.BirthClaim.Name, UID: v.Intent.BirthClaim.UID}, ExitClaim: v.ExitClaim, ExitSHA256: SourceDigest(raw), QEMUPID: v.Intent.QEMUPID, QEMUStartTicks: v.Intent.QEMUStartTicks, MigrationCompletedSHA256: SourceDigest(v.Intent.MigrationCompleted), SourcePostMigrateSHA256: SourceDigest(v.Intent.SourcePostMigrate), OriginalWaitObserved: true}
	return out, out.ValidateFor(op.Source)
}
func ReadMigrationSourceSeal(ctx context.Context, client coreclient.CoreV1Interface, binding journal.Binding, birth Birth, birthRef budget.ObjectRef, migration vmv1.DSGAObjectReference) (MigrationSourceSeal, error) {
	var none MigrationSourceSeal
	if client == nil || birth.Validate() != nil || birthRef.Validate() != nil || migration.Validate() != nil {
		return none, fmt.Errorf("fixed original migration seal source required")
	}
	cm, err := client.ConfigMaps(binding.Namespace).Get(ctx, MigrationSourceSealName(binding, birth, migration), metav1.GetOptions{})
	if err != nil {
		return none, err
	}
	return InspectMigrationSourceSeal(ctx, client, cm, binding, birth, birthRef, migration)
}
func InspectMigrationSourceSeal(ctx context.Context, client coreclient.CoreV1Interface, cm *core.ConfigMap, binding journal.Binding, birth Birth, birthRef budget.ObjectRef, migration vmv1.DSGAObjectReference) (MigrationSourceSeal, error) {
	var v MigrationSourceSeal
	if client == nil || cm == nil || cm.Name != MigrationSourceSealName(binding, birth, migration) || validClaimState(cm, binding, budget.ObjectRef{Name: cm.Name, UID: string(cm.UID)}, migrationSourceSealKind, true, true) != nil || json.Unmarshal([]byte(cm.Data[ClaimKey]), &v) != nil || v.Intent.Identity != birth.Identity || v.Intent.BirthClaim != birthRef || v.Intent.StateClaim != birth.StateClaim || v.Intent.Migration != migration {
		return v, fmt.Errorf("original migration seal is absent, replaced or malformed")
	}
	exitCM, err := client.ConfigMaps(binding.Namespace).Get(ctx, v.ExitClaim.Name, metav1.GetOptions{})
	if err != nil {
		return MigrationSourceSeal{}, err
	}
	if string(exitCM.UID) != v.ExitClaim.UID {
		return MigrationSourceSeal{}, fmt.Errorf("original migration exit claim UID replaced")
	}
	exited, err := InspectProcessExit(exitCM, binding, birth, birthRef)
	if err != nil || exited != v.Exit {
		return MigrationSourceSeal{}, fmt.Errorf("migration seal changed original Wait source")
	}
	return v, nil
}
