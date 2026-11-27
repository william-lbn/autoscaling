//go:build linux

package vmguard

import (
	"encoding/json"
	"errors"
	"fmt"
	vmv1 "github.com/neondatabase/autoscaling/neonvm/apis/neonvm/v1"
	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
	"github.com/neondatabase/autoscaling/pkg/dsga/budget"
	"github.com/neondatabase/autoscaling/pkg/dsga/journal"
)

var ErrMigrationSourceStopped = errors.New("original failed migration source is paused; both holds and target prohibition remain")

// 选择只由原Runner在现有NoResume/RouteClosed及完整本地WAL锁内构造，不能
// 经HTTP提供。它保存原floor，不是提高floor或允许target/IO结清的票据。
type migrationSourceStopSelection struct {
	Identity              Identity                 `json:"identity"`
	BirthClaim            budget.ObjectRef         `json:"birth_claim"`
	StateClaim            budget.ObjectRef         `json:"state_claim"`
	Migration             vmv1.DSGAObjectReference `json:"migration"`
	AcceptedSourceSHA256  string                   `json:"accepted_source_sha256"`
	NoResumeSequence      control.Uint64           `json:"no_resume_sequence"`
	RouteClosureSHA256    string                   `json:"route_closure_sha256"`
	Floor                 journal.Owner            `json:"floor"`
	LeaseUID              string                   `json:"lease_uid"`
	RecordSequence        control.Uint64           `json:"record_sequence"`
	RecordSHA256          string                   `json:"record_sha256"`
	InitialCompleteSHA256 string                   `json:"initial_complete_sha256"`
	CommandSHA256         string                   `json:"command_sha256"`
	LaunchNonce           string                   `json:"launch_nonce"`
	ContainerID           string                   `json:"container_id"`
	QEMUPID               uint32                   `json:"qemu_pid"`
	QEMUStartTicks        uint64                   `json:"qemu_start_ticks"`
}

func (v migrationSourceStopSelection) validate() error {
	if v.Identity.Validate() != nil || v.BirthClaim.Validate() != nil || v.StateClaim.Validate() != nil || v.Migration.Validate() != nil || v.Floor.Validate() != nil || v.NoResumeSequence == 0 || v.RecordSequence == 0 || v.QEMUPID == 0 || v.QEMUStartTicks == 0 || control.ValidateID(v.LeaseUID, "original source Lease") != nil || control.ValidateID(v.ContainerID, "original source container") != nil || control.ValidateIncarnation(v.LaunchNonce) != nil {
		return fmt.Errorf("incomplete original migration stop selection")
	}
	for _, hash := range []string{v.AcceptedSourceSHA256, v.RouteClosureSHA256, v.RecordSHA256, v.InitialCompleteSHA256, v.CommandSHA256} {
		if !digestValid(hash) {
			return fmt.Errorf("incomplete original migration stop source")
		}
	}
	return nil
}

type migrationSourceStopIntent struct {
	ProtocolVersion uint32                       `json:"protocol_version"`
	Scope           string                       `json:"scope"`
	Selection       migrationSourceStopSelection `json:"selection"`
	MigrationStatus json.RawMessage              `json:"migration_status"`
	RunStatus       json.RawMessage              `json:"run_status"`
}

func migrationFailedOrCancelled(raw []byte) bool {
	canonical, err := canonicalMigrationResult(raw)
	if err != nil {
		return false
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(canonical, &fields) != nil {
		return false
	}
	var status string
	return json.Unmarshal(fields["status"], &status) == nil && (status == "failed" || status == "cancelled")
}
func (v migrationSourceStopIntent) validate() error {
	if v.ProtocolVersion != 1 || v.Scope != "original-no-resume-migration-source-stop-v1" || v.Selection.validate() != nil || !migrationFailedOrCancelled(v.MigrationStatus) {
		return fmt.Errorf("original stop requires failed/cancelled migration and frozen NoResume source")
	}
	if _, err := migrationStopRunState(v.RunStatus); err != nil {
		return err
	}
	return nil
}
func (v *migrationSourceStopIntent) UnmarshalJSON(raw []byte) error {
	type plain migrationSourceStopIntent
	var out plain
	if err := control.UnmarshalObject(raw, &out); err != nil {
		return err
	}
	*v = migrationSourceStopIntent(out)
	return v.validate()
}

// running字符串与真实bool必须一致；不能把paused/true当成已停止。
func migrationStopRunState(raw []byte) (bool, error) {
	state, running, err := migrationQMPStatus(raw)
	if err != nil || (state != "running" && state != "paused") || (state == "running") != running {
		return false, fmt.Errorf("original failed source run state is unknown or inconsistent")
	}
	return running, nil
}
