package vmguard

import (
	"fmt"
	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
	"github.com/neondatabase/autoscaling/pkg/dsga/bootprotocol"
	"github.com/neondatabase/autoscaling/pkg/dsga/budget"
	"github.com/neondatabase/autoscaling/pkg/dsga/hostbacking"
	"github.com/neondatabase/autoscaling/pkg/dsga/hostguard"
	"github.com/neondatabase/autoscaling/pkg/dsga/journal"
)

type GuestHugeHostObservation struct {
	OriginalHostReferenceSHA256 string                                 `json:"original_host_reference_sha256"`
	ProtocolVersion             uint32                                 `json:"protocol_version"`
	Scope                       string                                 `json:"scope"`
	Challenge                   string                                 `json:"challenge"`
	ObservedBootTimeNS          uint64                                 `json:"observed_boot_time_ns"`
	Identity                    Identity                               `json:"identity"`
	BirthClaim                  budget.ObjectRef                       `json:"birth_claim"`
	StateClaim                  budget.ObjectRef                       `json:"state_claim"`
	Owner                       journal.Owner                          `json:"owner"`
	OwnerLeaseUID               string                                 `json:"owner_lease_uid"`
	GuestBootID                 string                                 `json:"guest_boot_id"`
	RuntimeSHA256               string                                 `json:"runtime_sha256"`
	ResourceSHA256              string                                 `json:"resource_sha256"`
	ConfigSecretUID             string                                 `json:"config_secret_uid"`
	HostBinding                 hostguard.Binding                      `json:"host_binding"`
	HostOrigin                  string                                 `json:"host_origin"`
	OriginalHostCommitSHA256    string                                 `json:"original_host_commit_sha256"`
	OriginalQEMU                bootprotocol.NormalMemoryQEMUReference `json:"original_qemu"`
	RunnerRecordSHA256          string                                 `json:"runner_record_sha256"`
	Memory                      Observation                            `json:"memory"`
	Backing                     hostbacking.OrdinaryRAMBacking         `json:"backing"`
}

func (v GuestHugeHostObservation) Validate() error {
	if v.ProtocolVersion != 1 || v.Scope != "original-runner-guest-huge-ordinary-host-v1" || control.ValidateIncarnation(v.Challenge) != nil || v.ObservedBootTimeNS == 0 ||
		v.Identity.Validate() != nil || v.Owner.Validate() != nil || v.BirthClaim.Validate() != nil || v.StateClaim.Validate() != nil || v.HostBinding.Validate() != nil ||
		string(v.HostBinding.NodeUID) != v.Identity.NodeUID || control.ValidateID(v.OwnerLeaseUID, "original owner Lease") != nil ||
		control.ValidateID(v.ConfigSecretUID, "original runtime Secret") != nil || control.ValidateID(v.HostOrigin, "original Host ledger") != nil ||
		control.ValidateID(v.GuestBootID, "original Guest boot") != nil || v.Memory.validate(v.Identity) != nil || v.Memory.ActualBytes != v.Memory.RequestedBytes ||
		v.Backing.Base.SpanBytes == 0 || v.Backing.Base.SpanBytes > uint64(v.Identity.MinimumBytes) || v.Backing.Base.SpanBytes >= uint64(v.Identity.MaximumBytes) ||
		v.Backing.Validate(v.Backing.Base.SpanBytes, uint64(v.Identity.MaximumBytes)-v.Backing.Base.SpanBytes) != nil ||
		v.OriginalQEMU.PID <= 1 || v.OriginalQEMU.StartTicks == 0 || v.OriginalQEMU.ExecutableDevice == 0 || v.OriginalQEMU.ExecutableInode == 0 ||
		control.ValidateIncarnation(v.OriginalQEMU.LaunchNonce) != nil {
		return fmt.Errorf("incomplete original Runner Host backing observation")
	}
	for _, v := range []string{v.OriginalHostReferenceSHA256, v.RuntimeSHA256, v.ResourceSHA256, v.OriginalHostCommitSHA256, v.OriginalQEMU.CommandSHA256, v.OriginalQEMU.ExecutableSHA256, v.RunnerRecordSHA256} {
		if !digestValid(v) {
			return fmt.Errorf("original Runner Host digest missing")
		}
	}
	return nil
}
