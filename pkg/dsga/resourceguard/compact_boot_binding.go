package resourceguard

import (
	"encoding/json"
	"errors"
	"fmt"
	"reflect"

	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
	"github.com/neondatabase/autoscaling/pkg/dsga/bootprotocol"
)

const CompactFixedV1PhysicalKernelProfileID = "neon-linux-6.12.26-dsga-compact-fixed-v1"

var ErrCompactBootNeedsOriginalAdmission = errors.New("compact startup requires the original static Runner, Host lease and Guest Root admission")

func compactFixedKernelBuild() PhysicalKernelBuildReference {
	return PhysicalKernelBuildReference{
		ProfileID:            CompactFixedV1PhysicalKernelProfileID,
		KernelRelease:        "6.12.26-neon-dsga-compact-fixed-v1",
		KernelArtifactSHA256: "11f17bf2adbe0b0ceaa57e7bb64d1ccb21e3fe94161b3a545ad9e503cb1b1a70",
		KernelConfigSHA256:   "18426f8c1cd4ea0659ba7a432d40084a7e4d6d34e1b525e693b8ddcd411c4345",
		KernelNotesSHA256:    "254ac5dd0e91cab337056f8a3a77f2a26b0683ce5262a016f73af0120d475e2e",
	}
}

func (s SourceConfig) validateCompactBootPolicy() error {
	if s.CompactBoot == nil {
		return nil
	}
	fixed := s.CompactBoot
	ref := compactFixedKernelBuild()
	if fixed.Validate() != nil || fixed.KernelSHA256 != ref.KernelArtifactSHA256 ||
		s.Config.ExecutionModel != TrustedControllerExecutionModel || !s.Config.SystemCgroup ||
		s.Limits.PidsMaxTasks == 0 || s.Limits.PidsMaxTasks > control.Uint64(fixed.PIDHardLimit) || s.Limits.AddressSpaceMaxBytes == 0 {
		return fmt.Errorf("compact boot requires the frozen kernel and trusted Controller system cgroup")
	}
	for _, pool := range s.Limits.HugePools {
		if pool.Pages != 0 {
			return fmt.Errorf("compact ordinary-page boot cannot reserve HugeTLB pages")
		}
	}
	total, err := s.Limits.TotalUpperBytes()
	if err != nil || total > uint64(fixed.MemoryBytes) {
		return fmt.Errorf("compact Root limits exceed original fixed Guest memory")
	}
	return nil
}

// CompactGuestStartup must be built from an authenticated original Guard
// snapshot, using the binary kernel notes rather than the readelf report.
type CompactGuestStartup struct {
	Identity            Identity                     `json:"identity"`
	Kernel              PhysicalKernelBuildReference `json:"kernel"`
	ObservedNotesSHA256 string                       `json:"observed_notes_sha256"`
	KernelCommandLine   string                       `json:"kernel_command_line"`
	PageBytes           uint64                       `json:"page_bytes"`
	ManagedNonmovable   uint64                       `json:"managed_nonmovable"`
	ManagedMovable      uint64                       `json:"managed_movable"`
	UsableMemoryBytes   uint64                       `json:"usable_memory_bytes"`
	PossibleCPUs        uint32                       `json:"possible_cpus"`
	PrivateMemoryBytes  uint64                       `json:"private_memory_bytes"`
	ArraysMemoryBytes   uint64                       `json:"arrays_memory_bytes"`
	ConfirmedLimits     Limits                       `json:"confirmed_limits"`
	Physical            CompactPhysicalBounds        `json:"physical"`
}

// CheckCompactStartupBinding verifies the original product shape across
// physical kernel, Runner, CPU bandwidth and Guest Guard. The caller must
// authenticate the original Host and Root observations and close the
// remaining workload-role enforcement before publishing a shape.
func CheckCompactStartupBinding(runtimeJSON []byte, challenge bootprotocol.InitialPrebootChallenge,
	memory bootprotocol.FixedMemoryQMPInputs, cpuTopology json.RawMessage, cpuMax string,
	receipt bootprotocol.CompactGuestPhysicalReceipt, guest CompactGuestStartup) error {
	var runtime RuntimeDocument
	if len(runtimeJSON) == 0 || len(runtimeJSON) > 64<<10 || json.Unmarshal(runtimeJSON, &runtime) != nil {
		return fmt.Errorf("compact boot requires the original runtime document")
	}
	source, err := runtime.Source()
	if err != nil || source.CompactBoot == nil ||
		physicalDigest(runtimeJSON) != challenge.RuntimeSHA256 || runtime.SourceSHA256 != challenge.ResourceSHA256 ||
		runtime.ConfigSecretUID != challenge.ConfigSecretUID || runtime.Incarnation != challenge.Identity.Incarnation ||
		source.Config.VMUID != challenge.Identity.VMUID {
		return fmt.Errorf("compact Runner and original immutable resource source differ")
	}
	if err := source.CompactBoot.MatchHost(challenge, memory, cpuTopology, cpuMax); err != nil {
		return err
	}
	ref := compactFixedKernelBuild()
	if receipt.MatchChallenge(challenge) != nil || guest.Identity.GuestBootID != receipt.GuestBootID ||
		receipt.KernelNotesSHA256 != guest.ObservedNotesSHA256 || uint64(receipt.GuestUsableBytes) != guest.UsableMemoryBytes ||
		guest.Identity.Validate() != nil || guest.Identity.SystemCgroupInode == 0 ||
		guest.Identity.VMUID != source.Config.VMUID || guest.Identity.ComputeInstanceID != source.Config.ComputeInstanceID ||
		guest.Kernel != ref || guest.ObservedNotesSHA256 != ref.KernelNotesSHA256 || guest.PossibleCPUs != 1 ||
		guest.Physical.PIDHardLimit != source.CompactBoot.PIDHardLimit ||
		!reflect.DeepEqual(guest.ConfirmedLimits, source.Limits) {
		return fmt.Errorf("compact original Guest Root, exact kernel or CPU identity differs")
	}
	originalPhysical, err := compactGuestPhysicalProjection(guest)
	if err != nil || receipt.PhysicalSHA256 != physicalDigest(originalPhysical) {
		return fmt.Errorf("compact Guest physical source differs from the original preboot")
	}
	if err := source.CompactBoot.MatchGuestZones(ref.KernelRelease, ref.KernelArtifactSHA256,
		guest.KernelCommandLine, guest.PageBytes, guest.ManagedNonmovable, guest.ManagedMovable, guest.UsableMemoryBytes); err != nil {
		return err
	}
	total, err := source.Limits.TotalUpperBytes()
	present, presentErr := normalInflightSum(guest.Physical.NonmovablePresentPages, guest.Physical.MovablePresentPages)
	if err != nil || total > guest.UsableMemoryBytes || presentErr != nil ||
		present > uint64(source.CompactBoot.MemoryBytes)/guest.PageBytes {
		return fmt.Errorf("compact Root limits exceed observed usable Guest memory")
	}
	if guest.PrivateMemoryBytes == 0 || guest.ArraysMemoryBytes == 0 {
		return fmt.Errorf("compact Guard needs both original Normal leaves")
	}
	_, _, err = compactGuardBudget(source.Limits, guest)
	return err
}

func compactGuestPhysicalProjection(guest CompactGuestStartup) ([]byte, error) {
	// These are measured by the role-aware Root after preboot. The private
	// physical witness contains only the already-existing kernel facts.
	guest.PrivateMemoryBytes, guest.ArraysMemoryBytes = 0, 0
	guest.ConfirmedLimits = Limits{}
	return json.Marshal(guest)
}
