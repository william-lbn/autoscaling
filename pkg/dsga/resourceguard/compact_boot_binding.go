package resourceguard

import (
	"encoding/json"
	"errors"
	"fmt"
	"reflect"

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
		s.Limits.PidsMaxTasks == 0 || s.Limits.AddressSpaceMaxBytes == 0 {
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
	Identity            Identity
	Kernel              PhysicalKernelBuildReference
	ObservedNotesSHA256 string
	KernelCommandLine   string
	PageBytes           uint64
	ManagedNonmovable   uint64
	ManagedMovable      uint64
	UsableMemoryBytes   uint64
	PossibleCPUs        uint32
	PrivateMemoryBytes  uint64
	ArraysMemoryBytes   uint64
	ConfirmedLimits     Limits
}

// CheckCompactStartupBinding verifies the original product shape across
// physical kernel, Runner, CPU bandwidth and Guest Guard. Its arithmetic
// results are lower bounds and cannot issue a full physical qualification.
// The caller must authenticate the original Host and Root observations and
// separately prove the remaining Outside terms before publishing a shape.
func CheckCompactStartupBinding(runtimeJSON []byte, challenge bootprotocol.InitialPrebootChallenge,
	memory bootprotocol.FixedMemoryQMPInputs, cpuTopology json.RawMessage, cpuMax string,
	receipt bootprotocol.InitialPrebootReceipt, guest CompactGuestStartup) error {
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
		guest.Identity.Validate() != nil || guest.Identity.SystemCgroupInode == 0 ||
		guest.Identity.VMUID != source.Config.VMUID || guest.Identity.ComputeInstanceID != source.Config.ComputeInstanceID ||
		guest.Kernel != ref || guest.ObservedNotesSHA256 != ref.KernelNotesSHA256 || guest.PossibleCPUs != 1 ||
		!reflect.DeepEqual(guest.ConfirmedLimits, source.Limits) {
		return fmt.Errorf("compact original Guest Root, exact kernel or CPU identity differs")
	}
	if err := source.CompactBoot.MatchGuestZones(ref.KernelRelease, ref.KernelArtifactSHA256,
		guest.KernelCommandLine, guest.PageBytes, guest.ManagedNonmovable, guest.ManagedMovable, guest.UsableMemoryBytes); err != nil {
		return err
	}
	total, err := source.Limits.TotalUpperBytes()
	if err != nil || total > guest.UsableMemoryBytes {
		return fmt.Errorf("compact Root limits exceed observed usable Guest memory")
	}
	return checkCompactBudgetFloors(source.Limits, guest)
}

func checkCompactBudgetFloors(limits Limits, guest CompactGuestStartup) error {
	if guest.PrivateMemoryBytes == 0 || guest.ArraysMemoryBytes == 0 {
		return fmt.Errorf("compact Guard needs both original Normal leaves")
	}
	k, err := normalInflightMultiply(guest.ManagedNonmovable, guest.PageBytes)
	if err != nil {
		return err
	}
	normal, err := normalInflightSum(guest.PrivateMemoryBytes, guest.ArraysMemoryBytes, k)
	if err != nil || normal > uint64(limits.MemoryMaxBytes) {
		return fmt.Errorf("compact Normal budget does not cover its two leaves and force charge")
	}
	kernel, err := normalInflightMultiply(k, 2)
	if err != nil {
		return err
	}
	// MatchHost and Guest prove one possible CPU. Preserve the original
	// closed IRQ stack ceiling and allocator terms, including this minimum
	// independent reserve even when migration and compaction are absent.
	stackBytes := normalInflightIRQStackBytes + normalInflightExceptionStackBytes
	contexts := (stackBytes+normalInflightPTRegsBytes-1)/normalInflightPTRegsBytes + 3
	irq, err := normalInflightMultiply(contexts*(normalInflightPagevec+4), guest.PageBytes)
	if err != nil {
		return err
	}
	outside, err := normalInflightSum(uint64(limits.SystemMemoryMaxBytes), kernel, irq)
	if err != nil || outside > uint64(limits.OutsideUpperBytes) {
		return fmt.Errorf("compact Outside budget does not cover original System, kernel/Root and IRQ floors")
	}
	return nil
}
