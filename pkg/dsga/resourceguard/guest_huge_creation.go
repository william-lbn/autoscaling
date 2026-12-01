package resourceguard

import (
	"bytes"
	"encoding/json"
	"fmt"
	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
	"github.com/neondatabase/autoscaling/pkg/dsga/bootprotocol"
)

// SupportsOrdinaryHostMemoryOrigin selects the original Host handshake only
// after the complete immutable Runtime document and all sibling assets match.
func (r RuntimeBootRequirements) SupportsOrdinaryHostMemoryOrigin() bool {
	if !r.Enabled() {
		return false
	}
	if r.profile == bootprotocol.NormalMemoryOriginProfileID && r.version == 1 {
		return true
	}
	if r.version != 2 || r.kernelPreparationProtocol != 2 || r.memoryOriginProtocol != 2 || r.initialWALFamily != "initial8-kernel-prep-userns-v2" {
		return false
	}
	switch r.profile {
	case bootprotocol.NormalMemoryOriginMetadataProfileID:
		return r.build.KernelArtifactSHA256 == bootprotocol.NormalMemoryOriginMetadataKernelSHA256
	case GuestHugePhysicalKernelProfileID:
		return r.build.HugeMigrationPoolOnly() && r.guestPagePool.enabled()
	}
	return false
}

// ValidateGuestHugeCreationTemplates checks immutable B3 release inputs
// before an execution identity exists. Boot and qualification retain their
// independent original Runtime, WAL, Guest and Host readbacks.
func ValidateGuestHugeCreationTemplates(raw []byte) error {
	t, err := parseRuntimePolicyTemplates(raw)
	if err != nil || t.ProtocolVersion != 2 {
		return fmt.Errorf("original complete B3 template envelope required")
	}
	expected, err := LookupPhysicalKernelBuild(GuestHugePhysicalKernelProfileID)
	if err != nil {
		return err
	}
	for _, a := range t.Templates {
		switch a.Asset {
		case "dsga-physical-kernel.json":
			var physical struct {
				ProtocolVersion      uint32 `json:"protocol_version"`
				ProfileID            string `json:"profile_id"`
				KernelRelease        string `json:"kernel_release"`
				KernelArtifactSHA256 string `json:"kernel_artifact_sha256"`
				KernelConfigSHA256   string `json:"kernel_config_sha256"`
				KernelNotesSHA256    string `json:"kernel_notes_sha256"`
			}
			if err := control.UnmarshalObject(a.Policy, &physical); err != nil {
				return err
			}
			if physical.ProtocolVersion != 1 || physical.ProfileID != expected.ProfileID || physical.KernelRelease != expected.KernelRelease ||
				physical.KernelArtifactSHA256 != expected.KernelArtifactSHA256 || physical.KernelConfigSHA256 != expected.KernelConfigSHA256 || physical.KernelNotesSHA256 != expected.KernelNotesSHA256 {
				return fmt.Errorf("B3 release original physical build differs")
			}
		case "dsga-kernel-bootstrap.json", "dsga-prebootstrap-system.json", "dsga-normal-split.json":
			var p struct {
				ProtocolVersion   uint32 `json:"protocol_version"`
				ProfileID         string `json:"profile_id"`
				PhysicalProfileID string `json:"physical_profile_id"`
			}
			if err := json.Unmarshal(a.Policy, &p); err != nil {
				return err
			}
			if a.Asset == "dsga-kernel-bootstrap.json" {
				if p.ProtocolVersion != 2 || p.ProfileID != expected.ProfileID {
					return fmt.Errorf("original B3 KernelPrep2 template differs")
				}
			} else if p.PhysicalProfileID != expected.ProfileID {
				return fmt.Errorf("original B3 sibling physical profile differs")
			}
		case "dsga-native-birth.json":
			type plain nativeBirthPolicy
			var v plain
			decoder := json.NewDecoder(bytes.NewReader(a.Policy))
			decoder.DisallowUnknownFields()
			if err := decoder.Decode(&v); err != nil {
				return err
			}
			p := nativeBirthPolicy(v)
			abi, err := nativeBirthABIForPG(p.PGmajor)
			if err != nil || p.ProtocolVersion != 2 || !p.providerVersionValid() || p.ArrayProvider.empty() || p.ArrayHelperProtocolVersion != 2 ||
				p.PageBytes != abi.pageBytes || p.ElementBytes != abi.elementBytes || p.StartupBuffers == 0 || p.StartupBuffers > p.MaxBuffers || p.MaxBuffers > 0x7fffffff {
				return fmt.Errorf("original native ABI2 physical geometry differs")
			}
			if err := validateNativeArrayHelperPolicy(p, false); err != nil {
				return err
			}
			if _, err := nativeBirthDigest(p.BuildManifestSHA256); err != nil {
				return err
			}
		}
	}
	return nil
}
