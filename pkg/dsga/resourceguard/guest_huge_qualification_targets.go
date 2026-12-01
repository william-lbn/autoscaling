package resourceguard

import "fmt"

// ValidateGuestHugeQualificationTargets checks the immutable Runtime4 envelope and
// the original Guest facts. Host allocation and observed usable RAM are checked
// by their respective owners.
func (a GuestQualificationArtifact) ValidateGuestHugeQualificationTargets(runtimeRaw []byte, targets []Limits) error {
	if a.GuestHugeRoot == nil || a.Validate() != nil || len(targets) == 0 || len(targets) > 32 ||
		physicalDigest(runtimeRaw) != a.RuntimeDocumentSHA256 {
		return fmt.Errorf("complete original Guest HugeTLB artifact and runtime required")
	}
	assets, err := RenderRuntimePolicyAssets(runtimeRaw)
	if err != nil {
		return err
	}
	assets[RuntimeResourceAssetName] = runtimeRaw
	plan, err := DeriveRuntimeBootRequirements(runtimeRaw, assets)
	if err != nil || !plan.build.HugeMigrationPoolOnly() || plan.sourceSHA != a.ResourceSourceSHA256 || plan.secretUID != a.ConfigSecretUID {
		return fmt.Errorf("original Guest HugeTLB physical plan differs")
	}
	var document RuntimeDocument
	if err = document.UnmarshalJSON(runtimeRaw); err != nil {
		return err
	}
	source, err := document.Source()
	if err != nil {
		return err
	}
	if err = guestPagePoolImmutableTarget(plan, source, a.CurrentLimits); err != nil {
		return err
	}
	for _, target := range targets {
		if err = guestPagePoolImmutableTarget(plan, source, target); err != nil {
			return err
		}
		if target.OutsideUpperBytes != source.Limits.OutsideUpperBytes || target.MemoryMaxBytes < a.MinimumNormalBytes {
			return fmt.Errorf("target does not cover the original independent normal and outside bounds")
		}
	}
	return nil
}
