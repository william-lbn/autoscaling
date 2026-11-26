package resourceguard

import "fmt"

func nativeArrayHelperBuildMatchesPolicy(h *nativeArrayHelperBuild, p nativeBirthPolicy) error {
	if h == nil || h.validate() != nil || h.Path != p.ArrayHelperPath || h.SHA256 != p.ArrayHelperELFSHA256 {
		return fmt.Errorf("native helper exact build/policy differs")
	}
	if h.ProtocolVersion == 1 && p.ArrayHelperProtocolVersion == 1 {
		return nil
	}
	if h.ProtocolVersion == 2 && p.ProtocolVersion == 2 && (p.ArrayHelperProtocolVersion == 1 || p.ArrayHelperProtocolVersion == 2) {
		return nil
	}
	return fmt.Errorf("native helper build ABI and selected wire are incompatible")
}
