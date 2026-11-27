package main

import "fmt"

func validateNormalNativeHelperContract(collector, contract uint, digest string) error {
	if contract == 0 && digest == "" {
		return nil
	}
	if collector != 1 || contract != 2 || !normalNativePGDigest(digest) {
		return fmt.Errorf("helper contract2 requires collector1 and independently pinned original helper SHA")
	}
	return nil
}
