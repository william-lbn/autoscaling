//go:build linux

package resourceguard

import (
	"context"
	"fmt"
	"os"
	"reflect"
	"time"
)

// A hint for image I/O only. It must never authorize a role, mark a resource
// as applied, or return a view to any caller. The resource service itself is
// bootstrapped independently of the PG payload.
func systemLayoutCandidate(role string, source SourceConfig) bool {
	return fixedRuntimeSystemRole(role) && role != "resource" &&
		source.Config.ExecutionModel == TrustedControllerExecutionModel &&
		source.Config.SystemCgroup && source.CompactBoot != nil &&
		source.Limits.AddressSpaceMaxBytes != 0
}

// This process is newly exec'd on every service start. Its first measurement
// can be much more expensive than the live state read. Do not hold the
// journal across that cold I/O. Nothing from the preflight other than the
// existing inode-watched ELF cache is visible to the real inspection.
func prepareSystemLayout(ctx context.Context, role string, source SourceConfig) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if !systemLayoutCandidate(role, source) {
		return nil
	}
	start := time.Now()
	protocol, err := arrayAuthorityRuntimeProtocol(source)
	if err != nil {
		return err
	}
	if protocol == 0 {
		return ctx.Err()
	}
	if protocol != 1 {
		return ErrUnknown
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	original, pg, err := readNativeBirthSource(&layoutImages)
	if err != nil {
		return err
	}
	if err := pg.Close(); err != nil {
		return err
	}
	if !reflect.DeepEqual(original.resource, source) {
		return ErrUnknown
	}
	// A matching manifest alone is not evidence. InspectState obtains its
	// own authoritative inputs, budget, boot identity and live kernel bounds.
	fmt.Fprintf(os.Stderr, "DSGA_SYSTEM_LAYOUT role=%s prepare_ms=%d\n", role, time.Since(start).Milliseconds())
	return ctx.Err()
}
