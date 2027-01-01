package main

import (
	_ "embed"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/neondatabase/autoscaling/pkg/dsga/resourceguard"
)

//go:embed files/normal-split/compact-startup-gate.sh
var compactStartupGate string

func compactStartupScript(original string, service bool) string {
	result := strings.Replace(original, "set -eu\n", "set -eu\n"+compactStartupGate+"\n", 1)
	if service {
		result = strings.Replace(result, "/neonvm/bin/dsga-resource-guard check-guest", "compact_guard_check \"$1\" check-guest", 1)
		return strings.Replace(result, "/neonvm/bin/dsga-resource-guard check-system-service", "compact_guard_check \"$1\" check-system-service", 1)
	}
	result = strings.Replace(result, "/neonvm/bin/dsga-resource-guard check-guest", "compact_guard_check vmstart check-guest", 1)
	return strings.Replace(result, "/neonvm/bin/dsga-resource-guard runtime-compute-id", "compact_guard_check identity runtime-compute-id", 1)
}

// The clock identity and writable leaves belong to the managed service ABI.
// Compose the optional short-check gate after rendering this shared launcher.
func controllerStartupScript(original string, service bool, controls uint32, compact bool) (string, error) {
	if controls != 1 && controls != 2 {
		return "", fmt.Errorf("unknown system service controls")
	}
	result := original
	if service && controls == 2 {
		var err error
		result, err = managedClockLaunch(original)
		if err != nil {
			return "", err
		}
	}
	if compact {
		result = compactStartupScript(result, service)
	}
	return result, nil
}

// Called before inventory sealing in the isolated disk assembly. Each file
// accepts its original bytes or this build's complete result for a restart.
func prepareControllerStartup(root string, plan normalBuildPlan, controls uint32, compact bool) error {
	if compact && plan.ExecutionModel != resourceguard.TrustedControllerExecutionModel {
		return fmt.Errorf("Compact startup requires trusted-controller startup")
	}
	if err := prepareManagedServiceRuntime(root, plan, controls, 0); err != nil {
		return err
	}
	if !compact && (controls != 2 || plan.ExecutionModel != resourceguard.TrustedControllerExecutionModel) {
		return nil
	}
	for _, file := range []struct {
		name     string
		original string
		service  bool
	}{
		{"/neonvm/bin/dsga-resource-service", scriptTrustedControllerResourceService, true},
		{"/neonvm/bin/vmstart", normalTrustedComputeScript(plan), false},
	} {
		if !compact && !file.service {
			continue
		}
		existing, err := normalStockAssetReadFile(root, file.name, 64<<10, true)
		if err != nil {
			return err
		}
		path := filepath.Join(root, file.name)
		st, err := os.Lstat(path)
		if err != nil {
			return err
		}
		stat, ok := st.Sys().(*syscall.Stat_t)
		if !ok || stat.Uid != 0 || stat.Gid != 0 || stat.Nlink != 1 || st.Mode().Perm() != 0755 {
			return fmt.Errorf("Controller startup launcher identity differs: %s", file.name)
		}
		want, err := controllerStartupScript(file.original, file.service, controls, compact)
		if err != nil {
			return err
		}
		if string(existing.raw) == want {
			continue
		}
		if string(existing.raw) != file.original {
			return fmt.Errorf("Controller startup launcher source differs: %s", file.name)
		}
		if err := writeControllerStartup(path, want); err != nil {
			return err
		}
	}
	return nil
}

func writeControllerStartup(path, script string) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".controller-launcher-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err = f.WriteString(script); err == nil {
		err = f.Chmod(0755)
	}
	if err == nil {
		err = f.Chown(0, 0)
	}
	if err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	return os.Rename(f.Name(), path)
}
