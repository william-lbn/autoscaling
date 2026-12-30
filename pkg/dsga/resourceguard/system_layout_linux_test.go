//go:build linux

package resourceguard

import (
	"context"
	"errors"
	"github.com/neondatabase/autoscaling/pkg/dsga/bootprotocol"
	"os"
	"path/filepath"
	"testing"
)

func systemLayoutTestInput() SourceConfig {
	var s SourceConfig
	s.Config.ExecutionModel = TrustedControllerExecutionModel
	s.Config.SystemCgroup = true
	s.CompactBoot = &bootprotocol.CompactBoot{}
	s.Limits.AddressSpaceMaxBytes = 1
	return s
}

func TestSystemLayoutScope(t *testing.T) {
	s := systemLayoutTestInput()
	for _, role := range []string{"acpi", "clock", "network", "daemon", "logs", "udev", "udev-init", "kernel-version"} {
		if !systemLayoutCandidate(role, s) {
			t.Fatalf("missing fixed role %q", role)
		}
	}
	for _, role := range []string{"resource", "compute", "allow-start", "clock\n", "other", ""} {
		if systemLayoutCandidate(role, s) {
			t.Fatalf("invalid role %q", role)
		}
	}
}

func TestSystemLayoutSourceSelection(t *testing.T) {
	for _, drop := range []func(*SourceConfig){
		func(s *SourceConfig) { s.Config.ExecutionModel = "" },
		func(s *SourceConfig) { s.Config.SystemCgroup = false },
		func(s *SourceConfig) { s.CompactBoot = nil },
		func(s *SourceConfig) { s.Limits.AddressSpaceMaxBytes = 0 },
	} {
		s := systemLayoutTestInput()
		drop(&s)
		if systemLayoutCandidate("clock", s) {
			t.Fatal("unrelated service acquired a layout dependency")
		}
		if err := prepareSystemLayout(context.Background(), "clock", s); err != nil {
			t.Fatal(err)
		}
	}
}

func TestSystemLayoutCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if !errors.Is(prepareSystemLayout(ctx, "acpi", systemLayoutTestInput()), context.Canceled) {
		t.Fatal("started after cancellation")
	}
}

func TestSystemLayoutImageReplacement(t *testing.T) {
	f, name := layoutTestFile(t)
	var c layoutELFCache
	defer c.clear()
	a := c.begin(nil)
	if a == nil {
		t.Fatal("missing file watcher")
	}
	defer a.finish(false)
	if !c.observe(f) || !c.quiet() {
		t.Fatal("original file watch")
	}
	// Atomic replacement of the original plus unlink of the last on-disk alias.
	next := filepath.Join(filepath.Dir(name), "replacement")
	if err := os.WriteFile(next, []byte("other"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(next, f.Name()); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(name); err != nil {
		t.Fatal(err)
	}
	if c.quiet() {
		t.Fatal("stale loader accepted")
	}
}
