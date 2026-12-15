//go:build linux

package main

import (
	"bytes"
	"fmt"
	"github.com/neondatabase/autoscaling/pkg/neonvm/guestclock"
	"testing"
)

// Exercise the managed asset selector. Comparing its output with the embedded
// variable alone cannot detect that both reverted to the legacy PHC file.
func TestManagedGuestClockAsset(t *testing.T) {
	assets, err := normalOrdinaryV2BuildAssets(2)
	if err != nil {
		t.Fatal(err)
	}
	var found int
	for _, a := range assets {
		if a.Path != "/neonvm/config/chrony.conf" {
			continue
		}
		found++
		if a.Mode != 0644 || !bytes.Equal(a.Bytes, []byte(configManagedChrony)) || bytes.Equal(a.Bytes, []byte(configChrony)) {
			t.Fatal("wrong managed clock asset")
		}
		required := map[string]bool{
			fmt.Sprintf("server 169.254.254.253 port %d iburst minpoll 0 maxpoll 3", guestclock.Port): true,
			"pidfile /run/chrony/chronyd.pid": true, "port 0": true, "cmdport 0": true,
			"maxslewrate 83333": true, "corrtimeratio 1": true,
			"driftfile /var/lib/chrony/chrony.drift": true, "logdir /var/log/chrony": true,
			"logchange 0.5": true, "rtcsync": true,
		}
		for _, raw := range bytes.Split(a.Bytes, []byte{'\n'}) {
			line := bytes.TrimSpace(raw)
			if len(line) == 0 || line[0] == '#' {
				continue
			}
			if !required[string(line)] {
				t.Fatalf("unexpected or duplicate clock directive %q", line)
			}
			delete(required, string(line))
		}
		if len(required) != 0 {
			t.Fatalf("missing managed clock directives %v", required)
		}
	}
	if found != 1 {
		t.Fatalf("managed clock asset count %d", found)
	}
}
