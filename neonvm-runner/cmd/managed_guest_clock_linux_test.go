//go:build linux

package main

import (
	"github.com/neondatabase/autoscaling/pkg/neonvm/guestclock"
	"testing"
)

func TestManagedGuestClockBridge(t *testing.T) {
	local, peer, mask, err := calcIPs(defaultNetworkCIDR)
	ones, bits := mask.Size()
	if err != nil || local.String() != "169.254.254.253" || peer.String() != "169.254.254.254" || ones != 30 || bits != 32 || guestclock.Port != 32123 || defaultNetworkBridgeName != "br-def" {
		t.Fatal("managed Runner private clock endpoint differs from the Guest contract")
	}
}
