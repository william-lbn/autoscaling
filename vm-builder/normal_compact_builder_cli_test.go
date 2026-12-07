package main

import (
	"testing"

	"github.com/neondatabase/autoscaling/pkg/dsga/resourceguard"
)

func TestNormalExplicitKernelHelperPreservesNormalAndHugeContracts(t *testing.T) {
	compact := resourceguard.CompactFixedV1PhysicalKernelProfileID
	huge := resourceguard.GuestHugePhysicalKernelProfileID
	if !normalExplicitKernelHelper(compact, 0) || normalExplicitKernelHelper(compact, 2) ||
		!normalExplicitKernelHelper(huge, 2) || normalExplicitKernelHelper(huge, 0) ||
		normalExplicitKernelHelper("foreign", 0) {
		t.Fatal("physical kernel selected a different page provider ABI")
	}
}
