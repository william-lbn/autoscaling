//go:build linux

package resourceguard

import (
	"context"
	"github.com/neondatabase/autoscaling/pkg/api/runnercpu"
	"github.com/neondatabase/autoscaling/pkg/dsga/bootprotocol"
	"strings"
	"testing"
)

func TestTopologyFenceAndExactRecovery(t *testing.T) {
	id := runnercpu.Identity{VMUID: "vm", ComputeInstanceID: "compute", Incarnation: strings.Repeat("1", 32), RunnerPodUID: "pod", RunnerBootID: strings.Repeat("2", 32), NodeUID: "node"}
	current := bootprotocol.CPUTopology{Command: runnercpu.Command{ProtocolVersion: runnercpu.ProtocolVersion, Identity: id, Generation: 8}, SourceSHA256: strings.Repeat("ab", 32), Minimum: 500, Maximum: 2500, Target: 2250}
	if acceptCPUTopology(current, current) != nil {
		t.Fatal("original recovery rejected")
	}
	next := current
	next.Target = 750
	if acceptCPUTopology(current, next) == nil {
		t.Fatal("same generation changed target")
	}
	next.Command.Generation++
	if acceptCPUTopology(current, next) != nil || acceptCPUTopology(next, current) == nil {
		t.Fatal("generation did not advance monotonically")
	}
	changed := next
	changed.Maximum++
	if acceptCPUTopology(current, changed) == nil {
		t.Fatal("budget drift accepted")
	}
	changed = next
	changed.Command.Identity.RunnerBootID = strings.Repeat("3", 32)
	if acceptCPUTopology(current, changed) == nil {
		t.Fatal("foreign boot accepted")
	}
}
func TestTopologyDeviceNameIsNotCallerSelected(t *testing.T) {
	if port, err := openFixedGuestPort(context.Background(), "tech.neon.log.0"); port != nil || err == nil {
		t.Fatal("other port accepted")
	}
}
