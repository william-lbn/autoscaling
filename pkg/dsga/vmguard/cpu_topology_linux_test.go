//go:build linux

package vmguard

import (
	"context"
	"github.com/neondatabase/autoscaling/pkg/api/runnercpu"
	"github.com/neondatabase/autoscaling/pkg/dsga/bootprotocol"
	"strings"
	"testing"
)

func TestTopologySeparatePortAndNoAdoption(t *testing.T) {
	args := strings.Join(cpuPortArgs("/run/guard"), " ")
	if strings.Contains(args, initialBootSocketName) || strings.Contains(args, initialBootPortName) || !strings.Contains(args, bootprotocol.CPUTopologyPort) || !strings.Contains(args, "path=/run/guard/cpu.sock,") {
		t.Fatal("CPU port is not isolated")
	}
	var r Runner
	if r.SetOriginalCPUTopology(context.Background(), runnercpu.Command{}, 500, 2000, 1500) == nil {
		t.Fatal("missing original process adopted")
	}
}
