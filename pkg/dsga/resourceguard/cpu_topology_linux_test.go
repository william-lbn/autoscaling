//go:build linux

package resourceguard

import (
	"bytes"
	"context"
	"errors"
	"github.com/neondatabase/autoscaling/pkg/api/runnercpu"
	"github.com/neondatabase/autoscaling/pkg/dsga/bootprotocol"
	"io"
	"os"
	"strings"
	"testing"
	"time"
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

func topologyFrameFile(t *testing.T, data []byte) *initialGuestStream {
	t.Helper()
	f, err := os.CreateTemp(t.TempDir(), "cpu")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.Close() })
	if _, err = f.Write(data); err != nil {
		t.Fatal(err)
	}
	if _, err = f.Seek(0, 0); err != nil {
		t.Fatal(err)
	}
	return &initialGuestStream{fd: int(f.Fd()), started: true}
}
func TestCPUFrameIdleCancellation(t *testing.T) {
	port := topologyFrameFile(t, nil)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, _, err := beginCPUFrame(ctx, port)
	if !errors.Is(err, context.Canceled) || port.started {
		t.Fatalf("idle read: %v", err)
	}
	if _, bounded := port.ctx.Deadline(); bounded {
		t.Fatal("started command clock before a byte")
	}
}
func TestCPUFramePreservesPrefixAndDeadline(t *testing.T) {
	data := []byte{0, 1, 2, 255, 0}
	port := topologyFrameFile(t, data)
	start := time.Now()
	r, cancel, err := beginCPUFrame(context.Background(), port)
	if err != nil {
		t.Fatal(err)
	}
	defer cancel()
	end, bounded := port.ctx.Deadline()
	if !port.started || !bounded || end.Before(start) || end.After(time.Now().Add(time.Second)) {
		t.Fatal("invalid frame deadline")
	}
	actual, err := io.ReadAll(r)
	if err != nil || !bytes.Equal(actual, data) {
		t.Fatalf("frame boundary: %v", err)
	}
}
func TestCPUFrameRejectsPartialAtEOF(t *testing.T) {
	port := topologyFrameFile(t, []byte{0})
	r, cancel, err := beginCPUFrame(context.Background(), port)
	if err != nil {
		t.Fatal(err)
	}
	defer cancel()
	if _, err := bootprotocol.ReadCPURequest(r); err == nil || port.ctx.Err() != nil {
		t.Fatal("truncated input was accepted or waited for another host")
	}
}
func TestCPUFrameDoesNotOutliveService(t *testing.T) {
	port := topologyFrameFile(t, []byte{0, 1})
	ctx, stop := context.WithTimeout(context.Background(), time.Second)
	defer stop()
	_, cancel, err := beginCPUFrame(ctx, port)
	if err != nil {
		t.Fatal(err)
	}
	defer cancel()
	parent, _ := ctx.Deadline()
	end, ok := port.ctx.Deadline()
	if !ok || end.After(parent) {
		t.Fatal("extended parent deadline")
	}
	stop()
	if _, err := port.Read(make([]byte, 1)); !errors.Is(err, context.Canceled) {
		t.Fatalf("service cancellation: %v", err)
	}
}
