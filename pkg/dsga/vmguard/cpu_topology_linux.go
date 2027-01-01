//go:build linux

package vmguard

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net"
	"path/filepath"
	"time"

	"github.com/neondatabase/autoscaling/pkg/api/runnercpu"
	"github.com/neondatabase/autoscaling/pkg/dsga/bootprotocol"
)

const cpuSocketName = "cpu.sock"

func cpuPortArgs(dir string) []string {
	return []string{"-chardev", "socket,id=dsga_cpu,path=" + filepath.Join(dir, cpuSocketName) + ",server=on,wait=off",
		"-device", "virtserialport,bus=dsga_boot_bus.0,chardev=dsga_cpu,name=" + bootprotocol.CPUTopologyPort}
}

// SetOriginalCPUTopology has no listener or caller-supplied transport. Only
// the authorized, journaled managed CPU writer invokes it. Check the original
// QEMU pidfd, executable and Unix peer before sending a single frame.
func (r *Runner) SetOriginalCPUTopology(ctx context.Context, cmd runnercpu.Command, minimum, maximum, target uint32) error {
	l, ok := r.initial.(*linuxInitialLifecycle)
	if !ok || l == nil || l.r != r || r.birth.InitialMode == nil || r.birth.InitialMode.FixedMemory {
		return fmt.Errorf("original CPU channel unavailable")
	}
	l.processGuard.RLock()
	defer l.processGuard.RUnlock()
	src, p, err := l.sourceAndProcessLocked()
	if err != nil {
		return err
	}
	l.mu.Lock()
	ready := l.ready != nil
	l.mu.Unlock()
	topology := bootprotocol.CPUTopology{Command: cmd, Minimum: minimum, Maximum: maximum, Target: target, SourceSHA256: initialBootSHA(initialBootCanonical(src))}
	if !ready || !topology.Matches(bootprotocol.RunnerIdentity(src.Identity), cmd.Identity.ComputeInstanceID, topology.SourceSHA256) {
		return fmt.Errorf("original CPU source differs")
	}
	var nonce [32]byte
	if _, err = rand.Read(nonce[:]); err != nil {
		return err
	}
	req := bootprotocol.CPURequest{Topology: topology, Nonce: hex.EncodeToString(nonce[:])}
	call, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	conn, err := (&net.Dialer{}).DialContext(call, "unix", filepath.Join(r.engine.dir, cpuSocketName))
	if err != nil {
		return err
	}
	defer conn.Close()
	stop := context.AfterFunc(call, func() { _ = conn.Close() })
	defer stop()
	deadline, _ := call.Deadline()
	if err = conn.SetDeadline(deadline); err != nil {
		return err
	}
	peer := &qmpConnection{conn: conn}
	if err = p.checkPeer(peer, src); err != nil {
		return err
	}
	if err = call.Err(); err != nil {
		return err
	}
	if err = bootprotocol.WriteCPURequest(conn, req); err != nil {
		return err
	}
	if err = bootprotocol.ConfirmCPUReply(conn, req); err != nil {
		return err
	}
	return p.alive()
}
