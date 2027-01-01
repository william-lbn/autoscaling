//go:build linux

package resourceguard

import (
	"context"
	"errors"
	"fmt"
	"log"
	"time"

	"github.com/neondatabase/autoscaling/pkg/dsga/bootprotocol"
	"github.com/neondatabase/autoscaling/pkg/neonvm/cpuscaling"
	"golang.org/x/sys/unix"
)

// Keep the original VM generation independent of memory revisions. Persist
// before touching sysfs. An identical retry reconciles actual online CPUs,
// but a new target may never reuse or roll back a generation.
func acceptCPUTopology(prev, next bootprotocol.CPUTopology) error {
	if err := next.Validate(); err != nil {
		return err
	}
	if prev.Validate() != nil || prev.Command.Identity != next.Command.Identity ||
		prev.SourceSHA256 != next.SourceSHA256 || prev.Minimum != next.Minimum || prev.Maximum != next.Maximum ||
		next.Command.Generation < prev.Command.Generation || (next.Command.Generation == prev.Command.Generation && prev != next) {
		return fmt.Errorf("stale or inconsistent CPU topology")
	}
	return nil
}

func (v *normalGuestResourceInstance) reconcileCPUTopology(ctx context.Context, t bootprotocol.CPUTopology) (uint32, error) {
	var online uint32
	err := v.guard.withRecord(ctx, func(r *record, s *lockedState) error {
		if r.Bootstrap == nil || v.admission != nil && !v.admission.businessAllowed() {
			return ErrUnknown
		}
		var birth initialPrebootGuestIntent
		intent, found, err := initialPrebootReadRecord(s, initialPrebootGuestIntentName, &birth)
		if err != nil || !found || birth.Challenge.Validate() != nil ||
			!t.Matches(birth.Challenge.Identity, r.Identity.ComputeInstanceID, birth.Challenge.SourceSHA256) ||
			r.Identity.VMUID != birth.Challenge.Identity.VMUID {
			return ErrUnknown
		}
		var complete initialPrebootGuestComplete
		_, found, err = initialPrebootReadRecord(s, initialPrebootGuestCompleteName, &complete)
		if err != nil || !found || complete.ProtocolVersion != 1 || complete.Scope != initialPrebootGuestScope ||
			complete.IntentSHA256 != physicalDigest(intent) ||
			initialPrebootIntentMatch(s, initialPrebootGuestInputs{challenge: birth.Challenge}, birth, r.Identity.GuestBootID, complete.KernelPreparationSHA256) != nil {
			return ErrUnknown
		}
		var previous bootprotocol.CPUTopology
		_, found, err = initialPrebootReadRecord(s, "cpu-topology.json", &previous)
		if err != nil {
			return err
		}
		if found {
			if err = acceptCPUTopology(previous, t); err != nil {
				return err
			}
		}
		// An fsync failure after rename is ambiguous. Re-persist even on
		// identical recovery before granting the kernel any new authority.
		if err = ctx.Err(); err != nil {
			return err
		}
		if err = s.saveJournal("cpu-topology.json", t); err != nil {
			return err
		}
		if err = ctx.Err(); err != nil {
			return err
		}
		if v.admission != nil && !v.admission.businessAllowed() {
			return ErrUnknown
		}
		scaler := cpuscaling.NewCPUScaler()
		if err = scaler.ReconcileOnlineCPU(int(t.Online())); err != nil {
			return fmt.Errorf("CPU online transition: %w", err)
		}
		n, err := scaler.ActiveCPUsCount()
		if err != nil || n != int(t.Online()) {
			return ErrUnknown
		}
		online = uint32(n)
		return ctx.Err()
	})
	return online, err
}

// The root-only virtio character device belongs to this QEMU. No TCP,
// filesystem path or user-supplied descriptor is accepted. The HTTP daemon
// continues to reject writes. A missing port on an earlier Guest confers
// no authority and does not prevent the memory service from starting.
func (v *normalGuestResourceInstance) serveCPUTopology(ctx context.Context) {
	port, err := openFixedGuestPort(ctx, bootprotocol.CPUTopologyPort)
	if err != nil {
		if !errors.Is(err, errInitialGuestPortPending) {
			log.Printf("CPU topology channel unavailable: %v", err)
		}
		return
	}
	defer port.close()
	for ctx.Err() == nil {
		fds := []unix.PollFd{{Fd: int32(port.fd), Events: unix.POLLIN}}
		n, e := unix.Poll(fds, 250)
		if e == unix.EINTR || n == 0 && e == nil {
			continue
		}
		if e != nil || fds[0].Revents&(unix.POLLNVAL|unix.POLLERR) != 0 {
			return
		}
		if fds[0].Revents&unix.POLLIN == 0 {
			// The host opens a connection only for one authorized intent.
			select {
			case <-ctx.Done():
				return
			case <-time.After(100 * time.Millisecond):
			}
			continue
		}
		call, cancel := context.WithTimeout(ctx, time.Second)
		port.ctx = call
		port.started = false
		req, e := bootprotocol.ReadCPURequest(port)
		if e == nil {
			var online uint32
			online, e = v.reconcileCPUTopology(call, req.Topology)
			if e == nil {
				e = bootprotocol.WriteCPUReply(port, bootprotocol.CPUReply{Request: req, Online: online})
			}
		}
		cancel()
		if e != nil && ctx.Err() == nil {
			log.Printf("original CPU topology not confirmed: %v", e)
		}
	}
}
