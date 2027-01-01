//go:build linux

package resourceguard

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"time"

	"github.com/neondatabase/autoscaling/pkg/dsga/bootprotocol"
	"github.com/neondatabase/autoscaling/pkg/neonvm/cpuscaling"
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

// A virtio port can report POLLIN while its host is disconnected. Only an
// actual byte starts a CPU request. The existing stream waits for that byte
// under the service context and treats a partial frame followed by EOF as a
// failure. Neither the command deadline nor the host deadline is renewed.
func beginCPUFrame(ctx context.Context, port *initialGuestStream) (io.Reader, context.CancelFunc, error) {
	port.started = false
	port.ctx = ctx
	var lead [1]byte
	if _, err := io.ReadFull(port, lead[:]); err != nil {
		return nil, nil, err
	}
	call, cancel := context.WithTimeout(ctx, time.Second)
	port.ctx = call
	return io.MultiReader(bytes.NewReader(lead[:]), port), cancel, nil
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
	changes := make(chan int64, 1)
	go watchGuestActivity(ctx, changes, v.guard.config.SystemCgroup)
	defer close(changes)
	for ctx.Err() == nil {
		frame, cancel, e := beginCPUFrame(ctx, port)
		if e != nil {
			if ctx.Err() == nil {
				log.Printf("CPU topology channel read failed: %v", e)
			}
			return
		}
		req, e := bootprotocol.ReadCPURequest(frame)
		if e == nil {
			var online uint32
			online, e = v.reconcileCPUTopology(port.ctx, req.Topology)
			if e == nil {
				e = bootprotocol.WriteCPUReply(port, bootprotocol.CPUReply{Request: req, Online: online})
			}
		}
		cancel()
		if e == nil {
			notifyGuestActivity(changes, req.Topology.Command.Generation)
		}
		if e != nil && ctx.Err() == nil {
			log.Printf("original CPU topology not confirmed: %v", e)
		}
	}
}
