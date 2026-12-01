//go:build linux

package vmguard

import (
	"context"
	"errors"
	"fmt"
	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
	"github.com/neondatabase/autoscaling/pkg/dsga/bootprotocol"
	"github.com/neondatabase/autoscaling/pkg/dsga/hostbacking"
	"golang.org/x/sys/unix"
	"io"
	"os"
	"time"
)

func (r *Runner) ObserveGuestHugeHost(ctx context.Context, challenge string) (*GuestHugeHostObservation, error) {
	if ctx == nil || r == nil || r.engine == nil || control.ValidateIncarnation(challenge) != nil {
		return nil, ErrUnknown
	}
	l, ok := r.initial.(*linuxInitialLifecycle)
	if !ok || l == nil {
		return nil, ErrUnknown
	}
	bounded, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	l.processGuard.RLock()
	defer l.processGuard.RUnlock()
	s, err := lockOriginalMigrationObservation(bounded, r.engine.dir)
	if err != nil {
		return nil, err
	}
	defer s.close()
	if err = l.gateLocked(s); err != nil {
		return nil, err
	}
	l.mu.Lock()
	origin, proof, foreign := l.memoryOrigin, l.ready, l.hostBacking != nil || l.hostOrigin != nil
	l.mu.Unlock()
	if origin == nil || proof == nil || foreign || origin.selection != 2 || origin.reference.ProfileID != bootprotocol.GuestHugePhysicalKernelProfileID || origin.source.ProtocolVersion != 2 ||
		origin.source.HostBackingLaunchSHA256 != "" || origin.ack == nil || origin.commit2 == nil {
		return nil, ErrUnknown
	}
	if err = origin.recheckLocked(bounded, s, l, proof); err != nil {
		return nil, err
	}
	rec, raw, err := migrationObservationRecord(s)
	if err != nil {
		return nil, err
	}
	actor, err := r.authorize(bounded)
	if err != nil {
		return nil, err
	}
	if actor.Denied != nil || actor.Command != nil || actor.Owner != rec.Floor || actor.LeaseUID != rec.LeaseUID || rec.Pending != nil ||
		rec.BindingClaim != r.engine.binding || rec.Identity != r.birth.Identity {
		return nil, ErrUnknown
	}
	q, err := l.q.connect(bounded)
	if err != nil {
		return nil, err
	}
	defer q.close()
	process, source := origin.process, origin.source
	if err = process.checkPeer(q, source); err != nil {
		return nil, err
	}
	inputs, err := initialBootGeometryReadContext(bounded, l.q, q)
	if err != nil {
		return nil, err
	}
	geo, err := normalMemoryCrossGeometry(source, inputs)
	if err != nil || geo.ActualBytes != geo.RequestedBytes {
		return nil, errors.Join(err, ErrUnknown)
	}
	qom, err := initialQMPCommand(bounded, l.q, q, "qom-list", map[string]string{"path": "/objects"})
	if err != nil {
		return nil, err
	}
	blocks, err := initialQMPCommand(bounded, l.q, q, "x-query-ramblock", nil)
	if err != nil {
		return nil, err
	}
	translate := func(gpa uint64) ([]byte, error) {
		return initialQMPCommand(bounded, l.q, q, "human-monitor-command", map[string]string{"command-line": fmt.Sprintf("gpa2hva 0x%x", gpa)})
	}
	base, err := translate(0)
	if err != nil {
		return nil, err
	}
	virtio, err := translate(uint64(geo.DeviceAddress))
	if err != nil {
		return nil, err
	}
	fd, err := unix.Openat(int(process.proc.Fd()), "smaps", unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), "pinned-original-qemu-smaps")
	maps, readErr := io.ReadAll(io.LimitReader(f, (8<<20)+1))
	if err = errors.Join(readErr, f.Close()); err != nil {
		return nil, err
	}
	actual, err := hostbacking.MatchOrdinaryRAM(qom, blocks, base, virtio, maps, uint64(geo.BaseBytes), uint64(geo.BackendBytes), uint64(geo.DeviceAddress), uint64(os.Getpagesize()))
	if err != nil {
		return nil, err
	}
	again, err := initialBootGeometryReadContext(bounded, l.q, q)
	if err != nil {
		return nil, err
	}
	last, err := normalMemoryCrossGeometry(source, again)
	if err != nil || last != geo {
		return nil, errors.Join(err, ErrUnknown)
	}
	if err = process.checkPeer(q, source); err != nil {
		return nil, err
	}
	q.close()
	if err = origin.recheckLocked(bounded, s, l, proof); err != nil {
		return nil, err
	}
	end, err := r.authorize(bounded)
	if err != nil {
		return nil, err
	}
	if end.Denied != nil || end.Command != nil || actor.Owner != end.Owner || actor.LeaseUID != end.LeaseUID {
		return nil, ErrUnknown
	}
	var ts unix.Timespec
	if err = unix.ClockGettime(unix.CLOCK_BOOTTIME, &ts); err != nil {
		return nil, err
	}
	referenceSHA, err := origin.reference.SHA256()
	if err != nil {
		return nil, err
	}
	out := &GuestHugeHostObservation{OriginalHostReferenceSHA256: referenceSHA, ProtocolVersion: 1, Scope: "original-runner-guest-huge-ordinary-host-v1", Challenge: challenge, ObservedBootTimeNS: uint64(ts.Nano()),
		Identity: r.birth.Identity, BirthClaim: r.engine.binding, StateClaim: r.birth.StateClaim, Owner: actor.Owner, OwnerLeaseUID: string(actor.LeaseUID), GuestBootID: origin.ack.GuestBootID,
		RuntimeSHA256: source.RuntimeSHA256, ResourceSHA256: source.ResourceSHA256, ConfigSecretUID: source.ConfigSecretUID, HostBinding: source.HostBinding, HostOrigin: source.HostOrigin,
		OriginalHostCommitSHA256: origin.commit2.rawSHA, OriginalQEMU: origin.reference.Process, RunnerRecordSHA256: SourceDigest(raw), Memory: Observation{geo.RequestedBytes, geo.ActualBytes}, Backing: actual}
	if err = out.Validate(); err != nil {
		return nil, err
	}
	return out, nil
}
