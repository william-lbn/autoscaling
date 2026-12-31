//go:build linux

package resourceguard

import (
	"errors"
	"testing"

	"golang.org/x/sys/unix"
)

func TestArrayObservationBound(t *testing.T) {
	var result arrayRegistryPIDFDObservation
	for n := 1; n <= 4; n++ {
		sample := arrayRegistryPIDFDObservation{FDPresent: true, PollCalled: true, Attempts: 1, Interruptions: 1, N: -1, ErrnoKnown: true, Errno: uint64(unix.EINTR)}
		if again := result.recordPoll(sample, unix.EINTR); again != (n < 4) || result.Attempts != n || result.Interruptions != n || result.Errno != uint64(unix.EINTR) {
			t.Fatalf("interrupted observation %d: %+v", n, result)
		}
	}
}
func TestArrayObservationLastResult(t *testing.T) {
	prev := arrayRegistryPIDFDObservation{Attempts: 2, Interruptions: 2, ErrnoKnown: true, Errno: uint64(unix.EINTR)}
	live := arrayRegistryPIDFDObservation{FDPresent: true, PollCalled: true, Attempts: 1}
	if prev.recordPoll(live, nil) || prev.Attempts != 3 || prev.Interruptions != 2 || prev.ErrnoKnown || prev.Errno != 0 {
		t.Fatalf("%+v", prev)
	}
}
func TestArrayObservationTerminalSignals(t *testing.T) {
	for _, flags := range []int16{unix.POLLIN, unix.POLLERR, unix.POLLNVAL, unix.POLLHUP} {
		var result arrayRegistryPIDFDObservation
		sample := arrayRegistryPIDFDObservation{FDPresent: true, PollCalled: true, Attempts: 1, Revents: flags}
		if result.recordPoll(sample, unix.EINTR) || result.Revents != flags {
			t.Fatalf("lost terminal observation %+v", result)
		}
	}
}
func TestArrayObservationNonInterrupt(t *testing.T) {
	for _, err := range []error{unix.EBADF, unix.EIO, unix.EAGAIN, errors.Join(ErrUnknown, unix.EINTR)} {
		var result arrayRegistryPIDFDObservation
		if result.recordPoll(arrayRegistryPIDFDObservation{FDPresent: true, PollCalled: true, Attempts: 1, N: -1}, err) {
			t.Fatal(err)
		}
	}
	result, err := arrayRegistryPIDFDAliveBounded(-1)
	if err == nil || result.Attempts != 0 || result.PollCalled || arrayRegistryPIDFDAlive(-1) == nil {
		t.Fatal("absent descriptor accepted")
	}
}
func TestArrayObservationPrivatePoint(t *testing.T) {
	cause := errors.Join(ErrUnknown, errors.New("private source"), unix.EINTR)
	err := atArrayPoint(arrayPointMapping, atArrayPoint(arrayPointPinAfter, cause))
	if !errors.Is(err, ErrUnknown) || !errors.Is(err, unix.EINTR) || err.Error() != cause.Error() {
		t.Fatal("lost original cause")
	}
	line := arrayRPCFailureLine(&arrayPopulateStageError{stage: 114, err: err})
	if line != "DSGA_ARRAY_RPC_FAILURE stage=114 errno=4 point=4" {
		t.Fatal(line)
	}
	if atArrayPoint(arrayPointPinFinal, nil) != nil {
		t.Fatal("altered success")
	}
}
func TestArrayObservationDurability(t *testing.T) {
	if line := arrayRPCFailureLine(atArrayPoint(arrayPointHelper, &arrayPopulateStageError{stage: 7, err: unix.EIO})); line != "DSGA_ARRAY_RPC_FAILURE stage=7 errno=5 point=10" {
		t.Fatal(line)
	}
	if line := arrayRPCFailureLine(&arrayPopulateStageError{stage: 114, err: atArrayPoint(arrayPointPinFinal, unix.EINTR)}); line != "DSGA_ARRAY_RPC_FAILURE stage=114 errno=4 point=14" {
		t.Fatal(line)
	}
	if line := arrayRPCFailureLine(&arrayPopulateStageError{stage: 117, err: ErrUnknown}); line != "DSGA_ARRAY_RPC_FAILURE stage=117 errno=0" {
		t.Fatal(line)
	}
}
