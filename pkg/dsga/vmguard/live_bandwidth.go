package vmguard

import (
	"context"
	"fmt"
)

// LiveBandwidth is a read-only witness from the Runner's own settled CPU
// journal. It never authorizes a change and is never stored in the boot proof.
type LiveBandwidth struct {
	Identity      Identity
	Device, Inode uint64
	MilliCPU      uint32
	PeriodUS      uint64
	Current       func() bool
}

type BandwidthReader func(context.Context, Identity) (LiveBandwidth, error)
type bandwidthKey struct{}

// RunWithBandwidth scopes the local journal reader to this reconciliation
// loop. Initial boot, qualification and replay of stored proofs stay strict.
func (r *Runner) RunWithBandwidth(ctx context.Context, report func(error), observe func(context.Context) func(bool), read BandwidthReader) {
	r.RunWithPollObserver(context.WithValue(ctx, bandwidthKey{}, read), report, observe)
}

func (v LiveBandwidth) valid(id Identity) bool {
	return v.Identity == id && v.Device != 0 && v.Inode != 0 && v.MilliCPU != 0 && v.MilliCPU <= 1000 &&
		v.PeriodUS != 0 && v.Current != nil && v.Current()
}

func bandwidthForRead(ctx context.Context, id Identity) (*LiveBandwidth, error) {
	read, installed := ctx.Value(bandwidthKey{}).(BandwidthReader)
	if !installed {
		return nil, nil
	}
	if read == nil {
		return nil, fmt.Errorf("original CPU journal reader unavailable")
	}
	v, err := read(ctx, id)
	if err != nil {
		return nil, err
	}
	if ctx.Err() != nil || !v.valid(id) {
		return nil, fmt.Errorf("original CPU journal not current")
	}
	return &v, nil
}
