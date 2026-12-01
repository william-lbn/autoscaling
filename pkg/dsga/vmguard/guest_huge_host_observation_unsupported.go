//go:build !linux

package vmguard

import "context"

func (*Runner) ObserveGuestHugeHost(context.Context, string) (*GuestHugeHostObservation, error) {
	return nil, ErrUnknown
}
