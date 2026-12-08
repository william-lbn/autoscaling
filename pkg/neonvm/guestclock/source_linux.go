//go:build linux

// Package guestclock serves a read-only sample of this node's synchronized clock to its own Guest.
package guestclock

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// Port is private to the Runner's /30 guest bridge. It is never a Service or VM port.
const Port = 32123

func putTimestamp(buf []byte, at time.Time) {
	binary.BigEndian.PutUint32(buf[:4], uint32(at.Unix()+2208988800))
	binary.BigEndian.PutUint32(buf[4:8], uint32((uint64(at.Nanosecond())<<32)/1_000_000_000))
}

// NodeUncertainty reads the Linux kernel clock state and current maximum error.
func NodeUncertainty() (time.Duration, bool) {
	var tx unix.Timex
	// modes=0 queries the kernel clock discipline, including its maximum error; it does not set time.
	state, err := unix.Adjtimex(&tx)
	if err != nil || state != 0 || tx.Status&(unix.STA_UNSYNC|unix.STA_CLOCKERR) != 0 || tx.Maxerror < 0 || tx.Maxerror > 1_000_000 {
		return 0, false
	}
	return time.Duration(tx.Maxerror) * time.Microsecond, true
}

func answer(request []byte, received, transmitted time.Time, uncertainty time.Duration, synchronized bool) ([48]byte, bool) {
	var reply [48]byte
	if len(request) != len(reply) || request[0]&7 != 3 || (request[0]>>3)&7 != 4 || binary.BigEndian.Uint64(request[40:48]) == 0 {
		return reply, false
	}
	elapsed := transmitted.Sub(received)
	wall := transmitted.Round(0).Sub(received.Round(0))
	if elapsed < 0 || elapsed > time.Second || wall < 0 || (elapsed-wall).Abs() > 20*time.Millisecond || uncertainty < 0 || uncertainty > time.Second {
		synchronized = false
	}
	reply[0] = 4<<3 | 4
	reply[1] = 10 // Locally disciplined node wall time; never advertise it as a reference clock.
	if !synchronized {
		reply[0] |= 3 << 6
		reply[1] = 16
		uncertainty = time.Second
	}
	reply[2] = request[2]
	reply[3] = byte(236) // precision exponent -20
	binary.BigEndian.PutUint32(reply[8:12], uint32((uncertainty.Nanoseconds()*65536+999_999_999)/1_000_000_000))
	copy(reply[12:16], "HOST")
	putTimestamp(reply[16:24], received)
	copy(reply[24:32], request[40:48])
	putTimestamp(reply[32:40], received)
	putTimestamp(reply[40:48], transmitted)
	return reply, true
}

// Serve binds a single local address and original interface. Only a request from the peer IP
// can receive an equal-sized server reply. The endpoint cannot accept time-setting commands.
func Serve(ctx context.Context, device string, local, peer net.IP) error {
	if device == "" || local.To4() == nil || peer.To4() == nil || local.IsUnspecified() || peer.IsUnspecified() || local.Equal(peer) {
		return fmt.Errorf("invalid private Guest clock binding")
	}
	original, err := net.InterfaceByName(device)
	if err != nil {
		return err
	}
	lc := net.ListenConfig{Control: func(_, _ string, raw syscall.RawConn) error {
		var bindErr error
		if err := raw.Control(func(fd uintptr) {
			bindErr = unix.SetsockoptString(int(fd), unix.SOL_SOCKET, unix.SO_BINDTODEVICE, device)
		}); err != nil {
			return err
		}
		return bindErr
	}}
	conn, err := lc.ListenPacket(ctx, "udp4", net.JoinHostPort(local.String(), fmt.Sprint(Port)))
	if err != nil {
		return err
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	buf := make([]byte, 49)
	var last, check time.Time
	for {
		if ctx.Err() != nil {
			return nil
		}
		if now := time.Now(); !now.Before(check) {
			current, err := net.InterfaceByName(device)
			if err != nil {
				return err
			}
			if current.Index != original.Index || current.Flags&net.FlagUp == 0 {
				return fmt.Errorf("private Guest clock interface changed")
			}
			check = now.Add(5 * time.Second)
			if err := conn.SetReadDeadline(check); err != nil {
				return err
			}
		}
		n, from, err := conn.ReadFrom(buf)
		received := time.Now()
		if err != nil {
			if timeout, ok := err.(net.Error); ok && timeout.Timeout() {
				continue
			}
			if ctx.Err() != nil && errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		addr, ok := from.(*net.UDPAddr)
		if !ok || !addr.IP.Equal(peer) || n != 48 || received.Sub(last) < 100*time.Millisecond {
			continue
		}
		uncertainty, ok := NodeUncertainty()
		reply, ok := answer(buf[:n], received, time.Now(), uncertainty, ok)
		if !ok {
			continue
		}
		last = received
		if _, err = conn.WriteTo(reply[:], from); err != nil && ctx.Err() != nil {
			return nil
		}
	}
}
