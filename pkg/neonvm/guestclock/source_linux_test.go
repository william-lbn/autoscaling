package guestclock

import (
	"encoding/binary"
	"testing"
	"time"
)

func TestPrivateNTPSource(t *testing.T) {
	recv := time.Unix(1796218155, 123456789)
	sent := recv.Add(2 * time.Millisecond)
	var req [48]byte
	req[0] = 0x23
	req[2] = 4
	binary.BigEndian.PutUint64(req[40:], 44556677)
	r, ok := answer(req[:], recv, sent, 3*time.Millisecond, true)
	if !ok || r[0] != 0x24 || r[1] != 10 || binary.BigEndian.Uint64(r[24:32]) != 44556677 || binary.BigEndian.Uint32(r[32:36]) != uint32(recv.Unix()+2208988800) ||
		binary.BigEndian.Uint64(r[40:48]) <= binary.BigEndian.Uint64(r[32:40]) || binary.BigEndian.Uint32(r[8:12]) < 196 {
		t.Fatal("wrong original node reply", r)
	}
	for _, data := range [][]byte{req[:47], append(req[:], 0), make([]byte, 48)} {
		if _, ok := answer(data, recv, sent, 0, true); ok {
			t.Fatal("accepted malformed request")
		}
	}
	for _, mode := range []byte{0x24, 0x26, 0x27, 0x1b} {
		bad := req
		bad[0] = mode
		if _, ok := answer(bad[:], recv, sent, 0, true); ok {
			t.Fatal("accepted operation", mode)
		}
	}
	for _, send := range []time.Time{recv.Add(-time.Millisecond), recv.Add(2 * time.Second)} {
		r, _ := answer(req[:], recv, send, 0, true)
		if r[0]>>6 != 3 || r[1] != 16 {
			t.Fatal("invalid node clock advertised as synchronized")
		}
	}
	r, _ = answer(req[:], recv, sent, 0, false)
	if r[0]>>6 != 3 || r[1] != 16 {
		t.Fatal("missing upstream time")
	}
}
