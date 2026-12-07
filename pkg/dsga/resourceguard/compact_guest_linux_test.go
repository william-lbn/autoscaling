//go:build linux && amd64

package resourceguard

import (
	"strings"
	"testing"
)

func TestCompactZoneAccountingUsesPresentForUpperBound(t *testing.T) {
	const fixture = "Node 0, zone DMA32\n present 50000\n managed 47000\nNode 0, zone Movable\n present 207000\n managed 204563\n"
	present, presentMovable, low, movable, err := compactZoneAccounting(fixture)
	if err != nil || present != 50000 || presentMovable != 207000 || low != 47000 || movable != 204563 {
		t.Fatalf("zone accounting=%d,%d,%d,%d err=%v", present, presentMovable, low, movable, err)
	}
	for _, edit := range []struct{ from, to string }{
		{"present 50000", "present 46000"},
		{"managed 47000", ""},
		{"managed 204563", "managed 0"},
		{"managed 47000", "managed 47000\n managed 1"},
		{"0, zone Movable", "1, zone Movable"},
	} {
		if _, _, _, _, err := compactZoneAccounting(strings.Replace(fixture, edit.from, edit.to, 1)); err == nil {
			t.Fatalf("accepted changed zone accounting: %v", edit)
		}
	}
}
