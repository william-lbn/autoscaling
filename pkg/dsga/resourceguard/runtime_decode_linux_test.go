//go:build linux

package resourceguard

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"sync"
	"testing"

	"github.com/neondatabase/autoscaling/pkg/dsga/bootprotocol"
)

func runtimeDecodeFixture(t *testing.T, id string) []byte {
	t.Helper()
	s := sourceFixture(Command{Identity: Identity{VMUID: id, ComputeInstanceID: "compute-one"}, MemoryMaxBytes: 64 << 20, OutsideUpperBytes: 32 << 20, HugePools: []HugePool{{PageSizeKB: 2048, Pages: 8}, {PageSizeKB: 1048576, Pages: 0}}})
	raw, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(raw)
	wire, err := json.Marshal(RuntimeDocument{ProtocolVersion: 1, Incarnation: "1234567890abcdef1234567890abcdef", ConfigSecretUID: "original-config-uid", SourceJSON: raw, SourceSHA256: hex.EncodeToString(sum[:])})
	if err != nil {
		t.Fatal(err)
	}
	return wire
}

func TestRootMeterExactDocument(t *testing.T) {
	var d runtimeDecoder
	raw := runtimeDecodeFixture(t, "vm-one")
	saved := bytes.Clone(raw)
	s, orig, err := d.decode(raw)
	if err != nil || !bytes.Equal(orig, saved) {
		t.Fatal(err)
	}
	s.Limits.HugePools[0].Pages = 1
	orig[0] = '['
	for i := 0; i < 2; i++ {
		x, data, err := d.decode(bytes.Clone(saved))
		if err != nil || x.Limits.HugePools[0].Pages != 8 || !bytes.Equal(data, saved) {
			t.Fatalf("published document mutated: %v", err)
		}
		x.Limits.HugePools[0].Pages = 3
		data[0] = '!'
	}
	if d.hits.Load() != 2 || d.misses.Load() != 1 {
		t.Fatal("exact bytes not reused")
	}
	x, _, err := d.decode(runtimeDecodeFixture(t, "vm-two"))
	if err != nil || x.Config.VMUID != "vm-two" || d.misses.Load() != 2 {
		t.Fatalf("changed source reused: %v", err)
	}
}

func TestRootMeterRejectDrift(t *testing.T) {
	var d runtimeDecoder
	good := runtimeDecodeFixture(t, "vm-one")
	if _, _, err := d.decode(good); err != nil {
		t.Fatal(err)
	}
	var doc RuntimeDocument
	if err := json.Unmarshal(good, &doc); err != nil {
		t.Fatal(err)
	}
	doc.SourceJSON[0] = '['
	changed, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range [][]byte{nil, good[:len(good)-1], changed, changed, append([]byte("{\"source_json\":\"eA==\","), good[1:]...), append([]byte("{\"unknown\":1,"), good[1:]...)} {
		if _, _, err := d.decode(bad); err == nil {
			t.Fatal("invalid replacement accepted")
		}
	}
	if d.rejected.Load() != 6 || d.hits.Load() != 0 {
		t.Fatal("rejection not accounted")
	}
	if _, _, err := d.decode(good); err != nil || d.hits.Load() != 1 {
		t.Fatal("invalid replacement published")
	}
}

func TestRootMeterPrivateValues(t *testing.T) {
	s := SourceConfig{CompactBoot: &bootprotocol.CompactBoot{ProtocolVersion: 2}, HugePoolCeiling: []HugePool{{Pages: 4}}, Limits: Limits{HugePools: []HugePool{}}}
	x := privateRuntimeSource(s)
	x.CompactBoot.ProtocolVersion = 1
	x.HugePoolCeiling[0].Pages = 9
	if s.CompactBoot.ProtocolVersion != 2 || s.HugePoolCeiling[0].Pages != 4 || x.Limits.HugePools == nil || privateRuntimeSource(SourceConfig{}).Limits.HugePools != nil {
		t.Fatal("lost source value semantics")
	}
}

func TestRootMeterConcurrentDocuments(t *testing.T) {
	var d runtimeDecoder
	var wg sync.WaitGroup
	for _, id := range []string{"vm-one", "vm-two", "vm-three"} {
		raw := runtimeDecodeFixture(t, id)
		wg.Add(1)
		go func(id string, raw []byte) {
			defer wg.Done()
			for i := 0; i < 32; i++ {
				s, _, err := d.decode(raw)
				if err != nil || s.Config.VMUID != id || s.Limits.HugePools[0].Pages != 8 {
					t.Errorf("source crossed callers: %v", err)
					return
				}
				s.Limits.HugePools[0].Pages = 9
			}
		}(id, raw)
	}
	wg.Wait()
	if d.hits.Load()+d.misses.Load() != 96 || d.rejected.Load() != 0 {
		t.Fatal("missing parallel observations")
	}
}

func TestRootMeterOverlap(t *testing.T) {
	var w rootCPUWindow
	w.mark(1, 30)
	w.mark(1, 40)
	w.mark(-1, 55)
	if n, v := w.snapshot(80); n != 2 || v != 50 || w.active != 1 {
		t.Fatalf("overlap %d/%d", n, v)
	}
	w.mark(-1, 95)
	w.mark(1, 100)
	w.mark(-1, 108)
	if n, v := w.snapshot(200); n != 1 || v != 23 || w.active != 0 {
		t.Fatalf("boundary %d/%d", n, v)
	}
	if n, v := w.snapshot(210); n != 0 || v != 0 {
		t.Fatal("idle charged")
	}
}

func TestRootMeterInvalidClock(t *testing.T) {
	for _, bad := range []int64{10, -1} {
		var w rootCPUWindow
		w.mark(1, 40)
		w.mark(-1, bad)
		if _, v := w.snapshot(80); v != -1 {
			t.Fatal("reported invalid interval")
		}
		w.mark(1, 83)
		w.mark(-1, 87)
		if _, v := w.snapshot(90); v != 4 {
			t.Fatal("following interval poisoned")
		}
	}
}
