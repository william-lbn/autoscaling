//go:build linux

package resourceguard

import (
	"bytes"
	"encoding/json"
	"slices"
	"sync/atomic"
)

// The only reusable work is a pure function of the complete runtime document.
// runtimeSource must still open and verify the root-owned read-only ISO and
// read bounded bytes on every call. Never retain a lease, seal comparison,
// topology, process identity, authorization decision or resource observation.
type runtimeDecodeEntry struct {
	raw    []byte
	source SourceConfig
}
type runtimeDecoder struct {
	last                   atomic.Pointer[runtimeDecodeEntry]
	hits, misses, rejected atomic.Int64
}

var guestRuntime runtimeDecoder

func privateRuntimeSource(s SourceConfig) SourceConfig {
	s.Limits.HugePools = slices.Clone(s.Limits.HugePools)
	s.HugePoolCeiling = slices.Clone(s.HugePoolCeiling)
	if s.CompactBoot != nil {
		boot := *s.CompactBoot
		s.CompactBoot = &boot
	}
	return s
}

func (v *runtimeDecoder) decode(data []byte) (SourceConfig, []byte, error) {
	if e := v.last.Load(); e != nil && bytes.Equal(e.raw, data) {
		v.hits.Add(1)
		return privateRuntimeSource(e.source), data, nil
	}
	v.misses.Add(1)
	var d RuntimeDocument
	if err := json.Unmarshal(data, &d); err != nil {
		v.rejected.Add(1)
		return SourceConfig{}, nil, err
	}
	s, err := d.Source()
	if err != nil {
		v.rejected.Add(1)
		return s, data, err
	}
	// Store only fully validated documents. A racing replacement merely
	// causes a fresh decode. No caller can mutate the published object.
	v.last.Store(&runtimeDecodeEntry{raw: bytes.Clone(data), source: privateRuntimeSource(s)})
	return s, data, nil
}
