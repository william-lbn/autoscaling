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
type runtimeBinding struct {
	Incarnation, ConfigSecretUID, SourceSHA256 string
	SourceJSON                                 []byte
}

// The source and its binding come from one fully validated document. Only
// retain fields needed by the topology and origin readers. No startup
// payloads or caller-owned buffers escape through this projection.
type runtimeDecodeEntry struct {
	binding runtimeBinding
	raw     []byte
	source  SourceConfig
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
	return v.decodeInto(data, nil)
}

func (e *runtimeDecodeEntry) copyBinding(dst *runtimeBinding) {
	if dst != nil {
		*dst = e.binding
		dst.SourceJSON = bytes.Clone(e.binding.SourceJSON)
	}
}

// Do not re-read last after matching bytes. A concurrent read may have
// published a different generation between the two operations.
func (v *runtimeDecoder) decodeInto(data []byte, dst *runtimeBinding) (SourceConfig, []byte, error) {
	if dst != nil {
		*dst = runtimeBinding{}
	}
	if e := v.last.Load(); e != nil && bytes.Equal(e.raw, data) {
		v.hits.Add(1)
		e.copyBinding(dst)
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
	e := &runtimeDecodeEntry{
		raw:    bytes.Clone(data),
		source: privateRuntimeSource(s),
		binding: runtimeBinding{
			Incarnation: d.Incarnation, ConfigSecretUID: d.ConfigSecretUID,
			SourceSHA256: d.SourceSHA256, SourceJSON: d.SourceJSON,
		},
	}
	e.copyBinding(dst)
	v.last.Store(e)
	return s, data, nil
}
