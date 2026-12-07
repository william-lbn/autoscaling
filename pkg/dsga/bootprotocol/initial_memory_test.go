package bootprotocol

import (
	"reflect"
	"testing"
)

func TestInitialMemoryArgumentsModes(t *testing.T) {
	const oneGiB = 1 << 30
	dynamic := []string{"-m", "size=512M,slots=1,maxmem=1024M", "-object", "memory-backend-ram,id=vmem0,size=512M",
		"-device", "virtio-mem-pci,id=vm0,memdev=vmem0,node=0,block-size=8M,requested-size=0"}
	for _, tc := range []struct {
		name           string
		mode           InitialMemoryMode
		base, min, max uint64
		args           []string
	}{
		{"fixed", InitialMemoryFixed, oneGiB, oneGiB, oneGiB, []string{"-m", "size=1024M"}},
		{"fixed two GiB", InitialMemoryFixed, 2 * oneGiB, 2 * oneGiB, 2 * oneGiB, []string{"-m", "size=2048M"}},
		{"fixed bad base", InitialMemoryFixed, oneGiB / 2, oneGiB, oneGiB, nil},
		{"fixed variable bounds", InitialMemoryFixed, oneGiB, oneGiB, 2 * oneGiB, nil},
		{"fixed fractional slots", InitialMemoryFixed, oneGiB + 1, oneGiB + 1, oneGiB + 1, nil},
		{"virtio and equal business bounds", InitialMemoryVirtio, oneGiB / 2, oneGiB, oneGiB, dynamic},
		{"virtio without movable memory", InitialMemoryVirtio, oneGiB, oneGiB, oneGiB, nil},
		{"missing mode", 0, oneGiB, oneGiB, oneGiB, nil},
		{"overflow", InitialMemoryFixed, 1 << 63, 1 << 63, 1 << 63, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := InitialMemoryArguments(tc.mode, tc.base, tc.min, tc.max)
			if (err != nil) != (tc.args == nil) || !reflect.DeepEqual(got, tc.args) {
				t.Fatalf("args=%v, err=%v", got, err)
			}
		})
	}
}

func fixedGeometryFixture() (InitialPrebootChallenge, FixedMemoryQMPInputs) {
	challenge, _ := prebootFixture()
	challenge.Identity.BlockBytes = initialMemoryBlock
	challenge.Identity.MaximumBytes = 1 << 30
	challenge.OriginalBase = 1 << 30
	challenge.Maximum = 1 << 30
	return challenge, FixedMemoryQMPInputs{
		Version:  []byte(`{"qemu":{"major":8,"minor":1,"micro":5}}`),
		Machine:  []byte(`{"size":1073741824}`),
		Devices:  []byte(`[]`),
		Summary:  []byte(`{"base-memory":1073741824,"plugged-memory":0}`),
		Backends: []byte(`[{"dump":true,"host-nodes":[],"id":"pc.ram","merge":true,"policy":"default","prealloc":false,"reserve":true,"share":false,"size":1073741824}]`),
	}
}

func TestDecodeFixedMemoryGeometry(t *testing.T) {
	challenge, inputs := fixedGeometryFixture()
	got, err := DecodeFixedMemoryGeometry(challenge, inputs)
	if err != nil || got.Identity != challenge.Identity || got.BaseBytes != challenge.OriginalBase ||
		got.MaximumBytes != challenge.Maximum || got.RequestedBytes != challenge.OriginalBase ||
		got.ActualBytes != challenge.OriginalBase || got.BackendBytes != 0 || got.DeviceAddress != 0 {
		t.Fatalf("geometry=%+v, err=%v", got, err)
	}
	if _, err := DecodeNormalMemoryGeometry(challenge.Identity, challenge.OriginalBase, NormalMemoryQMPInputs{
		Version: inputs.Version, Machine: inputs.Machine, Devices: inputs.Devices, Summary: inputs.Summary,
		Backends: inputs.Backends, BackendSize: []byte("0"),
	}); err == nil {
		t.Fatal("normal hotplug decoder accepted static geometry")
	}

	for name, change := range map[string]func(*InitialPrebootChallenge, *FixedMemoryQMPInputs){
		"lost origin": func(c *InitialPrebootChallenge, _ *FixedMemoryQMPInputs) { c.SourceSHA256 = "" },
		"requested range": func(c *InitialPrebootChallenge, _ *FixedMemoryQMPInputs) {
			c.Identity.MaximumBytes, c.Maximum = 2<<30, 2<<30
		},
		"slots": func(_ *InitialPrebootChallenge, q *FixedMemoryQMPInputs) {
			q.Machine = []byte(`{"size":1073741824,"slots":1}`)
		},
		"maximum drift": func(_ *InitialPrebootChallenge, q *FixedMemoryQMPInputs) {
			q.Machine = []byte(`{"size":1073741824,"max-size":2147483648}`)
		},
		"explicit null": func(_ *InitialPrebootChallenge, q *FixedMemoryQMPInputs) {
			q.Machine = []byte(`{"size":1073741824,"slots":null}`)
		},
		"duplicate key": func(_ *InitialPrebootChallenge, q *FixedMemoryQMPInputs) {
			q.Machine = []byte(`{"size":1073741824,"size":1073741824}`)
		},
		"missing empty list": func(_ *InitialPrebootChallenge, q *FixedMemoryQMPInputs) { q.Devices = []byte("null") },
		"virtio device": func(_ *InitialPrebootChallenge, q *FixedMemoryQMPInputs) {
			q.Devices = []byte(`[{"type":"virtio-mem"}]`)
		},
		"plugged ram": func(_ *InitialPrebootChallenge, q *FixedMemoryQMPInputs) {
			q.Summary = []byte(`{"base-memory":1073741824,"plugged-memory":8388608}`)
		},
		"unknown backend": func(_ *InitialPrebootChallenge, q *FixedMemoryQMPInputs) {
			q.Backends = []byte(`[{"id":"vmem0","size":1073741824,"host-nodes":[],"policy":"default"}]`)
		},
		"unexpected version": func(_ *InitialPrebootChallenge, q *FixedMemoryQMPInputs) {
			q.Version = []byte(`{"qemu":{"major":8,"minor":1,"micro":6}}`)
		},
	} {
		t.Run(name, func(t *testing.T) {
			candidate, qmp := fixedGeometryFixture()
			change(&candidate, &qmp)
			if _, err := DecodeFixedMemoryGeometry(candidate, qmp); err == nil {
				t.Fatal("changed original static evidence accepted")
			}
		})
	}
}
