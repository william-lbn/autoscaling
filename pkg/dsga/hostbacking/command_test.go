package hostbacking

import (
	"github.com/stretchr/testify/require"
	"strings"
	"testing"
)

func commandFixture() (Geometry, []string) {
	g := Geometry{PageSizeBytes: 2 << 20, BaseBytes: 256 << 20, MaximumBytes: 2 << 30, VirtioBlockBytes: 8 << 20}
	return g, []string{"-machine", "microvm,accel=kvm", "-cpu", "max", "-m", "size=256M,slots=1,maxmem=2048M", "-object", "memory-backend-ram,id=vmem0,size=1792M", "-device", "virtio-mem-pci,id=vm0,memdev=vmem0,node=0,block-size=8M,requested-size=0", "-drive", "file=/vm/rootdisk.qcow2,if=none,id=root", "-object", "secret,id=password,data=example", "-device", "virtio-net-pci,netdev=net0"}
}
func TestHostCommandKeepsOneOriginalMachineAndExplicitDescriptors(t *testing.T) {
	g, args := commandFixture()
	saved := append([]string(nil), args...)
	got, err := g.ReplaceNormalArguments(args, 7, 8)
	require.NoError(t, err)
	require.Equal(t, saved, args)
	require.Equal(t, 1, strings.Count(strings.Join(got, " "), "-machine"))
	require.Contains(t, got, "microvm,accel=kvm,memory-backend=dsga-host-base")
	require.Contains(t, got, "memory-backend-file,id=dsga-host-base,size=256M,mem-path=/proc/self/fd/7,share=on,reserve=on,prealloc=on")
	require.Contains(t, got, "memory-backend-file,id=vmem0,size=1792M,mem-path=/proc/self/fd/8,share=on,reserve=on,prealloc=off")
	require.Contains(t, got, "virtio-mem-pci,id=vm0,memdev=vmem0,node=0,block-size=8M,requested-size=0,prealloc=on,unplugged-inaccessible=on")
	require.Contains(t, got, "file=/vm/rootdisk.qcow2,if=none,id=root")
	require.Contains(t, got, "secret,id=password,data=example")
	require.Contains(t, got, "virtio-net-pci,netdev=net0")
	require.NotContains(t, strings.Join(got, " "), "memory-backend-ram")
}
func TestHostCommandRefusesAmbiguousMemoryBeforeChangingInput(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func([]string) []string
	}{
		{"duplicate machine", func(v []string) []string { return append(v, "-machine", "microvm") }},
		{"machine alias", func(v []string) []string { return append(v, "-M", "microvm") }},
		{"existing backing", func(v []string) []string { v[1] += ",memory-backend=other"; return v }},
		{"duplicate fields", func(v []string) []string { v[1] += ",accel=tcg"; return v }},
		{"changed base", func(v []string) []string { v[5] = "size=512M,slots=1,maxmem=2048M"; return v }},
		{"changed requested", func(v []string) []string {
			v[9] = strings.Replace(v[9], "requested-size=0", "requested-size=8M", 1)
			return v
		}},
		{"second backend", func(v []string) []string { return append(v, "-object", "memory-backend-ram,id=extra,size=256M") }},
		{"second topology", func(v []string) []string { return append(v, "-numa", "node,memdev=extra") }},
		{"global override", func(v []string) []string { return append(v, "-global", "virtio-mem-pci.prealloc=off") }},
		{"missing device", func(v []string) []string { return append(v[:8], v[10:]...) }},
		{"incomplete option", func(v []string) []string { return append(v, "-object") }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g, args := commandFixture()
			args = tc.mutate(args)
			saved := append([]string(nil), args...)
			got, err := g.ReplaceNormalArguments(args, 3, 4)
			require.Error(t, err)
			require.Nil(t, got)
			require.Equal(t, saved, args)
		})
	}
}
