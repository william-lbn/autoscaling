package hostbacking

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func TestOrdinaryHostRAMUsesActualAddressAndCompleteVMA(t *testing.T) {
	const page = 4096
	const span = 4 << 20
	qom := []byte(`[{"name":"pc.ram","type":"child<memory-backend-ram>"},{"name":"vmem0","type":"child<memory-backend-ram>"}]`)
	qmp := func(s string) []byte { raw, _ := json.Marshal(s); return raw }
	table := "Block Name PSize Offset Used Total HVA RO\n"
	row := func(name string, offset, addr uint64) string {
		return fmt.Sprintf("%s 4 KiB 0x%016x 0x%016x 0x%016x 0x%016x rw\n", name, offset, span, span, addr)
	}
	table += row("actual-base", 0, 0x1000000) + row("0000:00:04.0/original", span, 0x2000000)
	blocks, _ := json.Marshal(map[string]string{"human-readable-text": table})
	base := qmp("Host virtual address for 0x0 (machine-ram) is 0x1000000\r\n")
	virtio := qmp("Host virtual address for 0x80000000 (virtio-ram) is 0x2000000\r\n")
	vma := func(low, high, thp int) string {
		return fmt.Sprintf("%x-%x rw-p 00000000 00:00 0\nKernelPageSize: 4 kB\nMMUPageSize: 4 kB\nShared_Hugetlb: 0 kB\nPrivate_Hugetlb: 0 kB\nAnonHugePages: %d kB\nVmFlags: rd wr mr mw me ac sd\n", low, high, thp)
	}
	raw := vma(0x1000000, 0x1400000, 2048) + vma(0x2000000, 0x2100000, 0) + vma(0x2100000, 0x2400000, 0)
	run := func(maps string) (OrdinaryRAMBacking, error) {
		return MatchOrdinaryRAM(qom, blocks, base, virtio, []byte(maps), span, span, 0x80000000, page)
	}
	result, err := run(raw)
	if err != nil || result.Base.TransparentHugeBytes == nil || *result.Base.TransparentHugeBytes != 2<<20 || result.Virtio.TransparentHugeBytes == nil || *result.Virtio.TransparentHugeBytes != 0 || result.Virtio.RegionID == "vmem0" {
		t.Fatalf("actual unlike region IDs and THP readback: %#v %v", result, err)
	}
	result, err = run(strings.Replace(raw, "1000000-1400000", "f00000-1400000", 1))
	if err != nil || result.Base.TransparentHugeBytes != nil {
		t.Fatalf("partial VMA attributed THP: %#v %v", result, err)
	}
	for _, maps := range []string{strings.Replace(raw, "2100000-2400000", "2200000-2400000", 1), strings.Replace(raw, "rw-p", "rw-s", 1), strings.Replace(raw, "00:00 0", "00:00 4", 1), strings.Replace(raw, "Private_Hugetlb: 0", "Private_Hugetlb: 8", 1), strings.Replace(raw, "VmFlags: rd wr", "VmFlags: rd wr ht", 1), strings.Replace(raw, "KernelPageSize: 4", "KernelPageSize: 2048", 1)} {
		if _, err := run(maps); err == nil {
			t.Fatal("foreign or incomplete backing passed")
		}
	}
	if _, err := MatchOrdinaryRAM(qom, blocks, virtio, base, []byte(raw), span, span, 0x80000000, page); err == nil {
		t.Fatal("swapped translations passed")
	}
	if _, err := MatchOrdinaryRAM([]byte(strings.Replace(string(qom), "memory-backend-ram", "memory-backend-file", 1)), blocks, base, virtio, []byte(raw), span, span, 0x80000000, page); err == nil {
		t.Fatal("file-backed QOM passed")
	}
}
