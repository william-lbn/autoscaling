package hostbacking

import (
	"bytes"
	"encoding/json"
	"fmt"
	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
	"math"
	"slices"
	"strconv"
	"strings"
)

// OrdinaryRAMRegion contains logical capacity and independently observed
// page type. TransparentHugeBytes is unknown when a VMA straddles the region.
// No field reports physical bytes returned to the Host.
type OrdinaryRAMRegion struct {
	RegionID             string  `json:"region_id"`
	BackendID            string  `json:"backend_id"`
	SpanBytes            uint64  `json:"span_bytes"`
	BasePageBytes        uint64  `json:"base_page_bytes"`
	TransparentHugeBytes *uint64 `json:"transparent_huge_bytes,omitempty"`
}

type OrdinaryRAMBacking struct {
	Base   OrdinaryRAMRegion `json:"base"`
	Virtio OrdinaryRAMRegion `json:"virtio"`
}

func (v OrdinaryRAMBacking) Validate(base, virtio uint64) error {
	if v.Base.BackendID != "pc.ram" || v.Virtio.BackendID != "vmem0" || v.Base.RegionID == v.Virtio.RegionID || v.Base.BasePageBytes != v.Virtio.BasePageBytes ||
		v.Base.SpanBytes != base || v.Virtio.SpanBytes != virtio {
		return fmt.Errorf("ordinary backing geometry changed")
	}
	for _, r := range []OrdinaryRAMRegion{v.Base, v.Virtio} {
		if control.ValidateID(r.RegionID, "actual RAMBlock") != nil || r.BasePageBytes < 4096 || r.BasePageBytes > 65536 || r.BasePageBytes&(r.BasePageBytes-1) != 0 ||
			r.SpanBytes == 0 || r.SpanBytes%r.BasePageBytes != 0 || r.TransparentHugeBytes != nil && (*r.TransparentHugeBytes > r.SpanBytes || *r.TransparentHugeBytes%r.BasePageBytes != 0) {
			return fmt.Errorf("invalid ordinary Host RAM region")
		}
	}
	return nil
}

func ordinaryQOMBackends(raw []byte) error {
	if control.ValidateJSON(raw, 65536, 4096) != nil {
		return fmt.Errorf("invalid QOM object inventory")
	}
	var objects []struct {
		Name string `json:"name"`
		Type string `json:"type"`
	}
	if json.Unmarshal(raw, &objects) != nil || len(objects) == 0 || len(objects) > 256 {
		return fmt.Errorf("bounded QOM object inventory required")
	}
	found := map[string]bool{}
	for _, o := range objects {
		if !strings.HasPrefix(o.Type, "child<memory-backend-") && o.Name != "pc.ram" && o.Name != "vmem0" {
			continue
		}
		if (o.Name != "pc.ram" && o.Name != "vmem0") || o.Type != "child<memory-backend-ram>" || found[o.Name] {
			return fmt.Errorf("foreign or ambiguous QOM memory backend")
		}
		found[o.Name] = true
	}
	if len(found) != 2 {
		return fmt.Errorf("actual ordinary memory backend pair incomplete")
	}
	return nil
}

// hmp_gpa2hva in QEMU v8.1.5 returns the translated host address and the
// MemoryRegion name. The latter is distinct from the x-query-ramblock ID.
func ordinaryHostAddress(raw []byte, guest uint64) (uint64, error) {
	var value string
	if len(raw) > 1024 || json.Unmarshal(raw, &value) != nil {
		return 0, fmt.Errorf("invalid original address translation")
	}
	prefix := fmt.Sprintf("Host virtual address for 0x%x (", guest)
	line := strings.TrimSuffix(strings.TrimSuffix(value, "\n"), "\r")
	line, ok := strings.CutPrefix(line, prefix)
	name, ptr, split := strings.Cut(line, ") is 0x")
	n, err := strconv.ParseUint(ptr, 16, 64)
	if !ok || !split || control.ValidateID(name, "actual MemoryRegion") != nil || err != nil || n == 0 || strconv.FormatUint(n, 16) != ptr {
		return 0, fmt.Errorf("missing original guest-to-host address translation")
	}
	return n, nil
}

type ordinaryVMA struct {
	first, last          uint64
	perms, device, inode string
	fields               map[string]uint64
	flags                []string
	overlap              bool
}

func ordinarySpan(raw []byte, from, size, page uint64) (*uint64, error) {
	if len(raw) == 0 || len(raw) > 8<<20 || page == 0 || size == 0 || from%page != 0 || size%page != 0 || from > math.MaxUint64-size {
		return nil, fmt.Errorf("unbounded original Host VMA span")
	}
	end, next := from+size, from
	var current *ordinaryVMA
	var thp uint64
	completeTHP := true
	finish := func() error {
		if current == nil || !current.overlap {
			return nil
		}
		v := current
		low, high := max(v.first, from), min(v.last, end)
		if low != next || v.perms != "rw-p" || v.device != "00:00" || v.inode != "0" || len(v.flags) == 0 ||
			!slices.Contains(v.flags, "rd") || !slices.Contains(v.flags, "wr") || slices.Contains(v.flags, "ht") {
			return fmt.Errorf("foreign, discontinuous or HugeTLB VMA")
		}
		for _, key := range []string{"KernelPageSize:", "MMUPageSize:", "Shared_Hugetlb:", "Private_Hugetlb:", "AnonHugePages:"} {
			n, found := v.fields[key]
			if !found || (key == "KernelPageSize:" || key == "MMUPageSize:") && n != page ||
				(key == "Shared_Hugetlb:" || key == "Private_Hugetlb:") && n != 0 {
				return fmt.Errorf("ordinary VMA kernel facts unavailable")
			}
		}
		n := v.fields["AnonHugePages:"]
		if n > v.last-v.first {
			return fmt.Errorf("invalid VMA THP count")
		}
		if n != 0 && (low != v.first || high != v.last) {
			completeTHP = false
		} else if n <= size-thp {
			thp += n
		} else {
			return fmt.Errorf("VMA THP accounting overflow")
		}
		next = high
		return nil
	}
	for _, line := range bytes.Split(raw, []byte{'\n'}) {
		fields := strings.Fields(string(line))
		if len(fields) == 0 {
			continue
		}
		left, right, header := strings.Cut(fields[0], "-")
		if header {
			if err := finish(); err != nil {
				return nil, err
			}
			a, e1 := strconv.ParseUint(left, 16, 64)
			z, e2 := strconv.ParseUint(right, 16, 64)
			if e1 != nil || e2 != nil || a >= z || len(fields) < 5 {
				return nil, fmt.Errorf("malformed Host VMA header")
			}
			current = &ordinaryVMA{first: a, last: z, perms: fields[1], device: fields[3], inode: fields[4], overlap: a < end && z > from}
			if current.overlap {
				current.fields = map[string]uint64{}
			}
			continue
		}
		if current == nil || !current.overlap {
			continue
		}
		switch fields[0] {
		case "VmFlags:":
			if len(fields) < 2 || current.flags != nil {
				return nil, fmt.Errorf("ambiguous VMA flags")
			}
			current.flags = fields[1:]
		case "KernelPageSize:", "MMUPageSize:", "Shared_Hugetlb:", "Private_Hugetlb:", "AnonHugePages:":
			if _, dup := current.fields[fields[0]]; dup || len(fields) != 3 || fields[2] != "kB" {
				return nil, fmt.Errorf("invalid VMA accounting unit")
			}
			n, err := strconv.ParseUint(fields[1], 10, 64)
			if err != nil || n > math.MaxUint64/1024 {
				return nil, fmt.Errorf("invalid VMA byte count")
			}
			current.fields[fields[0]] = 1024 * n
		}
	}
	if err := finish(); err != nil {
		return nil, err
	}
	if next != end {
		return nil, fmt.Errorf("original RAMBlock is not fully mapped")
	}
	if !completeTHP {
		return nil, nil
	}
	return &thp, nil
}

func MatchOrdinaryRAM(qom, ramblocks, baseTranslation, virtioTranslation, smaps []byte, base, virtio, deviceAddress, page uint64) (OrdinaryRAMBacking, error) {
	var out OrdinaryRAMBacking
	if err := ordinaryQOMBackends(qom); err != nil {
		return out, err
	}
	rows, err := DecodeRAMBlocks(ramblocks)
	if err != nil {
		return out, err
	}
	baseAddr, err := ordinaryHostAddress(baseTranslation, 0)
	if err != nil {
		return out, err
	}
	virtioAddr, err := ordinaryHostAddress(virtioTranslation, deviceAddress)
	if err != nil {
		return out, err
	}
	if baseAddr > math.MaxUint64-base || virtioAddr > math.MaxUint64-virtio || baseAddr < virtioAddr+virtio && virtioAddr < baseAddr+base {
		return out, fmt.Errorf("overlapping original ordinary RAMBlocks")
	}
	for i, addr := range []uint64{baseAddr, virtioAddr} {
		backend, size, dest := "pc.ram", base, &out.Base
		if i == 1 {
			backend, size, dest = "vmem0", virtio, &out.Virtio
		}
		count := 0
		for _, r := range rows {
			if r.HostAddress != addr {
				continue
			}
			count++
			if r.MaximumBytes != size || r.UsedBytes != size || r.PageSizeBytes != page || r.ReadOnly {
				return OrdinaryRAMBacking{}, fmt.Errorf("RAMBlock disagrees with actual backend or page size")
			}
			thp, err := ordinarySpan(smaps, addr, size, page)
			if err != nil {
				return OrdinaryRAMBacking{}, err
			}
			*dest = OrdinaryRAMRegion{r.RegionID, backend, size, page, thp}
		}
		if count != 1 {
			return OrdinaryRAMBacking{}, fmt.Errorf("ambiguous original Guest to RAMBlock translation")
		}
	}
	if err := out.Validate(base, virtio); err != nil {
		return OrdinaryRAMBacking{}, err
	}
	return out, nil
}
