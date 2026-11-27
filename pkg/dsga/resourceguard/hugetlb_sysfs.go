package resourceguard

import (
	"fmt"
	"math"
)

// 仅用于/sys/kernel/mm/hugepages的真实字段。固定6.12.26
// mm/hugetlb.c:nr_hugepages_show_common读h->nr_huge_pages，已含surplus；
// persistent_huge_pages才是nr-surplus，不能把/proc/sys的持久池语义套在此处。
// setter仍是持久池请求，可能部分完成；本算式从不授予物理释放/VM退账资格。
func hugetlbSysfsPoolBytes(pageSizeKB, nr, surplus uint64) (uint64, error) {
	if pageSizeKB == 0 || pageSizeKB > math.MaxUint64/1024 || surplus > nr {
		return 0, fmt.Errorf("invalid HugeTLB sysfs hstate total/subset")
	}
	page := pageSizeKB * 1024
	if nr > math.MaxUint64/page {
		return 0, fmt.Errorf("HugeTLB sysfs pool bytes overflow")
	}
	return nr * page, nil
}

// nr为含surplus的全池；free为其子集，reserved仍须有free兑现。
// used+reserved=nr-free+reserved；reserved<=free使加法不溢出且不重复计surplus。
// 独立current/rsvd.current不可用于替代这里的全池引用，也不可相加成另一预算。
func hugetlbSysfsUsedReservedPages(nr, surplus, free, reserved uint64) (uint64, error) {
	if surplus > nr || free > nr || reserved > free {
		return 0, fmt.Errorf("inconsistent HugeTLB sysfs total/free/reserved/subset")
	}
	return nr - free + reserved, nil
}
