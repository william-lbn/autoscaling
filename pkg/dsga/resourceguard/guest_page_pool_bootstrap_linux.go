//go:build linux

package resourceguard

import (
	"encoding/json"
	"errors"
	"fmt"
	"os/user"
	"path/filepath"
	"reflect"
	"strconv"
)

func (k *linuxKernel) guestPagePoolBootstrapOriginal(s *lockedState, c BootstrapCommand) (*guestPagePoolBootstrapSource, error) {
	source, raw, e := runtimeSource()
	if e != nil {
		return nil, e
	}
	var d RuntimeDocument
	if e = json.Unmarshal(raw, &d); e != nil {
		return nil, e
	}
	if d.ProtocolVersion != 4 {
		return nil, nil
	}
	original, plan, e := k.guestPagePoolOriginalPlan()
	if e != nil {
		return nil, e
	}
	if !plan.guestPagePool.enabled() || !reflect.DeepEqual(original, source) || sameBootstrapSource(source, c) != nil {
		return nil, fmt.Errorf("original complete Guest pool bootstrap source differs")
	}
	if e = guestPagePoolImmutableTarget(plan, source, c.Limits); e != nil {
		return nil, e
	}
	earlyRaw, exists, e := s.readPhysicalFile(guestPagePoolEarlyName)
	if e != nil || !exists {
		return nil, errors.Join(ErrUnknown, e, fmt.Errorf("original base zero-pool capture absent"))
	}
	var early guestPagePoolEarlyRecord
	if e = json.Unmarshal(earlyRaw, &early); e != nil {
		return nil, e
	}
	canonical, e := json.Marshal(early)
	if e != nil || string(canonical) != string(earlyRaw) || early.ProtocolVersion != 1 || early.Scope != "original-base-capture-zero-guest-pool-v1" || early.Policy != plan.guestPagePool || early.Observed.validate(c.Identity, c.Limits.HugePools, true) != nil {
		return nil, fmt.Errorf("original base zero-pool record changed")
	}
	native, pg, e := readNativeBirthOriginalSource()
	if e != nil {
		return nil, e
	}
	defer pg.Close()
	if native.resource.Config != k.config || !reflect.DeepEqual(native.resource, source) {
		return nil, fmt.Errorf("Guest pool native Source differs")
	}
	abi, e := nativeArrayProviderELFABI(pg)
	if e != nil || abi != 1 {
		return nil, errors.Join(e, fmt.Errorf("original HugeTLB provider ABI1 absent"))
	}
	if e = guestPagePoolPolicyReference(plan.guestPagePool, native.binding.Policy.GuestPagePoolProtocolVersion, native.binding.Policy.GuestPagePoolPolicySHA256); e != nil {
		return nil, e
	}
	account, e := user.Lookup("postgres")
	if e != nil {
		return nil, e
	}
	gid, e := strconv.ParseUint(account.Gid, 10, 32)
	if e != nil || gid == 0 || uint32(gid) != native.binding.Policy.ArrayProvider.HugetlbShmGroupGID {
		return nil, fmt.Errorf("Guest pool group differs from fixed-image postgres primary GID")
	}
	current, e := k.guestPagePoolFacts()
	if e != nil {
		return nil, e
	}
	if e = current.validate(c.Identity, c.Limits.HugePools, false); e != nil {
		return nil, e
	}
	return &guestPagePoolBootstrapSource{source: source, plan: plan, earlySHA: physicalDigest(earlyRaw), current: current, native: native.binding}, nil
}
func (k *linuxKernel) guestPagePoolApplyNormal(l Limits) error {
	if e := k.normalImmutableBounds(l); e != nil {
		return e
	}
	return k.applyNormalBoundsOnly(l)
}
func (k *linuxKernel) guestPagePoolApplyFinal(l Limits, source nativeBirthSourceBinding) error {
	if e := k.normalImmutableBounds(l); e != nil {
		return e
	}
	empty, e := kernelText(pgCgroup + "/cgroup.procs")
	if e != nil || empty != "" {
		return errors.Join(e, fmt.Errorf("original pool activation must precede PG birth"))
	}
	if e = hugeArraySetController("/sys/fs/cgroup"); e != nil {
		return e
	}
	if e = hugeArraySetController(pgCgroup); e != nil {
		return e
	}
	gid := uint64(source.Policy.ArrayProvider.HugetlbShmGroupGID)
	actual, e := readNumber("/proc/sys/vm/hugetlb_shm_group", false)
	if e != nil {
		return e
	}
	if actual != gid {
		if e = writeNumber("/proc/sys/vm/hugetlb_shm_group", gid); e != nil {
			return errors.Join(ErrUnknown, e)
		}
	}
	if e = hugeArrayWriteBounds(l, hugeArrayBoundIO{read: readNumber, write: writeNumber}); e != nil {
		return e
	}
	if e = k.applyWholeHugePoolBounds(l); e != nil {
		return e
	}
	id, e := k.Identity()
	if e != nil {
		return e
	}
	return k.guestPagePoolReadFinal(id, l, source)
}
func (k *linuxKernel) guestPagePoolReadFinal(id Identity, l Limits, source nativeBirthSourceBinding) error {
	current, e := k.Identity()
	if e != nil || current != id {
		return errors.Join(ErrUnknown, e, fmt.Errorf("original Guest pool identity changed"))
	}
	facts, e := k.guestPagePoolFacts()
	if e != nil {
		return e
	}
	if e = facts.validate(id, l.HugePools, false); e != nil {
		return e
	}
	for i, p := range l.HugePools {
		if facts.Pools[i].Pages != p.Pages {
			return fmt.Errorf("actual whole Guest pool target differs")
		}
	}
	if _, e = hugeArrayReadOriginal(source, id, l); e != nil {
		return e
	}
	// 只在实际全匹配后恢复本进程的只读适配绑定；没有任何kernel setter。
	b := &hugeArrayCgroupBinding{source: source}
	if old, loaded := hugeArrayCgroups.LoadOrStore(k, b); loaded {
		b = old.(*hugeArrayCgroupBinding)
		if b.source != source {
			return ErrUnknown
		}
	}
	b.ready.Store(true)
	return nil
}

// normal先落实与整池写者复用同原IO函数；它不是零池Source或第二Apply。
func (k *linuxKernel) applyNormalBoundsOnly(c Limits) error {
	if c.SystemMemoryMaxBytes != 0 {
		if e := writeNumber(filepath.Join(systemCgroup, "memory.swap.max"), 0); e != nil {
			return e
		}
		if e := writeNumber(filepath.Join(systemCgroup, "memory.max"), uint64(c.SystemMemoryMaxBytes)); e != nil {
			return e
		}
	}
	if c.PidsMaxTasks != 0 {
		if e := writeNumber(filepath.Join(pgCgroup, "pids.max"), uint64(c.PidsMaxTasks)); e != nil {
			return e
		}
	}
	if e := writeNumber(filepath.Join(pgCgroup, "memory.swap.max"), 0); e != nil {
		return e
	}
	return writeNumber(filepath.Join(pgCgroup, "memory.max"), uint64(c.MemoryMaxBytes))
}
