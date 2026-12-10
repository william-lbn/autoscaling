//go:build linux

package resourceguard

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
	"io"
	"math"
	"os"
	"os/user"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
)

const hugeArrayCgroupPending = "huge-array-cgroup.original.json"
const hugeArrayCgroupComplete = "huge-array-cgroup.complete.json"

type hugeArrayCgroupBinding struct {
	source nativeBirthSourceBinding
	ready  atomic.Bool
}

var hugeArrayCgroups sync.Map // key只可由原固定服务构造器的真实linuxKernel得到。
type hugeArrayCgroupOriginal struct {
	ProtocolVersion uint32                   `json:"protocol_version"`
	Scope           string                   `json:"scope"`
	Identity        Identity                 `json:"identity"`
	Source          nativeBirthSourceBinding `json:"source"`
	InitialLimits   Limits                   `json:"initial_limits"`
}
type hugeArrayCgroupDone struct {
	ProtocolVersion uint32 `json:"protocol_version"`
	OriginalSHA256  string `json:"original_sha256"`
}

func hugeArrayControlName(kb uint64) (string, error) {
	if kb == 0 || kb > math.MaxUint64/1024 {
		return "", fmt.Errorf("HugeTLB hstate invalid")
	}
	if kb%1048576 == 0 {
		return strconv.FormatUint(kb/1048576, 10) + "GB", nil
	}
	if kb%1024 == 0 {
		return strconv.FormatUint(kb/1024, 10) + "MB", nil
	}
	return "", fmt.Errorf("unsupported HugeTLB controller name")
}

// Only the parent delegates hugetlb. The PG aggregate owns the hard caps;
// its subtree control must keep the original normal memory/pids split.
func hugeArrayEnableAggregateController() error {
	path := filepath.Dir(pgCgroup)
	available, e := kernelText(filepath.Join(path, "cgroup.controllers"))
	if e != nil {
		return e
	}
	if !containsWord(available, "hugetlb") {
		return fmt.Errorf("original Guest lacks HugeTLB controller")
	}
	target := filepath.Join(path, "cgroup.subtree_control")
	current, e := kernelText(target)
	if e != nil {
		return e
	}
	if containsWord(current, "hugetlb") {
		return nil
	}
	f, e := rootFile(target, true)
	if e != nil {
		return e
	}
	n, w := io.WriteString(f, "+hugetlb\n")
	closeErr := f.Close()
	if w != nil || n != 9 || closeErr != nil {
		return errors.Join(ErrUnknown, w, closeErr, fmt.Errorf("HugeTLB controller write unconfirmed"))
	}
	current, e = kernelText(target)
	if e != nil || !containsWord(current, "hugetlb") {
		return errors.Join(ErrUnknown, e, fmt.Errorf("HugeTLB controller readback missing"))
	}
	return nil
}
func containsWord(value, word string) bool {
	for _, v := range strings.Fields(value) {
		if v == word {
			return true
		}
	}
	return false
}
func hugeArrayCountersFit(target, current, reserved uint64) error {
	// rsvd.current的内核语义可能包含已分配页；分别限界，绝不和current重复相加。
	if current > target || reserved > target {
		return fmt.Errorf("original HugeTLB current/reserved exceed target")
	}
	return nil
}

type hugeArrayBoundIO struct {
	read  func(string, bool) (uint64, error)
	write func(string, uint64) error
}

func hugeArrayWriteBounds(l Limits, io hugeArrayBoundIO) error {
	if l.Validate() != nil || io.read == nil || io.write == nil {
		return fmt.Errorf("original HugeTLB limits/IO invalid")
	}
	// 写前先核全部hstate，后续每项仍在同资源flock，失败保原意图Unknown。
	for _, p := range l.HugePools {
		name, e := hugeArrayControlName(uint64(p.PageSizeKB))
		if e != nil {
			return e
		}
		cap := uint64(p.Pages) * uint64(p.PageSizeKB) * 1024
		a, e := io.read(pgCgroup+"/hugetlb."+name+".current", false)
		if e != nil {
			return e
		}
		r, e := io.read(pgCgroup+"/hugetlb."+name+".rsvd.current", false)
		if e != nil {
			return e
		}
		if e = hugeArrayCountersFit(cap, a, r); e != nil {
			return e
		}
	}
	for _, p := range l.HugePools {
		name, _ := hugeArrayControlName(uint64(p.PageSizeKB))
		cap := uint64(p.Pages) * uint64(p.PageSizeKB) * 1024
		for _, suffix := range []string{".max", ".rsvd.max"} {
			path := pgCgroup + "/hugetlb." + name + suffix
			actual, e := io.read(path, true)
			if e != nil {
				return e
			}
			if actual != cap {
				if e = io.write(path, cap); e != nil {
					return errors.Join(ErrUnknown, e)
				}
			}
			actual, e = io.read(path, true)
			if e != nil || actual != cap {
				return errors.Join(ErrUnknown, e, fmt.Errorf("HugeTLB exact limit readback differs"))
			}
		}
	}
	return nil
}
func (k *linuxKernel) applyHugeArrayCgroup(l Limits) error {
	raw, ok := hugeArrayCgroups.Load(k)
	if !ok {
		return nil
	}
	b := raw.(*hugeArrayCgroupBinding)
	if !b.ready.Load() {
		return errors.Join(ErrUnknown, fmt.Errorf("original HugeTLB cgroup setup incomplete"))
	}
	group, e := readNumber("/proc/sys/vm/hugetlb_shm_group", false)
	if e != nil || group != uint64(b.source.Policy.ArrayProvider.HugetlbShmGroupGID) {
		return errors.Join(ErrUnknown, e, fmt.Errorf("original HugeTLB group drift"))
	}
	return hugeArrayWriteBounds(l, hugeArrayBoundIO{read: readNumber, write: writeNumber})
}
func (k *linuxKernel) readHugeArrayCgroup(id Identity, l Limits) (*HugeArrayPoolsEvidence, error) {
	raw, ok := hugeArrayCgroups.Load(k)
	if !ok {
		return nil, nil
	}
	b := raw.(*hugeArrayCgroupBinding)
	if !b.ready.Load() {
		return nil, errors.Join(ErrUnknown, fmt.Errorf("original HugeTLB cgroup setup unknown"))
	}
	return hugeArrayReadObserved(b.source, id, l)
}
func hugeArrayReadOriginal(source nativeBirthSourceBinding, id Identity, l Limits) (*HugeArrayPoolsEvidence, error) {
	out, e := hugeArrayReadObserved(source, id, l)
	if e != nil {
		return nil, e
	}
	if e = out.validateFor(id, l); e != nil {
		return nil, errors.Join(ErrUnknown, e)
	}
	return out, nil
}
func hugeArrayReadObserved(source nativeBirthSourceBinding, id Identity, l Limits) (*HugeArrayPoolsEvidence, error) {
	group, e := readNumber("/proc/sys/vm/hugetlb_shm_group", false)
	if e != nil || group != uint64(source.Policy.ArrayProvider.HugetlbShmGroupGID) {
		return nil, errors.Join(ErrUnknown, e, fmt.Errorf("original HugeTLB primary group differs"))
	}
	out := &HugeArrayPoolsEvidence{ProtocolVersion: 1, PolicySHA256: source.PolicySHA256, CgroupDevice: id.CgroupDevice, CgroupInode: id.CgroupInode, PostgresGID: uint32(group)}
	for _, p := range l.HugePools {
		name, e := hugeArrayControlName(uint64(p.PageSizeKB))
		if e != nil {
			return nil, e
		}
		a := HugeArrayHstateEvidence{PageSizeKB: p.PageSizeKB}
		for suffix, dst := range map[string]*control.Uint64{".max": &a.MaxBytes, ".current": &a.CurrentBytes, ".rsvd.max": &a.ReservedMaxBytes, ".rsvd.current": &a.ReservedCurrentBytes} {
			v, e := readNumber(pgCgroup+"/hugetlb."+name+suffix, strings.HasSuffix(suffix, "max"))
			if e != nil {
				return nil, e
			}
			*dst = control.Uint64(v)
		}
		dir := poolDirectory(p.PageSizeKB)
		migration, e := kernelText(filepath.Join(dir, "neon_dsga_migration_pool"))
		switch {
		case e == nil:
			if e = decodeHugeMigrationPool(migration, &a); e != nil {
				return nil, errors.Join(ErrUnknown, e)
			}
		case errors.Is(e, os.ErrNotExist):
			for field, dst := range map[string]*control.Uint64{"nr_hugepages": &a.PoolPages, "free_hugepages": &a.FreePages, "resv_hugepages": &a.ReservedPages, "surplus_hugepages": &a.SurplusPages} {
				v, e := readNumber(filepath.Join(dir, field), false)
				if e != nil {
					return nil, e
				}
				*dst = control.Uint64(v)
			}
		default:
			return nil, e
		}
		out.Pools = append(out.Pools, a)
	}
	if e = out.validateObserved(id); e != nil {
		return nil, errors.Join(ErrUnknown, e)
	}
	return out, nil
}

// 原server.lock->resource flock中，只消费已核的只读policy+原Bootstrap。
// 完成文件单独不能解Unknown；重启总要重读同Guest/cgroup/group/全部池和限额。
func (g *Guard) installHugeArrayCgroup(ctx context.Context, source nativeBirthSource) error {
	return g.installHugeArrayCgroupMode(ctx, source, false)
}
func (g *Guard) installHugeArrayCgroupMode(ctx context.Context, source nativeBirthSource, recover bool) error {
	if source.binding.Policy.ArrayProvider.empty() {
		return nil
	}
	k, ok := g.kernel.(*linuxKernel)
	if !ok || source.resource.Config != g.config {
		return errors.Join(ErrUnknown, fmt.Errorf("HugeTLB requires original Linux Guest"))
	}
	account, e := user.Lookup("postgres")
	if e != nil {
		return e
	}
	gid, e := strconv.ParseUint(account.Gid, 10, 32)
	if e != nil || gid == 0 || uint32(gid) != source.binding.Policy.ArrayProvider.HugetlbShmGroupGID {
		return fmt.Errorf("HugeTLB policy is not fixed-image postgres group")
	}
	return g.withRecord(ctx, func(r *record, state *lockedState) error {
		if r.Bootstrap == nil || !r.Bootstrap.Applied || r.Identity != r.Bootstrap.Original.Identity || !reflect.DeepEqual(source.resource.Limits, r.Bootstrap.Original.Limits) || r.Original != nil && !r.Applied {
			return errors.Join(ErrUnknown, fmt.Errorf("original HugeTLB Bootstrap/budget unknown"))
		}
		id, e := k.Identity()
		if e != nil || id != r.Identity {
			return errors.Join(ErrUnknown, e, fmt.Errorf("original Guest/cgroup changed"))
		}
		limits := r.Bootstrap.Original.Limits
		if r.Held != nil {
			limits = r.Held.limits()
		}
		if e := source.binding.Policy.ArrayProvider.validateBudget(source.binding.Policy.StartupBuffers, source.binding.Policy.ElementBytes, limits); e != nil {
			return e
		}
		original := hugeArrayCgroupOriginal{ProtocolVersion: 1, Scope: "original-guest-hugetlb-array-cgroup-v1", Identity: r.Identity, Source: source.binding, InitialLimits: source.resource.Limits}
		intent, e := json.Marshal(original)
		if e != nil {
			return e
		}
		prior, found, e := state.readPhysicalFile(hugeArrayCgroupPending)
		if e != nil {
			return e
		}
		binding := &hugeArrayCgroupBinding{source: source.binding}
		if actual, loaded := hugeArrayCgroups.LoadOrStore(k, binding); loaded {
			binding = actual.(*hugeArrayCgroupBinding)
			if binding.source != source.binding {
				return ErrUnknown
			}
		}
		if found {
			if string(prior) != string(intent) {
				return errors.Join(ErrUnknown, fmt.Errorf("original HugeTLB setup source changed"))
			}
			complete, done, e := state.readPhysicalFile(hugeArrayCgroupComplete)
			if e != nil {
				return e
			}
			if !done {
				if !recover {
					return errors.Join(ErrUnknown, fmt.Errorf("original HugeTLB setup partial; no write replay"))
				}
				// 同一flock排除了旧同步写者；实际不匹配时只保持Unknown，不重发任何设置。
				if _, e = hugeArrayReadOriginal(source.binding, r.Identity, limits); e != nil {
					return e
				}
				complete, e = json.Marshal(hugeArrayCgroupDone{1, physicalDigest(intent)})
				if e != nil {
					return e
				}
				if e = state.createPhysicalFile(hugeArrayCgroupComplete, complete); e != nil {
					return errors.Join(ErrUnknown, e)
				}
			}
			var final hugeArrayCgroupDone
			if control.UnmarshalObject(complete, &final) != nil || final.ProtocolVersion != 1 || final.OriginalSHA256 != physicalDigest(intent) {
				return ErrUnknown
			}
		} else {
			if recover {
				return errors.Join(ErrUnknown, fmt.Errorf("original HugeTLB setup intent missing; no new setup during recovery"))
			}
			if r.Birth != nil {
				return errors.Join(ErrUnknown, fmt.Errorf("HugeTLB first setup must precede original PG birth"))
			}
			if e = state.createPhysicalFile(hugeArrayCgroupPending, intent); e != nil {
				return errors.Join(ErrUnknown, e)
			}
			empty, e := kernelText(pgCgroup + "/cgroup.procs")
			if e != nil || empty != "" {
				return errors.Join(ErrUnknown, e, fmt.Errorf("original PG parent must remain empty"))
			}
			// The aggregate hugetlb limits and readbacks belong to pgCgroup.
			// Its parent delegates hugetlb to it. Descendants inherit this
			// charge without changing the original memory/pids split topology.
			if e = hugeArrayEnableAggregateController(); e != nil {
				return e
			}
			actual, e := readNumber("/proc/sys/vm/hugetlb_shm_group", false)
			if e != nil {
				return e
			}
			if actual != gid {
				if e = writeNumber("/proc/sys/vm/hugetlb_shm_group", gid); e != nil {
					return errors.Join(ErrUnknown, e)
				}
			}
			if e = hugeArrayWriteBounds(limits, hugeArrayBoundIO{read: readNumber, write: writeNumber}); e != nil {
				return e
			}
			if _, e = hugeArrayReadOriginal(source.binding, r.Identity, limits); e != nil {
				return e
			}
			done, e := json.Marshal(hugeArrayCgroupDone{1, physicalDigest(intent)})
			if e != nil {
				return e
			}
			if e = state.createPhysicalFile(hugeArrayCgroupComplete, done); e != nil {
				return errors.Join(ErrUnknown, e)
			}
		}
		// 不凭可见文件承认原fsync；只读核实际全约束后再确认同原两文件持久。
		if _, e = hugeArrayReadOriginal(source.binding, r.Identity, limits); e != nil {
			return e
		}
		for _, name := range []string{hugeArrayCgroupPending, hugeArrayCgroupComplete} {
			if e = state.syncPhysicalFile(name); e != nil {
				return errors.Join(ErrUnknown, e)
			}
		}
		if e = state.dir.Sync(); e != nil {
			return errors.Join(ErrUnknown, e)
		}
		binding.ready.Store(true)
		return nil
	})
}

// 显式real-root入口。只核已存在的同原pending与实际内核全部约束，确认原文件
// 持久后补complete；不设置controller/group/max，不改原resource/normal/array RPC状态。
func (g *Guard) RecoverHugeArrayCgroup(ctx context.Context) (*HugeArrayPoolsEvidence, error) {
	if g == nil || ctx == nil || ctx.Err() != nil {
		return nil, ErrUnknown
	}
	source, pg, e := readNativeBirthOriginalSource()
	if e != nil {
		return nil, e
	}
	defer pg.Close()
	if source.binding.Policy.ArrayProvider.empty() {
		return nil, fmt.Errorf("original profile has no HugeTLB array setup")
	}
	abi, e := nativeArrayProviderELFABI(pg)
	if e != nil || abi != 1 {
		return nil, errors.Join(ErrUnknown, e, fmt.Errorf("original provider ABI1 missing"))
	}
	if e = g.installHugeArrayCgroupMode(ctx, source, true); e != nil {
		return nil, e
	}
	var actual *HugeArrayPoolsEvidence
	e = g.withRecord(ctx, func(r *record, state *lockedState) error {
		k, ok := g.kernel.(*linuxKernel)
		if !ok {
			return ErrUnknown
		}
		id, e := k.Identity()
		if e != nil || id != r.Identity {
			return errors.Join(ErrUnknown, e)
		}
		limits := r.Bootstrap.Original.Limits
		if r.Held != nil {
			limits = r.Held.limits()
		}
		actual, e = k.readHugeArrayCgroup(id, limits)
		return e
	})
	return actual, e
}
