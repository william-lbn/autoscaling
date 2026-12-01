//go:build linux

package resourceguard

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
	"os"
	"path/filepath"
	"strings"
)

const guestPagePoolEarlyName = "guest-page-pool.early-zero.json"

type guestPagePoolEarlyRecord struct {
	ProtocolVersion uint32                       `json:"protocol_version"`
	Scope           string                       `json:"scope"`
	Policy          guestPagePoolEffectivePolicy `json:"policy"`
	Observed        guestPagePoolObservation     `json:"observed"`
}

// 固定kernel ABI与真实cgroup2挂载模式一起核，不能只采信policy中的布尔声明。
// 不认识/歧义/无法读回的计费模式一律拒绝新页池轴。
func guestPagePoolAccountingMount(raw string) error {
	seen := false
	for _, line := range strings.Split(raw, "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		parts := strings.SplitN(line, " - ", 2)
		if len(parts) != 2 {
			return fmt.Errorf("unparseable original cgroup mount source")
		}
		left, right := strings.Fields(parts[0]), strings.Fields(parts[1])
		if len(left) < 6 || len(right) < 3 {
			return fmt.Errorf("incomplete original mount source")
		}
		if right[0] != "cgroup2" {
			continue
		}
		if left[4] != "/sys/fs/cgroup" || left[3] != "/" || seen {
			return fmt.Errorf("ambiguous original cgroup2 accounting mount")
		}
		seen = true
		for _, options := range []string{left[5], right[2]} {
			for _, v := range strings.Split(options, ",") {
				if v == "memory_hugetlb_accounting" || strings.HasPrefix(v, "memory_hugetlb_accounting=") {
					return fmt.Errorf("HugeTLB accounting overlaps original normal domain")
				}
			}
		}
	}
	if !seen {
		return fmt.Errorf("actual original cgroup2 accounting mount absent")
	}
	return nil
}
func (k *linuxKernel) guestPagePoolFacts() (guestPagePoolObservation, error) {
	var out guestPagePoolObservation
	id, e := k.Identity()
	if e != nil {
		return out, e
	}
	actual, e := k.physicalOriginRead()
	if e != nil {
		return out, e
	}
	profile, e := physicalKernelObservationBuild(actual.KernelRelease, actual.KernelNotesSHA256)
	if e != nil {
		return out, e
	}
	ref, e := LookupPhysicalKernelBuild(profile)
	if e != nil || !ref.ControlMetadataGuard() || actual.KernelRelease != ref.KernelRelease || actual.KernelNotesSHA256 != ref.KernelNotesSHA256 {
		return out, fmt.Errorf("Guest page-pool requires actual fixed metadata kernel")
	}
	mounts, e := kernelText(fmt.Sprintf("/proc/%d/mountinfo", os.Getpid()))
	if e != nil {
		return out, e
	}
	if e = guestPagePoolAccountingMount(mounts); e != nil {
		return out, e
	}
	all, e := allPools()
	if e != nil {
		return out, e
	}
	out = guestPagePoolObservation{ProtocolVersion: 1, Scope: "original-guest-page-pool-facts-v1", Identity: id, NormalMemoryExcludesHugeTLB: true}
	for _, p := range all {
		a := guestPagePoolHstateObservation{PageSizeKB: p.PageSizeKB}
		for field, dst := range map[string]*control.Uint64{"nr_hugepages": &a.Pages, "free_hugepages": &a.FreePages, "resv_hugepages": &a.ReservedPages, "surplus_hugepages": &a.SurplusPages, "nr_overcommit_hugepages": &a.OvercommitPages} {
			v, e := readNumber(filepath.Join(poolDirectory(p.PageSizeKB), field), false)
			if e != nil {
				return out, e
			}
			*dst = control.Uint64(v)
		}
		out.Pools = append(out.Pools, a)
	}
	return out, nil
}
func (k *linuxKernel) guestPagePoolOriginalPlan() (SourceConfig, RuntimeBootRequirements, error) {
	source, raw, assets, e := initialGuestChannelInputs()
	if e != nil {
		return source, RuntimeBootRequirements{}, e
	}
	if source.Config != k.config {
		return source, RuntimeBootRequirements{}, fmt.Errorf("original Guest page-pool config changed")
	}
	plan, e := DeriveRuntimeBootRequirements(raw, assets)
	return source, plan, e
}

// 原resource flock内且首次Physical Origin写之前采真实全hstate零池。此文件只是
// 早期事实，不是零目标Source投影；完整最终WholePool预算一直在原Source中。
func (g *Guard) captureGuestPagePoolEarlyLocked(ctx context.Context, s *lockedState, in physicalOriginInputs) error {
	if in.policy.GuestPagePoolProtocolVersion == 0 {
		return nil
	}
	k, ok := g.kernel.(*linuxKernel)
	if !ok {
		return fmt.Errorf("new Guest page-pool early capture requires actual Linux backend")
	}
	source, plan, e := k.guestPagePoolOriginalPlan()
	if e != nil {
		return e
	}
	if !plan.guestPagePool.enabled() || plan.runtimeSHA != in.runtimeSHA || plan.sourceSHA != in.sourceSHA {
		return fmt.Errorf("early pool source differs from original full Runtime")
	}
	if e = guestPagePoolImmutableTarget(plan, source, source.Limits); e != nil {
		return e
	}
	if e = guestPagePoolPolicyReference(plan.guestPagePool, in.policy.GuestPagePoolProtocolVersion, in.policy.GuestPagePoolPolicySHA256); e != nil {
		return e
	}
	actual, e := k.guestPagePoolFacts()
	if e != nil {
		return e
	}
	if e = actual.validate(in.bootstrap.Identity, source.Limits.HugePools, true); e != nil {
		return e
	}
	record := guestPagePoolEarlyRecord{1, "original-base-capture-zero-guest-pool-v1", plan.guestPagePool, actual}
	raw, e := json.Marshal(record)
	if e != nil {
		return e
	}
	old, exists, e := s.readPhysicalFile(guestPagePoolEarlyName)
	if e != nil {
		return errors.Join(ErrUnknown, e)
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if exists {
		if string(old) != string(raw) {
			return errors.Join(ErrUnknown, fmt.Errorf("original early Guest pool facts changed"))
		}
		return s.syncPhysicalFile(guestPagePoolEarlyName)
	}
	if e = s.createPhysicalFile(guestPagePoolEarlyName, raw); e != nil {
		return errors.Join(ErrUnknown, e)
	}
	return nil
}
