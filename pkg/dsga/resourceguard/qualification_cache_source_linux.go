//go:build linux && amd64

package resourceguard

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
	"golang.org/x/sys/unix"
	"os"
	"strings"
)

// 与原数组authority writer共享原reader及durable见证。普通来源收集绝不fsync、
// authorize或清unknown；可见complete没有本Root确认，仍不能成为新资格来源。
func cacheQualificationArrayAuthoritiesLocked(s *lockedState, b *arrayGuardBinding) error {
	fd, e := unix.Openat(int(s.dir.Fd()), ".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if e != nil {
		return e
	}
	dir := os.NewFile(uintptr(fd), "cache-qualification-array-authorities")
	names, e := dir.Readdirnames(-1)
	_ = dir.Close()
	if e != nil {
		return e
	}
	seen := map[string]bool{}
	for _, name := range names {
		if !strings.HasPrefix(name, "array-authority.") {
			continue
		}
		p := strings.Split(name, ".")
		if len(p) != 4 || !physicalDigestValid(p[1]) || p[3] != "json" || p[2] != "pending" && p[2] != "complete" {
			return ErrUnknown
		}
		if seen[p[1]] {
			continue
		}
		seen[p[1]] = true
		_, done, w, e := arrayAuthorityReadLocked(s, p[1])
		if e != nil || done == nil {
			return errors.Join(ErrUnknown, e)
		}
		if _, ok := b.journal.durable.Load(w); !ok {
			return ErrUnknown
		}
	}
	return nil
}

// 原resource flock→原registry.mu，与真实数组RPC/NativeFinal相同顺序；没有
// 注入测试callback、租户路径、预算数值或由PG自报verified替代原文件/ELF审计。
func (g *Guard) cacheQualificationSourceLocked(ctx context.Context, s *lockedState, r *record, in normalSplitInputs, top NormalSplitTopologyResult, sourceSHA string) (*GuestCacheAllocationSource, error) {
	fail := func(e error) (*GuestCacheAllocationSource, error) { return nil, errors.Join(ErrUnknown, e) }
	if in.policy.ProtocolVersion != 5 {
		return nil, nil
	}
	if ctx == nil || ctx.Err() != nil || s == nil || r == nil || r.Birth == nil || top.Current.Private == nil || top.Current.Arrays == nil ||
		in.policy.validate() != nil || !physicalDigestValid(sourceSHA) {
		return fail(ErrUnknown)
	}
	for _, pool := range in.source.Limits.HugePools {
		if pool.Pages != 0 {
			return fail(fmt.Errorf("normal cache factory does not project Huge family"))
		}
	}
	if e := g.checkNormalQuotaResourceLocked(s, r); e != nil {
		return fail(e)
	}
	if e := g.rejectNormalSplitQuotaPendingLocked(s); e != nil {
		return fail(e)
	}
	if e := g.rejectArrayPendingLocked(s, r); e != nil {
		return fail(e)
	}
	value, ok := arrayGuardBindings.Load(g)
	if !ok {
		return fail(ErrUnknown)
	}
	binding, ok := value.(*arrayGuardBinding)
	if !ok || binding == nil || binding.original == nil {
		return fail(ErrUnknown)
	}
	o := binding.original
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.verifyOriginal() != nil || o.current == nil || o.current.retiring || len(o.retained) != 0 || *r.Birth != o.pending.Original {
		return fail(ErrUnknown)
	}
	current := o.current
	for _, done := range current.startup {
		if !done {
			return fail(ErrUnknown)
		}
	}
	if e := binding.rejectRPCUnknown(s); e != nil {
		return fail(e)
	}
	if e := cacheQualificationArrayAuthoritiesLocked(s, binding); e != nil {
		return fail(e)
	}
	if e := g.normalQuotaPGControlsLocked(ctx, s, o); e != nil {
		return fail(e)
	}
	policy := o.pending.Source.Policy
	if policy.ProtocolVersion != 2 || policy.CacheAllocationProtocolVersion != 3 || !policy.ArrayProvider.empty() ||
		policy.RuntimeDocumentSHA256 != in.policy.RuntimeDocumentSHA256 || policy.ResourceSourceSHA256 != in.policy.ResourceSourceSHA256 ||
		validateNativeArrayHelperPolicy(policy, true) != nil {
		return fail(fmt.Errorf("cache factory lacks original Native2/cache3 normal profile"))
	}
	if current.request.wireVersion() != 1 || current.request.validate() != nil || o.matchesBirth(current.request) != nil {
		return fail(ErrUnknown)
	}
	files, ids, e := arrayRegistryOpenMappings(o.procfd, o.pidfd, current.request)
	if e != nil {
		return fail(e)
	}
	for _, f := range files {
		defer f.Close()
	}
	if ids != current.identities {
		return fail(fmt.Errorf("cache source original four inodes changed"))
	}
	raw, has, e := s.readPhysicalFile(arrayRegistryName(o.pending.Nonce, current.request.MappingGeneration, "registered"))
	if e != nil || !has {
		return fail(e)
	}
	var registered arrayRegistryRegistration
	requestRaw, e := encodeArrayRegistryWire(current.request)
	if e != nil || control.UnmarshalObject(raw, &registered) != nil || registered.ProtocolVersion != 1 || registered.Scope != "original-four-array-registration-v1" ||
		registered.Birth != o.birthRef || registered.ReleasedSHA256 != o.releasedSHA || registered.RequestSHA256 != physicalDigest(requestRaw) ||
		registered.RequestHex != hex.EncodeToString(requestRaw) || registered.RegistrationNonce != hex.EncodeToString(current.nonce[:]) || registered.Files != ids {
		return fail(ErrUnknown)
	}
	p, a := top.Current.Private, top.Current.Arrays
	out := &GuestCacheAllocationSource{ProtocolVersion: 3, Scope: GuestCacheAllocationSourceScope, NativeBirth: o.birthRef,
		NativePolicySHA256: o.pending.Source.PolicySHA256, NativeBinarySHA256: o.pending.Source.BinarySHA256,
		SplitPolicySHA256: top.Original.PolicySHA256, SplitIntentSHA256: top.IntentSHA256, SplitCompletionSHA256: top.CompletionSHA256, NormalSourceSHA256: sourceSHA,
		PGmajor: policy.PGmajor, PGBootID: control.Uint64(current.request.PGBoot), MappingGeneration: control.Uint64(current.request.MappingGeneration),
		MinimumBuffers: policy.StartupBuffers, MaximumBuffers: policy.MaxBuffers, PrivateBaseFloorBytes: in.policy.PrivateBaseFloorBytes,
		ArrayHelperReserveBytes: policy.ArrayHelperReserveBytes, PrivateCgroupDevice: p.Device, PrivateCgroupInode: p.Inode, ArraysCgroupDevice: a.Device, ArraysCgroupInode: a.Inode, PrewarmEnvelope: policy.PrewarmEnvelope}
	for i, span := range current.request.Ranges {
		out.Arrays[i] = GuestCacheArrayGeometry{control.Uint64(span.Element), control.Uint64(span.Page), control.Uint64(span.Maximum), control.Uint64(span.Mapped), ids[i].Device, ids[i].Inode}
	}
	if e = out.Validate(); e != nil {
		return fail(e)
	}
	if e = o.verifyOriginal(); e != nil {
		return fail(e)
	}
	return out, nil
}
