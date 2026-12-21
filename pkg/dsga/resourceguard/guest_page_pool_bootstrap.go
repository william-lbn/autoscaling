package resourceguard

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
	"reflect"
)

// 此阶段嵌于同一个已fsync的完整Bootstrap原意图，不是第二预算或完成记录。
// normal中间事实不改变Source/WholePool责任。最终CG/池设置任何未知都禁止重放。
type bootstrapGuestPagePoolStage struct {
	ProtocolVersion         uint32                       `json:"protocol_version"`
	Scope                   string                       `json:"scope"`
	Policy                  guestPagePoolEffectivePolicy `json:"policy"`
	OriginalBootstrapSHA256 string                       `json:"original_bootstrap_sha256"`
	EarlyZeroSHA256         string                       `json:"early_zero_sha256"`
	InitialActual           guestPagePoolObservation     `json:"initial_actual"`
	NormalObserved          *Evidence                    `json:"normal_observed,omitempty"`
	FinalObserved           *Evidence                    `json:"final_observed,omitempty"`
}
type guestPagePoolBootstrapSource struct {
	source   SourceConfig
	plan     RuntimeBootRequirements
	earlySHA string
	current  guestPagePoolObservation
	native   nativeBirthSourceBinding
}
type guestPagePoolBootstrapKernel interface {
	guestPagePoolBootstrapOriginal(*lockedState, BootstrapCommand) (*guestPagePoolBootstrapSource, error)
	guestPagePoolApplyNormal(Limits) error
	guestPagePoolApplyFinal(Limits, nativeBirthSourceBinding) error
	guestPagePoolReadFinal(Identity, Limits, nativeBirthSourceBinding) error
}

func guestPagePoolOriginalInputs(k kernel, s *lockedState, c BootstrapCommand) (*guestPagePoolBootstrapSource, error) {
	original, ok := k.(guestPagePoolBootstrapKernel)
	if !ok {
		return nil, nil
	}
	source, err := original.guestPagePoolBootstrapOriginal(s, c)
	if err != nil || source == nil {
		return nil, err
	}
	// 启动时允许观察到零池或部分进度，页数不得超过原启动目标。
	if err = source.current.validate(c.Identity, c.Limits.HugePools, false); err != nil {
		return nil, err
	}
	return source, nil
}

func (o guestPagePoolObservation) validateExact(id Identity, target []HugePool) error {
	if err := o.validate(id, target, false); err != nil {
		return err
	}
	for i, p := range target {
		if o.Pools[i].Pages != p.Pages {
			return fmt.Errorf("actual whole Guest pool target differs")
		}
	}
	return nil
}

func guestPagePoolBootstrapSHA(c BootstrapCommand) string {
	raw, e := json.Marshal(c)
	if e != nil {
		return ""
	}
	return physicalDigest(raw)
}
func guestPagePoolNormalObserved(e Evidence, c BootstrapCommand) error {
	// 这里只用实际零池事实验证normal阶段，不制作/持久化另一份零池Source。
	l := c.Limits
	l.HugePools = append([]HugePool(nil), e.HugePools...)
	if len(l.HugePools) != len(c.Limits.HugePools) {
		return fmt.Errorf("intermediate normal stage omits actual hstates")
	}
	for i, p := range l.HugePools {
		if p.PageSizeKB != c.Limits.HugePools[i].PageSizeKB || p.Pages != 0 {
			return fmt.Errorf("normal stage requires actual zero whole pools")
		}
	}
	return bootstrapMatches(e, c.Identity, l)
}
func (v bootstrapGuestPagePoolStage) validate(c BootstrapCommand, applied bool) error {
	if v.ProtocolVersion != 1 || v.Scope != "original-bootstrap-full-source-guest-pool-stage-v1" || !v.Policy.enabled() || v.OriginalBootstrapSHA256 != guestPagePoolBootstrapSHA(c) || !physicalDigestValid(v.EarlyZeroSHA256) {
		return fmt.Errorf("invalid original bootstrap Guest pool stage")
	}
	if _, e := v.Policy.sha(); e != nil {
		return e
	}
	if e := v.InitialActual.validate(c.Identity, c.Limits.HugePools, true); e != nil {
		return e
	}
	if v.NormalObserved != nil {
		if e := guestPagePoolNormalObserved(*v.NormalObserved, c); e != nil {
			return e
		}
	}
	if v.FinalObserved != nil {
		if v.NormalObserved == nil {
			return fmt.Errorf("final Guest pool lacks original normal intermediate fact")
		}
		if e := bootstrapMatches(*v.FinalObserved, c.Identity, c.Limits); e != nil {
			return e
		}
		if v.FinalObserved.HugeArrayPools == nil {
			return fmt.Errorf("final Guest pool lacks actual cgroup limits")
		}
	}
	if applied && (v.NormalObserved == nil || v.FinalObserved == nil) {
		return fmt.Errorf("Guest pool Applied lacks original complete phases")
	}
	return nil
}
func (v *bootstrapGuestPagePoolStage) UnmarshalJSON(raw []byte) error {
	type plain bootstrapGuestPagePoolStage
	var p plain
	if e := control.UnmarshalObject(raw, &p); e != nil {
		return e
	}
	*v = bootstrapGuestPagePoolStage(p)
	return nil
}
func guestPagePoolSourceMatches(source *guestPagePoolBootstrapSource, c BootstrapCommand, stage *bootstrapGuestPagePoolStage) error {
	if source == nil || stage == nil || sameBootstrapSource(source.source, c) != nil || stage.Policy != source.plan.guestPagePool || stage.EarlyZeroSHA256 != source.earlySHA || stage.validate(c, false) != nil {
		return fmt.Errorf("Guest pool stage differs from exact original Runtime/Source")
	}
	return nil
}

func (g *Guard) applyGuestPagePoolBootstrapLocked(ctx context.Context, s *lockedState, r *record, c BootstrapCommand, source *guestPagePoolBootstrapSource) (Evidence, error) {
	var zero Evidence
	k, ok := g.kernel.(guestPagePoolBootstrapKernel)
	if !ok || r.Bootstrap == nil || r.Bootstrap.Applied || r.Bootstrap.GuestPagePool == nil || r.Bootstrap.PreSystem == nil {
		return zero, ErrUnknown
	}
	if e := guestPagePoolSourceMatches(source, c, r.Bootstrap.GuestPagePool); e != nil {
		return zero, e
	}
	if ctx.Err() != nil {
		return zero, ctx.Err()
	}
	if e := k.guestPagePoolApplyNormal(c.Limits); e != nil {
		return zero, errors.Join(ErrUnknown, e)
	}
	observed, e := g.kernel.ReadBounds(c.Identity, c.Limits)
	if e != nil {
		return observed, errors.Join(ErrUnknown, e)
	}
	if e = guestPagePoolNormalObserved(observed, c); e != nil {
		return observed, errors.Join(ErrUnknown, e)
	}
	if e = observed.systemPlacementMatches(c.Limits.SystemMemoryMaxBytes); e != nil {
		return observed, errors.Join(ErrUnknown, e)
	}
	r.Bootstrap.GuestPagePool.NormalObserved = &observed
	// full Original仍原样。只有这个中间事实fsync成功后，原同步调用才能继续设置物理池。
	if e = s.save(r); e != nil {
		return observed, errors.Join(ErrUnknown, fmt.Errorf("original normal-stage persistence: %w", e))
	}
	if ctx.Err() != nil {
		return observed, errors.Join(ErrUnknown, ctx.Err())
	}
	if e = k.guestPagePoolApplyFinal(c.Limits, source.native); e != nil {
		return observed, errors.Join(ErrUnknown, e)
	}
	return g.observeGuestPagePoolBootstrapLocked(ctx, s, r, c, source, true)
}
func (g *Guard) observeGuestPagePoolBootstrapLocked(ctx context.Context, s *lockedState, r *record, c BootstrapCommand, source *guestPagePoolBootstrapSource, recover bool) (Evidence, error) {
	var zero Evidence
	stage := r.Bootstrap.GuestPagePool
	if e := guestPagePoolSourceMatches(source, c, stage); e != nil {
		return zero, errors.Join(ErrUnknown, e)
	}
	if stage.NormalObserved == nil {
		return zero, fmt.Errorf("%w: original normal intermediate stage unconfirmed; no pool-write replay", ErrUnknown)
	}
	if !r.Bootstrap.Applied && !recover {
		return zero, ErrUnknown
	}
	if !r.Bootstrap.Applied && r.Floor != c.IssuerEpoch {
		return zero, fmt.Errorf("%w: Guest pool recovery fenced", ErrUnknown)
	}
	k, ok := g.kernel.(guestPagePoolBootstrapKernel)
	if !ok {
		return zero, ErrUnknown
	}
	// 恢复只读核全部actual。未知池/CG设置绝不再发setter；不清normal/array等其他域。
	if e := k.guestPagePoolReadFinal(c.Identity, c.Limits, source.native); e != nil {
		return zero, errors.Join(ErrUnknown, e)
	}
	actual, e := g.kernel.ReadBounds(c.Identity, c.Limits)
	if e != nil {
		return actual, errors.Join(ErrUnknown, e)
	}
	if e = bootstrapMatches(actual, c.Identity, c.Limits); e != nil {
		return actual, errors.Join(ErrUnknown, e)
	}
	ref, e := g.bootstrapPreSystemLocked(ctx, s, c, false, false)
	if e != nil || !reflect.DeepEqual(ref, r.Bootstrap.PreSystem) {
		return actual, errors.Join(ErrUnknown, e, fmt.Errorf("original pre-System source changed"))
	}
	if e = actual.systemPlacementMatches(c.Limits.SystemMemoryMaxBytes); e != nil {
		return actual, errors.Join(ErrUnknown, e)
	}
	if e = g.rejectArrayPendingLocked(s, r); e != nil {
		return actual, e
	}
	if !r.Bootstrap.Applied {
		stage.FinalObserved = &actual
		r.Bootstrap.SystemPlacementObserved = true
		r.Bootstrap.Applied = true
		if e = s.save(r); e != nil {
			return actual, errors.Join(ErrUnknown, e)
		}
	}
	return actual, nil
}

// B2 v3的同锁新来源，只读取原完整阶段/当前full责任，不把旧no-huge来源cast升级。
type GuestPagePoolStageEvidence struct {
	ProtocolVersion         uint32         `json:"protocol_version"`
	Scope                   string         `json:"scope"`
	VMShrinkPermit          bool           `json:"vm_shrink_permit"`
	Identity                Identity       `json:"identity"`
	IssuerFloor             control.Uint64 `json:"issuer_floor"`
	RuntimeDocumentSHA256   string         `json:"runtime_document_sha256"`
	ResourceSourceSHA256    string         `json:"resource_source_sha256"`
	PolicySHA256            string         `json:"policy_sha256"`
	OriginalBootstrapSHA256 string         `json:"original_bootstrap_sha256"`
	EarlyZeroSHA256         string         `json:"early_zero_sha256"`
	NormalObservedSHA256    string         `json:"normal_observed_sha256"`
	FinalObservedSHA256     string         `json:"final_observed_sha256"`
	Actual                  Evidence       `json:"actual"`
}

func (g *Guard) guestPagePoolStageFreshLocked(ctx context.Context, s *lockedState, r *record) (GuestPagePoolStageEvidence, error) {
	var zero GuestPagePoolStageEvidence
	if g == nil || ctx == nil || ctx.Err() != nil || r == nil || r.Bootstrap == nil || !r.Bootstrap.Applied || r.Bootstrap.GuestPagePool == nil || r.Original != nil && !r.Applied || r.validate(r.Identity) != nil {
		return zero, ErrUnknown
	}
	k, ok := g.kernel.(guestPagePoolBootstrapKernel)
	if !ok {
		return zero, ErrUnknown
	}
	// 先核原始启动记录，再按已生效的日志目标精确比对两次实测。
	// 原始上限只约束 Held 的合法范围，不能用来代替当前持有量。
	source, e := k.guestPagePoolBootstrapOriginal(s, r.Bootstrap.Original)
	if e != nil {
		return zero, errors.Join(ErrUnknown, e)
	}
	stage := r.Bootstrap.GuestPagePool
	if e = guestPagePoolSourceMatches(source, r.Bootstrap.Original, stage); e != nil {
		return zero, errors.Join(ErrUnknown, e)
	}
	l := r.Bootstrap.Original.Limits
	if r.Held != nil {
		l = r.Held.limits()
		if e = guestPagePoolImmutableTarget(source.plan, source.source, l); e != nil {
			return zero, errors.Join(ErrUnknown, e)
		}
	}
	if e = source.current.validateExact(r.Identity, l.HugePools); e != nil {
		return zero, errors.Join(ErrUnknown, e)
	}
	if e = k.guestPagePoolReadFinal(r.Identity, l, source.native); e != nil {
		return zero, errors.Join(ErrUnknown, e)
	}
	actual, e := g.kernel.ReadBounds(r.Identity, l)
	if e != nil {
		return zero, errors.Join(ErrUnknown, e)
	}
	if e = actual.matchesLimits(r.Identity, l); e != nil {
		return zero, errors.Join(ErrUnknown, e)
	}
	if e = g.rejectArrayPendingLocked(s, r); e != nil {
		return zero, e
	}
	normalRaw, e := json.Marshal(stage.NormalObserved)
	if e != nil {
		return zero, e
	}
	finalRaw, e := json.Marshal(stage.FinalObserved)
	if e != nil {
		return zero, e
	}
	policySHA, e := stage.Policy.sha()
	if e != nil {
		return zero, e
	}
	return GuestPagePoolStageEvidence{ProtocolVersion: 1, Scope: "original-full-source-guest-pool-stage-observation-v1", Identity: r.Identity, IssuerFloor: r.Floor, RuntimeDocumentSHA256: stage.Policy.RuntimeDocumentSHA256, ResourceSourceSHA256: stage.Policy.ResourceSourceSHA256, PolicySHA256: policySHA, OriginalBootstrapSHA256: stage.OriginalBootstrapSHA256, EarlyZeroSHA256: stage.EarlyZeroSHA256, NormalObservedSHA256: physicalDigest(normalRaw), FinalObservedSHA256: physicalDigest(finalRaw), Actual: actual}, nil
}
func (g *Guard) ReadGuestPagePoolStage(ctx context.Context) (GuestPagePoolStageEvidence, error) {
	var out GuestPagePoolStageEvidence
	e := g.withRecord(ctx, func(r *record, s *lockedState) error {
		var e error
		out, e = g.guestPagePoolStageFreshLocked(ctx, s, r)
		return e
	})
	return out, e
}
