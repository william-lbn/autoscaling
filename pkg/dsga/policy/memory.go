// Package policy只产生伸缩建议，不签发预算、排空或VM执行许可。
// 指标是策略估计；真正执行仍由唯一owner的原WAL和各领域认证决定。
package policy

import (
	"fmt"
	"slices"
	"time"

	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
)

// Target必须来自可信配置的明确规格，不能由VM普通注解、自报WSS或比例外推。
// 相邻规格的VM与Buffer均不减少，至少一项增加，允许同VM只调整Buffer。
type Target struct {
	VMMemoryBytes control.Uint64 `json:"vmMemoryBytes"`
	Buffers       uint32         `json:"buffers"`
}

// Config不提供推测的生产阈值。所有时间有界，缩容窗口长于扩容窗口，且跨
// 采样间断/实例或容量变化重新累计；nil配置保留默认关闭。阈值为千分比整数，
// 避免浮点NaN/Inf、舍入及乘法溢出影响边界。Linux验收须校准实际阈值与规格。
type Config struct {
	// 产品软边界只筛选既有认证规格；保留范围外的当前规格用于真实采样与安全收敛。
	// 两者为零保持历史完整目录；min=max 表示固定目标，仍须走原伸缩安全链。
	MinimumVMMemoryBytes control.Uint64 `json:"minimumVMMemoryBytes,omitempty"`
	MaximumVMMemoryBytes control.Uint64 `json:"maximumVMMemoryBytes,omitempty"`

	Targets                    []Target `json:"targets"`
	SampleIntervalSeconds      uint     `json:"sampleIntervalSeconds"`
	MaximumSampleGapSeconds    uint     `json:"maximumSampleGapSeconds"`
	GrowWindowSeconds          uint     `json:"growWindowSeconds"`
	ShrinkWindowSeconds        uint     `json:"shrinkWindowSeconds"`
	CooldownSeconds            uint     `json:"cooldownSeconds"`
	RequestDeadlineSeconds     uint     `json:"requestDeadlineSeconds"`
	ShrinkThresholdPermille    uint16   `json:"shrinkThresholdPermille"`
	GrowThresholdPermille      uint16   `json:"growThresholdPermille"`
	EmergencyThresholdPermille uint16   `json:"emergencyThresholdPermille"`
}

func (c Config) Validate() error {
	// A fixed endpoint has one original capacity and both explicit bounds.
	// Missing bounds on a singleton cannot describe an elastic policy.
	if len(c.Targets) == 1 && (c.MinimumVMMemoryBytes != c.Targets[0].VMMemoryBytes || c.MaximumVMMemoryBytes != c.Targets[0].VMMemoryBytes) {
		return fmt.Errorf("single memory target requires exact fixed bounds")
	}
	if len(c.Targets) == 0 || len(c.Targets) > 32 || c.SampleIntervalSeconds == 0 || c.SampleIntervalSeconds > 60 || c.MaximumSampleGapSeconds < c.SampleIntervalSeconds || c.MaximumSampleGapSeconds > 300 || c.GrowWindowSeconds < c.SampleIntervalSeconds || c.GrowWindowSeconds > 3600 || c.ShrinkWindowSeconds <= c.GrowWindowSeconds || c.ShrinkWindowSeconds > 86400 || c.CooldownSeconds < c.SampleIntervalSeconds || c.CooldownSeconds > 86400 || c.RequestDeadlineSeconds < 60 || c.RequestDeadlineSeconds > 3600 || c.ShrinkThresholdPermille == 0 || c.ShrinkThresholdPermille >= c.GrowThresholdPermille || c.GrowThresholdPermille >= c.EmergencyThresholdPermille || c.EmergencyThresholdPermille > 1000 {
		return fmt.Errorf("invalid explicit memory policy windows or thresholds")
	}
	for i, t := range c.Targets {
		if t.VMMemoryBytes == 0 || t.VMMemoryBytes > 1<<63-1 || t.Buffers < 16 || t.Buffers > uint32((1<<31-1)/2) {
			return fmt.Errorf("invalid exact memory policy target")
		}
		if i > 0 {
			p := c.Targets[i-1]
			if t.VMMemoryBytes < p.VMMemoryBytes || t.Buffers < p.Buffers || t == p {
				return fmt.Errorf("memory policy targets must increase without reversing a dimension")
			}
		}
	}
	if c.MinimumVMMemoryBytes != 0 || c.MaximumVMMemoryBytes != 0 {
		if c.MinimumVMMemoryBytes == 0 || c.MaximumVMMemoryBytes < c.MinimumVMMemoryBytes || c.MinimumVMMemoryBytes < c.Targets[0].VMMemoryBytes || c.MaximumVMMemoryBytes > c.Targets[len(c.Targets)-1].VMMemoryBytes {
			return fmt.Errorf("memory policy range exceeds the original target catalog")
		}
		eligible := false
		for _, target := range c.Targets {
			eligible = eligible || c.Allows(target)
		}
		if !eligible {
			return fmt.Errorf("memory policy range has no exact target")
		}
	}
	return nil
}

func (c Config) Allows(target Target) bool {
	return c.MinimumVMMemoryBytes == 0 && c.MaximumVMMemoryBytes == 0 || target.VMMemoryBytes >= c.MinimumVMMemoryBytes && target.VMMemoryBytes <= c.MaximumVMMemoryBytes
}

// Sample由正式只读生产者提供，At为采样开始时间，调用者另给完成时刻。
// Eligible是当前原资格/能力支持的确切目标，不是VM许可；例如安全降normal
// 尚未实现时不得推荐它制造永久Pending。未来补齐能力后同一目标才可启用。
// 客户端计数来自同一次原生 WorkState。新 PG 硬预算与 Guest 在线降限均已协商时，
// 可在低负载窗口内为普通空闲连接提出目标；原执行链独立核验每次真实释放与降限。
type Sample struct {
	At                   time.Time        `json:"at"`
	Instance             control.Instance `json:"instance"`
	CapacityGeneration   control.Uint64   `json:"capacity_generation"`
	Current              Target           `json:"current"`
	NormalCurrent        control.Uint64   `json:"normal_current_bytes"`
	NormalMax            control.Uint64   `json:"normal_max_bytes"`
	ClientProcesses      uint32           `json:"client_processes"`
	IdleClients          uint32           `json:"idle_clients"`
	RetainedTransactions uint32           `json:"retained_transactions"`
	SupportsOnlineShrink bool             `json:"supports_online_shrink"`
	AdmissionOpen        bool             `json:"admission_open"`
	Eligible             []bool           `json:"eligible"`
}

// Engine只由同一owner串行循环持有，不另开goroutine或锁跨网络。重建策略
// 不丢任何原操作：所有已接受/未知请求由外层原WAL及SDK负责恢复。策略窗口
// 是可丢的性能状态，重建必须重新等待缩容窗口，紧急增长仍可优先选择。
type Engine struct {
	config      Config
	last        *Sample
	since       time.Time
	kind        control.Kind
	accepted    time.Time
	lastAt      time.Time
	observation EvaluationObservation
}

// EvaluationObservation只复制本次真实Evaluate使用的窗口，不是执行许可。
// 不接受外部setter，不镜像另一套计时器；Owner必须在Evaluate返回后立即读取。
type EvaluationObservation struct {
	SampleAt        time.Time    `json:"sample_at"`
	EvaluatedAt     time.Time    `json:"evaluated_at"`
	WindowStartedAt time.Time    `json:"window_started_at"`
	LastAcceptedAt  time.Time    `json:"last_accepted_at"`
	WindowSeconds   uint         `json:"window_seconds"`
	CooldownSeconds uint         `json:"cooldown_seconds"`
	Kind            control.Kind `json:"kind"`
	Reason          string       `json:"reason"`
	Selected        bool         `json:"selected"`
	Emergency       bool         `json:"emergency"`
	Valid           bool         `json:"valid"`
}

func (e *Engine) Observation() EvaluationObservation { return e.observation }

func New(c Config) (*Engine, error) {
	if err := c.Validate(); err != nil {
		return nil, err
	}
	c.Targets = append([]Target(nil), c.Targets...)
	return &Engine{config: c, last: nil, since: time.Time{}, kind: "", accepted: time.Time{}, lastAt: time.Time{}}, nil
}

// Reset只清可丢窗口，保留采样时间水位和已接受的冷却事实；坏样本之后
// 重送同一紧急样本也不能再次触发。新Engine才从空水位开始。
func (e *Engine) Reset() { e.last, e.since, e.kind = nil, time.Time{}, "" }

func (e *Engine) Accepted(now time.Time) { e.Reset(); e.accepted = now }

// threshold的两个乘积均不超过原分母与1e6；不用current*1000，MaxInt64
// 字节上限附近也不会回绕。grow取ceil、shrink取floor，边界保持保守。
func threshold(total control.Uint64, permille uint16, ceil bool) control.Uint64 {
	q, r := uint64(total)/1000, uint64(total)%1000*uint64(permille)
	if ceil {
		r += 999
	}
	return control.Uint64(q*uint64(permille) + r/1000)
}

func (e *Engine) Evaluate(now time.Time, s Sample) (target Target, selected bool, err error) {
	// 仅记录实际分支和实际状态；不改变原返回值、阈值、窗口或Accepted语义。
	e.observation = EvaluationObservation{SampleAt: s.At, EvaluatedAt: now, CooldownSeconds: e.config.CooldownSeconds, Reason: "invalid_sample"}
	defer func() {
		e.observation.WindowStartedAt, e.observation.LastAcceptedAt = e.since, e.accepted
		e.observation.Kind, e.observation.Selected, e.observation.Valid = e.kind, selected, err == nil
	}()
	var none Target
	index := -1
	for i, t := range e.config.Targets {
		if t == s.Current {
			index = i
		}
	}
	if now.IsZero() || s.At.IsZero() || s.At.After(now) || now.Sub(s.At) > time.Duration(e.config.MaximumSampleGapSeconds)*time.Second || s.Instance.Validate() != nil || s.CapacityGeneration == 0 || s.NormalMax == 0 || s.NormalCurrent > s.NormalMax || s.IdleClients > s.ClientProcesses || s.RetainedTransactions > s.ClientProcesses || index < 0 || len(s.Eligible) != len(e.config.Targets) || !s.Eligible[index] {
		e.Reset()
		return none, false, fmt.Errorf("memory policy sample lacks fresh exact current facts")
	}
	// 同一采样不能重复累计窗口，也不能用时钟倒退绕过冷却期。拒绝
	// 后重新建立窗口；紧急增长只对真正的新鲜采样开放。
	if !e.lastAt.IsZero() && !s.At.After(e.lastAt) || !e.accepted.IsZero() && now.Before(e.accepted) {
		e.Reset()
		return none, false, fmt.Errorf("memory policy sample or acceptance clock did not advance")
	}
	e.lastAt = s.At
	if !s.AdmissionOpen {
		e.observation.Reason = "admission_closed"
		e.Reset()
		return none, false, nil
	}
	continuous := e.last != nil && s.At.After(e.last.At) && s.At.Sub(e.last.At) <= time.Duration(e.config.MaximumSampleGapSeconds)*time.Second && e.last.Instance == s.Instance && e.last.CapacityGeneration == s.CapacityGeneration && e.last.Current == s.Current && e.last.NormalMax == s.NormalMax && e.last.SupportsOnlineShrink == s.SupportsOnlineShrink && slices.Equal(e.last.Eligible, s.Eligible)
	if !continuous {
		e.Reset()
	}
	// 老 boot 沿用零连接条件。新 boot 也只有全部普通连接空闲且无保留事务
	// 才累计低负载时间；连接刚建立、读取输入或执行语句期间均须重新累计。
	workIdle := s.ClientProcesses == 0 || s.SupportsOnlineShrink &&
		s.ClientProcesses == s.IdleClients && s.RetainedTransactions == 0
	kind := control.Kind("")
	emergency := s.NormalCurrent >= threshold(s.NormalMax, e.config.EmergencyThresholdPermille, true)
	e.observation.Emergency = emergency
	e.observation.Reason = "no_trigger"
	if (e.config.MinimumVMMemoryBytes > 0 && s.Current.VMMemoryBytes < e.config.MinimumVMMemoryBytes) || s.NormalCurrent >= threshold(s.NormalMax, e.config.GrowThresholdPermille, true) {
		kind = control.Grow
		e.observation.Reason = "high_normal_window"
		if emergency {
			e.observation.Reason = "emergency_normal"
		}
		if e.config.MinimumVMMemoryBytes > 0 && s.Current.VMMemoryBytes < e.config.MinimumVMMemoryBytes {
			e.observation.Reason = "below_minimum_window"
		}
	} else if workIdle && s.NormalCurrent <= threshold(s.NormalMax, e.config.ShrinkThresholdPermille, false) {
		kind = control.Shrink
		e.observation.Reason = "low_normal_idle_window"
	}
	if kind != e.kind || e.since.IsZero() {
		e.since = s.At
	}
	e.kind = kind
	copySample := s
	copySample.Eligible = append([]bool(nil), s.Eligible...)
	e.last = &copySample
	if kind == "" {
		return none, false, nil
	}
	window := time.Duration(e.config.GrowWindowSeconds) * time.Second
	e.observation.WindowSeconds = e.config.GrowWindowSeconds
	if kind == control.Shrink {
		window = time.Duration(e.config.ShrinkWindowSeconds) * time.Second
		e.observation.WindowSeconds = e.config.ShrinkWindowSeconds
	}
	if !emergency && (s.At.Sub(e.since) < window || !e.accepted.IsZero() && now.Sub(e.accepted) < time.Duration(e.config.CooldownSeconds)*time.Second) {
		return none, false, nil
	}
	delta := 1
	if kind == control.Shrink {
		delta = -1
	}
	for next := index + delta; next >= 0 && next < len(e.config.Targets); next += delta {
		if s.Eligible[next] && e.config.Allows(e.config.Targets[next]) {
			return e.config.Targets[next], true, nil
		}
	}
	return none, false, nil
}
