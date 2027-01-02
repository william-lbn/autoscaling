package cpureader

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math"
	"math/bits"
	"time"

	"github.com/neondatabase/autoscaling/pkg/api/runnercpu"
)

// DemandConfig 仅定义观测窗口。策略修订、可达规格及执行权限由调用方独立核实。
type DemandConfig struct {
	SampleIntervalSeconds   uint `json:"sampleIntervalSeconds"`
	MaximumSampleGapSeconds uint `json:"maximumSampleGapSeconds"`
	MaximumReadSeconds      uint `json:"maximumReadSeconds"`
	GrowWindowSeconds       uint `json:"growWindowSeconds"`
	ShrinkWindowSeconds     uint `json:"shrinkWindowSeconds"`
	CooldownSeconds         uint `json:"cooldownSeconds"`
	GrowThresholdPermille   uint `json:"growThresholdPermille"`
	ShrinkThresholdPermille uint `json:"shrinkThresholdPermille"`
}

func (c DemandConfig) Validate() error {
	// UsageBetween 的最长区间跨两次读取。先核单项上限，避免 uint 加法回绕，
	// 两次读取和一次完整采样间隔之外需留调度余量。
	if c.SampleIntervalSeconds < 1 || c.SampleIntervalSeconds > 60 ||
		c.MaximumReadSeconds < 1 || c.MaximumReadSeconds > 12 ||
		c.MaximumSampleGapSeconds > 300 ||
		c.MaximumSampleGapSeconds <= c.SampleIntervalSeconds+2*c.MaximumReadSeconds ||
		c.GrowWindowSeconds < c.SampleIntervalSeconds || c.GrowWindowSeconds > 3600 ||
		c.ShrinkWindowSeconds <= c.GrowWindowSeconds || c.ShrinkWindowSeconds > 86400 ||
		c.CooldownSeconds < c.SampleIntervalSeconds || c.CooldownSeconds > 86400 ||
		c.ShrinkThresholdPermille == 0 || c.ShrinkThresholdPermille >= c.GrowThresholdPermille ||
		c.GrowThresholdPermille > 1000 {
		return errors.New("invalid CPU demand sampling limits, windows or thresholds")
	}
	return nil
}

const (
	DemandHigh = "high"
	DemandLow  = "low"
	DemandHold = "hold"
)

// DemandSignal 仅反映整个原组（含 QEMU、控制和 I/O 线程）的压力。
// ObservationSHA256 绑定 Current 的原协议 JSON，不能替代原件或另一次 challenge。
// 长计数器及比值用十进制字符串，避免通过 JSON 读取时丢失精度。
type DemandSignal struct {
	Kind                    string `json:"kind"`
	Reason                  string `json:"reason"`
	QuotaMillicores         uint32 `json:"quotaMillicores"`
	LowerMillicores         uint64 `json:"lowerMillicores,string"`
	UpperMillicores         uint64 `json:"upperMillicores,string"`
	LowerPermille           uint64 `json:"lowerPermille,string"`
	UpperPermille           uint64 `json:"upperPermille,string"`
	WindowMillis            uint32 `json:"windowMillis"`
	CooldownRemainingMillis uint32 `json:"cooldownRemainingMillis"`
	ObservationSHA256       string `json:"observationSHA256"`
	VMGeneration            int64  `json:"vmGeneration,string"`
	ObservedBootTimeNS      uint64 `json:"observedBootTimeNS,string"`
	UsageUS                 uint64 `json:"usageUS,string"`
	ElapsedMinNS            uint64 `json:"elapsedMinNS,string"`
	ElapsedMaxNS            uint64 `json:"elapsedMaxNS,string"`
	PeriodUS                uint64 `json:"periodUS,string,omitempty"`
	Periods                 uint64 `json:"periods,string"`
	ThrottledPeriods        uint64 `json:"throttledPeriods,string"`
	ThrottledUS             uint64 `json:"throttledUS,string"`
	PressureSomeTotalUS     uint64 `json:"pressureSomeTotalUS,string"`
}

// DemandWindow 由同一 Owner 串行持有，零值可用。读取失败、换主、策略或
// 来源改变后由调用方丢弃基线，只消费前后相接的两个成功采样之间的区间。
type DemandWindow struct {
	config DemandConfig
	last   runnercpu.Observation
	clock  demandClock
	trend  demandTrend
}

// ResetBaseline discards the interrupted trend and the two-point clock.
// A quiet or unavailable source cannot spend the cooldown of this owner.
// Start again from two fresh reads, never the last good counter.
func (w *DemandWindow) ResetBaseline() {
	*w = DemandWindow{trend: demandTrend{cooldown: w.trend.cooldown}}
}

type demandClock struct {
	endNS      uint64
	widthNS    uint64
	knownWidth bool
}

// min = 本次开始 - 上次结束，max = 本次结束 - 上次开始。
// 通过相邻区间反推同一次读取的宽度，拒绝重复和重叠。
func (d *demandClock) advance(c DemandConfig, end uint64, shortest, longest time.Duration) error {
	limit := uint64(c.MaximumReadSeconds) * uint64(time.Second)
	if shortest < time.Duration(c.SampleIntervalSeconds)*time.Second || longest < shortest ||
		longest > time.Duration(c.MaximumSampleGapSeconds)*time.Second ||
		uint64(longest-shortest) > 2*limit || end <= uint64(longest) || end <= d.endNS {
		return errors.New("invalid CPU demand observation interval")
	}
	if d.endNS != 0 {
		elapsed := end - d.endNS
		if elapsed < uint64(shortest) || elapsed > uint64(longest) ||
			elapsed-uint64(shortest) > limit || uint64(longest)-elapsed > limit ||
			d.knownWidth && d.widthNS != uint64(longest)-elapsed {
			return errors.New("CPU demand observation intervals are not consecutive")
		}
		d.widthNS, d.knownWidth = elapsed-uint64(shortest), true
	}
	d.endNS = end
	return nil
}

// 用 128 位中间乘积保留越过 1000‰ 的短时用量。先核除数和商，避免
// Div64 在异常原始计数器下崩溃，向上取整时再核进位。
func demandRatio(value, scale, divisor uint64, upper bool) (uint64, error) {
	hi, lo := bits.Mul64(value, scale)
	if divisor <= hi {
		return 0, errors.New("CPU demand ratio out of range")
	}
	q, r := bits.Div64(hi, lo, divisor)
	if upper && r != 0 {
		if q == math.MaxUint64 {
			return 0, errors.New("CPU demand ceiling out of range")
		}
		q++
	}
	return q, nil
}

func demandBounds(usageUS, minNS, maxNS uint64, quota uint32) (DemandSignal, error) {
	if minNS == 0 || minNS > maxNS || quota == 0 || maxNS > math.MaxUint64/uint64(quota) {
		return DemandSignal{}, errors.New("missing or excessive original CPU interval or quota")
	}
	s := DemandSignal{QuotaMillicores: quota, UsageUS: usageUS, ElapsedMinNS: minNS, ElapsedMaxNS: maxNS}
	// CPU 时间单位微秒，区间为纳秒。千分比直接用实测配额计算，避免二次取整。
	var err error
	if s.LowerMillicores, err = demandRatio(usageUS, 1_000_000, maxNS, false); err != nil {
		return DemandSignal{}, err
	}
	if s.UpperMillicores, err = demandRatio(usageUS, 1_000_000, minNS, true); err != nil {
		return DemandSignal{}, err
	}
	if s.LowerPermille, err = demandRatio(usageUS, 1_000_000_000, maxNS*uint64(quota), false); err != nil {
		return DemandSignal{}, err
	}
	if s.UpperPermille, err = demandRatio(usageUS, 1_000_000_000, minNS*uint64(quota), true); err != nil {
		return DemandSignal{}, err
	}
	return s, nil
}

// shrinkEstimate charges each CPU PSI "some" microsecond as if every online
// vCPU needed another microsecond. This is a conservative policy cost, not
// measured usage or an estimate of the number of tasks in the run queue.
// For a completed observation the protocol checks online == ceil(quota/1000).
// Preserve the raw telemetry and high-load path. Never spend a throttled,
// contradictory, or unbounded interval as evidence of spare capacity.
func (s DemandSignal) shrinkEstimate() (uint64, uint64, bool) {
	if s.ThrottledPeriods != 0 || s.ThrottledUS != 0 {
		return 0, 0, false
	}
	if s.PressureSomeTotalUS == 0 {
		return s.UpperMillicores, s.UpperPermille, true
	}
	if s.UsageUS == 0 || s.Periods == 0 || s.QuotaMillicores == 0 ||
		s.PressureSomeTotalUS > s.ElapsedMinNS/uint64(time.Microsecond) {
		return 0, 0, false
	}
	online := (uint64(s.QuotaMillicores) + 999) / 1000
	if s.PressureSomeTotalUS > (math.MaxUint64-s.UsageUS)/online {
		return 0, 0, false
	}
	cost := s.UsageUS + s.PressureSomeTotalUS*online
	estimated, err := demandBounds(cost, s.ElapsedMinNS, s.ElapsedMaxNS, s.QuotaMillicores)
	if err != nil {
		return 0, 0, false
	}
	return max(s.UpperMillicores, estimated.UpperMillicores), max(s.UpperPermille, estimated.UpperPermille), true
}

// A held interval cannot trigger a downshift or add any low-load time.
// It keeps the peak charged to the original Owner window. The caller must
// retain that window's start even if two sample durations round to the same ms.
func (s DemandSignal) HoldsLowWindow() bool {
	return s.Kind == DemandHold && s.Reason == "throttled_hold" && s.WindowMillis > 0
}

// Price the entire affected bandwidth periods, reported wait and PSI against
// every online vCPU, on top of all observed runtime. These counters can overlap:
// this is a conservative admission cost, never a correction to measured CPU.
func (s DemandSignal) interruptedCost() (uint64, uint64, bool) {
	span := s.ElapsedMinNS / uint64(time.Microsecond)
	if s.PeriodUS == 0 || s.ThrottledPeriods == 0 || s.ThrottledPeriods >= s.Periods ||
		s.ThrottledUS == 0 || s.PressureSomeTotalUS == 0 || s.UsageUS == 0 || s.QuotaMillicores == 0 ||
		s.ThrottledPeriods > span/s.PeriodUS {
		return 0, 0, false
	}
	blocked := s.PeriodUS * s.ThrottledPeriods
	if s.ThrottledUS > span-blocked || s.PressureSomeTotalUS > span-blocked-s.ThrottledUS {
		return 0, 0, false
	}
	charged := blocked + s.ThrottledUS + s.PressureSomeTotalUS
	online := (uint64(s.QuotaMillicores) + 999) / 1000
	if charged > (math.MaxUint64-s.UsageUS)/online {
		return 0, 0, false
	}
	v, err := demandBounds(s.UsageUS+charged*online, s.ElapsedMinNS, s.ElapsedMaxNS, s.QuotaMillicores)
	if err != nil {
		return 0, 0, false
	}
	return max(s.UpperMillicores, v.UpperMillicores), max(s.UpperPermille, v.UpperPermille), true
}

// boundedLow prices a mixed interval without guessing which tasks were
// throttled. Discard every affected bandwidth period, both partial edges
// and all reported waits. Charge *all* runtime and all waits on every
// online CPU to the smaller denominator. This is a lower bound on usable
// duration, not a contiguous trace of the individual bandwidth periods.
// The Owner also checks the cost of the full burst against the next quota.
func (s DemandSignal) boundedLow() (credit time.Duration, peak, upper uint64, ok bool) {
	full, _, valid := s.interruptedCost()
	if !valid || s.ElapsedMaxNS > math.MaxInt64 ||
		s.Periods > s.ElapsedMaxNS/uint64(time.Microsecond)/s.PeriodUS+1 {
		return 0, 0, 0, false
	}
	// interruptedCost proved the two sums, products and conversions fit.
	wait := s.ThrottledUS + s.PressureSomeTotalUS
	free := s.ElapsedMinNS/uint64(time.Microsecond) - s.ThrottledPeriods*s.PeriodUS - wait
	if s.PeriodUS > free/2 {
		return 0, 0, 0, false
	}
	usable := (free - 2*s.PeriodUS) * uint64(time.Microsecond)
	online := (uint64(s.QuotaMillicores) + 999) / 1000
	v, err := demandBounds(s.UsageUS+wait*online, usable, s.ElapsedMaxNS, s.QuotaMillicores)
	if err != nil {
		return 0, 0, 0, false
	}
	return time.Duration(usable), max(full, v.UpperMillicores), max(s.UpperPermille, v.UpperPermille), true
}

// StartsWindow uses credited time, not wall time. Each accepted interval
// contributes at least one sample, so rounding to milliseconds is unambiguous.
func (s DemandSignal) StartsWindow() bool {
	if s.WindowMillis == 0 || s.HoldsLowWindow() {
		return false
	}
	credit := time.Duration(s.ElapsedMinNS)
	if s.ThrottledPeriods > 0 && (s.Kind == DemandLow || s.Reason == DemandLow+"_window") {
		var ok bool
		if credit, _, _, ok = s.boundedLow(); !ok {
			return false
		}
	}
	return s.WindowMillis == uint32(credit/time.Millisecond)
}

// WindowCostMillicores keeps the same pressure allowance through the Owner's
// adjacent-step check, even if the final sample of the window is completely idle.
func (s DemandSignal) WindowCostMillicores() uint64 {
	if s.Kind == DemandHigh || s.WindowMillis == 0 {
		return s.UpperMillicores
	}
	if s.HoldsLowWindow() {
		cost, _, ok := s.interruptedCost()
		if !ok {
			return math.MaxUint64
		}
		return cost
	}
	if s.ThrottledPeriods != 0 && (s.Kind == DemandLow || s.Reason == DemandLow+"_window") {
		if _, peak, _, ok := s.boundedLow(); ok {
			return peak
		}
		return math.MaxUint64
	}
	cost, _, ok := s.shrinkEstimate()
	if !ok {
		if s.Kind != DemandLow {
			return s.UpperMillicores
		}
		return math.MaxUint64
	}
	return cost
}

type demandTrend struct {
	direction string
	duration  time.Duration
	cooldown  time.Duration
	held      time.Duration
}

func (t *demandTrend) clear() { t.direction, t.duration, t.held = "", 0, 0 }

func (t *demandTrend) record(c DemandConfig, s *DemandSignal) {
	s.Kind = DemandHold
	elapsed := time.Duration(s.ElapsedMinNS)
	// 冷却只针对已发出的压力信号。双向抑制，跨越冷却边界的区间不计入下一窗口。
	if t.cooldown > 0 {
		t.cooldown = max(0, t.cooldown-elapsed)
		s.Reason = "cooldown"
		s.CooldownRemainingMillis = uint32((t.cooldown + time.Millisecond - 1) / time.Millisecond)
		return
	}
	direction, threshold := DemandHigh, c.GrowWindowSeconds
	switch {
	case s.LowerPermille >= uint64(c.GrowThresholdPermille):
	// 用量下界已满足条件。单凭节流或 PSI 不能判断高需求。
	case s.ThrottledPeriods != 0 || s.ThrottledUS != 0:
		// Sampling cadence must not decide how many short bursts a low
		// window tolerates. Charge the entire uncertain span, including
		// both reads. Keep at least a growth window of margin and never
		// retain more uncertainty than proven low time or one sample gap.
		margin := time.Duration(c.ShrinkWindowSeconds) - time.Duration(c.GrowWindowSeconds)
		// A short sample still has to use the old hold-only path. For
		// longer reads only the residual time may advance the trend.
		// Charge clock uncertainty too. No prior window can pay for
		// a change of direction or outlive the total interruption cap.
		limit := min(margin, time.Duration(c.MaximumSampleGapSeconds)) * time.Second
		if credit, _, upper, ok := s.boundedLow(); ok && credit >= time.Duration(c.SampleIntervalSeconds)*time.Second &&
			upper <= uint64(c.ShrinkThresholdPermille) {
			lost := time.Duration(s.ElapsedMaxNS) - credit
			if t.direction != DemandLow {
				t.clear()
			}
			if lost <= credit && lost <= limit-t.held {
				direction, threshold = DemandLow, c.ShrinkWindowSeconds
				t.direction = direction
				t.held += lost
				elapsed = credit
				break
			}
		}
		budget := min(t.duration, margin*time.Second, time.Duration(c.MaximumSampleGapSeconds)*time.Second)
		if t.direction == DemandLow && elapsed > 0 && s.ElapsedMaxNS >= s.ElapsedMinNS &&
			t.held < budget && s.ElapsedMaxNS <= uint64(budget-t.held) {
			if _, upper, ok := s.interruptedCost(); ok && upper <= uint64(c.ShrinkThresholdPermille) {
				t.held += time.Duration(s.ElapsedMaxNS)
				s.WindowMillis = uint32(t.duration / time.Millisecond)
				s.Reason = "throttled_hold"
				return
			}
		}
		t.clear()
		s.Reason = "throttled"
		return
	default:
		_, upper, ok := s.shrinkEstimate()
		if !ok || upper > uint64(c.ShrinkThresholdPermille) {
			t.clear()
			s.Reason = "no_confirmed_threshold"
			if s.PressureSomeTotalUS != 0 {
				s.Reason = "pressure"
			}
			return
		}
		direction, threshold = DemandLow, c.ShrinkWindowSeconds
	}
	if direction != t.direction {
		t.direction, t.duration, t.held = direction, 0, 0
	}
	// 上一连续时长必小于一天，单次最多新增 300 秒。
	t.duration += elapsed
	s.WindowMillis = uint32(t.duration / time.Millisecond)
	s.Reason = direction + "_window"
	if t.duration >= time.Duration(threshold)*time.Second {
		s.Kind, s.Reason = direction, direction+"_sustained"
		t.clear()
		t.cooldown = time.Duration(c.CooldownSeconds) * time.Second
		s.CooldownRemainingMillis = uint32(t.cooldown / time.Millisecond)
	}
}

func demandCountersMatch(before, after, delta runnercpu.Statistics) bool {
	return after.Periods >= delta.Periods && after.Periods-delta.Periods == before.Periods &&
		after.ThrottledPeriods >= delta.ThrottledPeriods && after.ThrottledPeriods-delta.ThrottledPeriods == before.ThrottledPeriods &&
		after.ThrottledUS >= delta.ThrottledUS && after.ThrottledUS-delta.ThrottledUS == before.ThrottledUS &&
		after.PressureSomeTotalUS >= delta.PressureSomeTotalUS && after.PressureSomeTotalUS-delta.PressureSomeTotalUS == before.PressureSomeTotalUS
}

// Evaluate 要求原 UsageBetween 结果，调用方还须检查当前 Owner、选择和实例。
// 出错没有可用读数，清掉趋势，保留已消费水位和信号冷却。
func (w *DemandWindow) Evaluate(c DemandConfig, interval UsageInterval) (DemandSignal, error) {
	if w == nil {
		return DemandSignal{}, errors.New("missing CPU demand window")
	}
	s, err := w.evaluate(c, interval)
	if err != nil {
		w.trend.clear()
	}
	return s, err
}

func (w *DemandWindow) evaluate(c DemandConfig, interval UsageInterval) (DemandSignal, error) {
	if err := c.Validate(); err != nil {
		return DemandSignal{}, err
	}
	o, delta := interval.Current, interval.Statistics
	if o.Pending || o.Generation <= 0 || o.ObservationNonce == "" || o.Validate() != nil {
		return DemandSignal{}, errors.New("unconfirmed original CPU observation")
	}
	if w.clock.endNS != 0 && (w.config != c || usageSource(w.last) != usageSource(o) ||
		w.last.ObservationNonce == o.ObservationNonce || w.last.NodeCommitment.LedgerSequence > o.NodeCommitment.LedgerSequence ||
		!demandCountersMatch(w.last.Statistics, o.Statistics, delta)) {
		return DemandSignal{}, errors.New("original CPU demand source, counters or policy changed")
	}
	clock := w.clock
	if err := clock.advance(c, o.ObservedBootTimeNS, interval.ElapsedMin, interval.ElapsedMax); err != nil {
		return DemandSignal{}, err
	}
	quota, err := o.Millicores()
	if err != nil {
		return DemandSignal{}, err
	}
	s, err := demandBounds(interval.UsageUS, uint64(interval.ElapsedMin), uint64(interval.ElapsedMax), quota)
	if err != nil {
		return DemandSignal{}, err
	}
	raw, err := json.Marshal(o)
	if err != nil {
		return DemandSignal{}, err
	}
	digest := sha256.Sum256(raw)
	s.ObservationSHA256 = hex.EncodeToString(digest[:])
	s.VMGeneration, s.ObservedBootTimeNS = o.Generation, o.ObservedBootTimeNS
	s.Periods, s.ThrottledPeriods = delta.Periods, delta.ThrottledPeriods
	if s.ThrottledPeriods != 0 {
		s.PeriodUS = o.PeriodUS
	}
	s.ThrottledUS, s.PressureSomeTotalUS = delta.ThrottledUS, delta.PressureSomeTotalUS
	w.config, w.last, w.clock = c, o, clock
	w.trend.record(c, &s)
	return s, nil
}
