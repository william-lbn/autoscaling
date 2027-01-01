package owner

import (
	"container/list"
	"context"
	"errors"
	"math"
	"sync"
	"time"

	"golang.org/x/time/rate"
	"k8s.io/client-go/util/flowcontrol"

	"github.com/neondatabase/autoscaling/pkg/dsga/cpureader"
)

// CPUSamplingBudgetConfig 只约束本进程额外发起的 CPU 观测。每个租户、
// 每次换主或每个 Runner 都不得另行分配。没有隐含的站点配额。
type CPUSamplingBudgetConfig struct {
	BusinessReserveTokens   uint `json:"businessReserveTokens"`
	MaxConcurrent           uint `json:"maxConcurrent"`
	MinStartIntervalSeconds uint `json:"minStartIntervalSeconds"`
}

func (c CPUSamplingBudgetConfig) Validate(d cpureader.DemandConfig) error {
	// 采样间隔内至少允许一次启动。并发上限不得大于单个读取期限内
	// 整个进程能启动的次数。先核时间范围，再作减法和除法。
	if d.Validate() != nil || c.BusinessReserveTokens == 0 || c.BusinessReserveTokens > math.MaxInt32 ||
		c.MinStartIntervalSeconds == 0 ||
		c.MinStartIntervalSeconds > d.SampleIntervalSeconds || c.MaxConcurrent == 0 ||
		c.MaxConcurrent > 1+(d.MaximumReadSeconds-1)/c.MinStartIntervalSeconds {
		return errors.New("invalid process CPU sampling budget for the configured read and sampling intervals")
	}
	return nil
}

// CPUSamplingBudget is the business client's single token bucket. It uses the
// same limiter and methods as client-go. No second bucket or election credit
// is available to sampling. The API gate is independent of local scheduling.
type CPUSamplingBudget struct {
	work      *rate.Limiter
	gate      sync.RWMutex
	demand    cpureader.DemandConfig
	config    CPUSamplingBudgetConfig
	mu        sync.Mutex
	inUse     uint
	nextStart time.Time
	order     sync.Mutex
	waiting   list.List
}

var _ flowcontrol.RateLimiter = (*CPUSamplingBudget)(nil)

// NewCPUSamplingBudget runs once before the work clients are constructed.
// A flowcontrol.RateLimiter already in use cannot reveal its remaining balance
// and must never be replaced or topped up by a monitor.
func NewCPUSamplingBudget(qps float32, burst int, d cpureader.DemandConfig, c CPUSamplingBudgetConfig) (*CPUSamplingBudget, error) {
	if err := c.Validate(d); err != nil {
		return nil, err
	}
	if !(qps > 0) || math.IsInf(float64(qps), 0) || burst <= 0 || c.BusinessReserveTokens >= uint(burst) {
		return nil, errors.New("CPU sampling requires a positive bounded work rate and a reserve below the business burst")
	}
	return &CPUSamplingBudget{work: rate.NewLimiter(rate.Limit(qps), burst), demand: d, config: c}, nil
}

func (b *CPUSamplingBudget) Matches(d cpureader.DemandConfig, c CPUSamplingBudgetConfig) bool {
	return b != nil && b.work != nil && b.config == c && b.demand == d
}

type cpuSamplingKey struct{}

type cpuSamplingPermit struct {
	budget   *CPUSamplingBudget
	lifetime context.Context
}

var errCPUSamplingBusy = errors.New("no immediately available business surplus for optional CPU sampling")

// Business calls remain concurrent, including their original cancellation and
// reservation behaviour. A pending business waiter excludes all sampling.
func (b *CPUSamplingBudget) Accept() {
	b.gate.RLock()
	defer b.gate.RUnlock()
	now := time.Now()
	time.Sleep(b.work.ReserveN(now, 1).DelayFrom(now))
}

func (b *CPUSamplingBudget) TryAccept() bool {
	b.gate.RLock()
	defer b.gate.RUnlock()
	return b.work.Allow()
}

func (b *CPUSamplingBudget) QPS() float32 { return float32(b.work.Limit()) }
func (b *CPUSamplingBudget) Stop()        {} // client-go tokenBucketPassiveRateLimiter.Stop is a no-op.

func (b *CPUSamplingBudget) Wait(ctx context.Context) error {
	permit, optional := ctx.Value(cpuSamplingKey{}).(cpuSamplingPermit)
	if !optional {
		b.gate.RLock()
		defer b.gate.RUnlock()
		return b.work.Wait(ctx)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if permit.budget != b || permit.lifetime == nil {
		return errCPUSamplingBusy
	}
	if async, _ := ctx.Value(cpuSurplusReadKey{}).(bool); async {
		return b.awaitSurplus(ctx, permit)
	}
	// The serial Owner and the application of a change must never wait here.
	_, err := b.debitSurplus(ctx, permit)
	return err
}

// Only the goroutine collecting read-only evidence uses this child context.
// The parent permit, in particular the one retained for a possible action,
// remains fail-fast. A marker alone cannot create or extend a permit.
type cpuSurplusReadKey struct{}
type cpuActionReadKey struct{}

// A potential action re-reads Lease/VM/Lease and both approval objects,
// then submits one conditional patch. Only the optional collector paces its
// GETs for this cost. No tokens are held, debited in advance or promised.
const (
	cpuOwnerFenceReads = 3
	cpuApprovalReads   = 2
	cpuActionCost      = cpuOwnerFenceReads + cpuApprovalReads + 1
)

func cpuActionRead(ctx context.Context) context.Context {
	return context.WithValue(cpuSurplusRead(ctx), cpuActionReadKey{}, true)
}

func (b *CPUSamplingBudget) readFloor(ctx context.Context) int {
	reserve := int(b.config.BusinessReserveTokens)
	if action, _ := ctx.Value(cpuActionReadKey{}).(bool); !action {
		return reserve
	}
	// Even the smallest valid bucket must be able to issue a single GET.
	// The serial owner must still acquire each token independently.
	return reserve + min(cpuActionCost, b.work.Burst()-reserve-1)
}

func cpuSurplusRead(ctx context.Context) context.Context {
	return context.WithValue(ctx, cpuSurplusReadKey{}, true)
}

// debitSurplus makes one decision at the instant of the debit. A positive
// delay is a hint, not a reservation. Never hold the gate across a timer,
// an HTTP request or a business wait.
func (b *CPUSamplingBudget) debitSurplus(ctx context.Context, permit cpuSamplingPermit) (time.Duration, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	if err := permit.lifetime.Err(); err != nil {
		return 0, err
	}
	if !b.gate.TryLock() {
		return b.replenishDelay(1), errCPUSamplingBusy
	}
	defer b.gate.Unlock()
	now := time.Now()
	need := float64(b.readFloor(ctx)) + 1 - b.work.TokensAt(now)
	if need > 0 {
		return b.replenishDelay(need), errCPUSamplingBusy
	}
	if !b.work.AllowN(now, 1) {
		return 0, errCPUSamplingBusy
	}
	return 0, nil
}

// Wait only before issuing this GET. Business traffic can use all newly
// available tokens first, so re-evaluate against the live balance. There
// is no second bucket, request retry, extra goroutine or new deadline.
func (b *CPUSamplingBudget) awaitSurplus(ctx context.Context, permit cpuSamplingPermit) error {
	end, ok := ctx.Deadline()
	expires, bounded := permit.lifetime.Deadline()
	if !ok || !bounded {
		return errCPUSamplingBusy
	}
	if expires.Before(end) {
		end = expires
	}
	var timer *time.Timer
	for {
		if !time.Now().Before(end) {
			return context.DeadlineExceeded
		}
		delay, err := b.debitSurplus(ctx, permit)
		if err != errCPUSamplingBusy || delay <= 0 || delay >= time.Until(end) {
			return err
		}
		if timer == nil {
			timer = time.NewTimer(delay)
			defer timer.Stop()
		} else {
			timer.Reset(delay)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-permit.lifetime.Done():
			return permit.lifetime.Err()
		case <-timer.C:
		}
	}
}

// A turn records only a place in line. There is no queued operation, network
// request, owner reference or background goroutine. Each PG loop has one turn.
type cpuSamplingTurn struct {
	element *list.Element
	done    <-chan struct{}
	expires time.Time
}

func closedSamplingTurn(done <-chan struct{}) bool {
	select {
	case <-done:
		return true
	default:
		return false
	}
}

func (b *CPUSamplingBudget) removeLocked(t *cpuSamplingTurn) {
	if t != nil && t.element != nil {
		b.waiting.Remove(t.element)
		*t = cpuSamplingTurn{}
	}
}

// Called even on invalidation before the next owner tick or on lost leadership.
func (b *CPUSamplingBudget) withdraw(t *cpuSamplingTurn) {
	if b != nil && t != nil {
		b.order.Lock()
		b.removeLocked(t)
		b.order.Unlock()
	}
}

// Lock order is order -> TryLock(mu). Neither lock reaches the API gate,
// invokes callbacks, or waits for the next sample interval. Expired, cancelled
// or withdrawn turns cannot permanently hold up a live monitor.
func (b *CPUSamplingBudget) offer(t *cpuSamplingTurn, done <-chan struct{}) (time.Time, bool) {
	b.order.Lock()
	defer b.order.Unlock()
	now := time.Now()
	return now, b.admitLocked(now, t, done)
}

func (b *CPUSamplingBudget) admitLocked(now time.Time, t *cpuSamplingTurn, done <-chan struct{}) bool {
	for b.waiting.Len() > 0 {
		first := b.waiting.Front().Value.(*cpuSamplingTurn)
		if first.expires.After(now) && !closedSamplingTurn(first.done) {
			break
		}
		b.removeLocked(first)
	}
	if closedSamplingTurn(done) {
		b.removeLocked(t)
		return false
	}
	if t != nil {
		if t.element != nil && (t.done != done || !t.expires.After(now)) {
			b.removeLocked(t)
		}
		if t.element == nil {
			t.element = b.waiting.PushBack(t)
			t.done = done
		}
		t.expires = now.Add(time.Duration(b.demand.MaximumSampleGapSeconds) * time.Second)
	}
	if head := b.waiting.Front(); head != nil && head.Value != t {
		return false
	}
	if !b.mu.TryLock() {
		return false
	}
	defer b.mu.Unlock()
	if b.inUse >= b.config.MaxConcurrent || now.Before(b.nextStart) {
		return false
	}
	b.inUse++
	b.nextStart = now.Add(time.Duration(b.config.MinStartIntervalSeconds) * time.Second)
	b.removeLocked(t)
	return true
}

func (b *CPUSamplingBudget) releaseSlot() {
	b.mu.Lock()
	b.inUse--
	b.mu.Unlock()
}

// An unregistered attempt also yields to every waiting monitor.
func (b *CPUSamplingBudget) TryAcquire(ctx context.Context) (context.Context, func(), bool) {
	return b.tryAcquire(ctx, nil)
}

// Cancellation stops GETs but does not refund a start or recycle an in-flight
// slot. Only the collector's return releases that slot.
func (b *CPUSamplingBudget) tryAcquire(ctx context.Context, t *cpuSamplingTurn) (context.Context, func(), bool) {
	if b == nil || b.work == nil || ctx.Err() != nil {
		b.withdraw(t)
		return nil, nil, false
	}
	now, ok := b.offer(t, ctx.Done())
	if !ok {
		return nil, nil, false
	}
	lifetime, cancel := context.WithDeadline(ctx, now.Add(time.Duration(b.demand.MaximumReadSeconds)*time.Second))
	read := context.WithValue(lifetime, cpuSamplingKey{}, cpuSamplingPermit{budget: b, lifetime: lifetime})
	release := sync.OnceFunc(func() {
		cancel()
		b.releaseSlot()
	})
	return read, release, true
}

// sampleStartDelay estimates replenishment before starting an entire optional
// read. Both fences read Lease/VM/Lease. Each frame reads the VM, birth,
// Pod, Node and two closure claims. An enabled review reads two approvals.
// This estimate never grants permission: every request still uses Wait.
func (b *CPUSamplingBudget) sampleStartDelay(now time.Time, approved bool) time.Duration {
	const frame = 6
	reads := 2 * (cpuOwnerFenceReads + frame)
	if approved {
		reads += cpuApprovalReads
	}
	target := min(float64(b.work.Burst()), float64(b.config.BusinessReserveTokens)+float64(reads))
	short := target - b.work.TokensAt(now)
	return b.replenishDelay(short)
}

func (b *CPUSamplingBudget) replenishDelay(short float64) time.Duration {
	if short <= 0 {
		return 0
	}
	ns := math.Ceil(short * float64(time.Second) / float64(b.work.Limit()))
	if ns >= float64(math.MaxInt64) {
		return time.Duration(math.MaxInt64)
	}
	return time.Duration(ns)
}

// Only the asynchronous collector schedules a start. Never reserve future
// tokens, retry a partial read or extend the slot.
func (b *CPUSamplingBudget) beginSample(ctx context.Context, approved bool) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	now := time.Now()
	delay := b.sampleStartDelay(now, approved)
	if delay == 0 {
		return nil
	}
	end, ok := ctx.Deadline()
	if !ok || delay >= end.Sub(now) {
		return errCPUSamplingBusy
	}
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return ctx.Err()
	}
}
