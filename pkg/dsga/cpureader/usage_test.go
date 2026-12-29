package cpureader

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	vmv1 "github.com/neondatabase/autoscaling/neonvm/apis/neonvm/v1"
	"github.com/neondatabase/autoscaling/pkg/api"
	"github.com/neondatabase/autoscaling/pkg/api/runnercpu"
	"github.com/neondatabase/autoscaling/pkg/dsga/budget"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// In-memory challenges use the existing fake VM, Pod, birth and Node objects.
// No sockets, live cgroups, or Kubernetes clients are opened.
type usageTransport func(*http.Request) (*http.Response, error)

func (f usageTransport) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func TestObserveUsageRequiresConfirmedOriginalChallenge(t *testing.T) {
	for _, mode := range []string{"valid-zero", "legacy", "absent", "duplicate", "unknown", "trailing", "bad-clock",
		"foreign-nonce", "pending", "wrong-vm", "vm-not-running"} {
		t.Run(mode, func(t *testing.T) {
			ctx := context.Background()
			f := readerFixture(t, "127.0.0.1:80")
			if mode != "vm-not-running" {
				vm := f.vm.DeepCopy()
				vm.Status.Phase = vmv1.VmRunning
				if _, err := f.vms.NeonvmV1().VirtualMachines(vm.Namespace).Update(ctx, vm, metav1.UpdateOptions{}); err != nil {
					t.Fatal(err)
				}
			}
			calls := 0
			f.reader.http = &http.Client{Transport: usageTransport(func(req *http.Request) (*http.Response, error) {
				calls++
				if req.Header.Get(api.CPUUsageHeader) != api.CPUUsageVersion || req.Method != http.MethodGet ||
					req.URL.Path != "/cpu_current" || runnercpu.ValidateObservationNonce(req.URL.Query().Get("observation_nonce")) != nil {
					t.Fatal("missing original usage challenge")
				}
				zero := uint64(0)
				response := api.CPUUsageResponse{Current: f.observed(req),
					Usage: api.CPUUsage{StartedBootTimeNS: 9, UsageUS: &zero}}
				switch mode {
				case "absent":
					response.Usage.UsageUS = nil
				case "bad-clock":
					response.Usage.StartedBootTimeNS = 11
				case "foreign-nonce":
					response.Current.Managed.ObservationNonce = ""
				case "pending":
					response.Current.Managed.Pending = true
				case "wrong-vm":
					response.Current.Managed.Identity.VMUID = "other"
				}
				var body any = response
				if mode == "legacy" {
					body = response.Current
				}
				raw, err := json.Marshal(body)
				if err != nil {
					t.Fatal(err)
				}
				data := string(raw)
				switch mode {
				case "duplicate":
					data = strings.Replace(data, `"usage_usec":0`, `"usage_usec":2,"usage_usec":0`, 1)
				case "unknown":
					data = strings.Replace(data, `"usage_usec":0`, `"extra":1,"usage_usec":0`, 1)
				case "trailing":
					data += "{}"
				}
				return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(data))}, nil
			})}
			sample, err := f.reader.ObserveUsage(ctx, f.binding, f.id.ComputeInstanceID)
			if calls != 1 {
				t.Fatalf("expected one challenge, got %d", calls)
			}
			if mode == "valid-zero" {
				if err != nil || sample == nil || sample.counterUS != 0 || sample.startNS != 9 ||
					sample.observation.Identity != f.id || sample.containerID == "" || sample.birth.UID == "" {
					t.Fatalf("valid zero lost: %v", err)
				}
			} else if sample != nil || err == nil {
				t.Fatal("invalid sample treated as load")
			}
		})
	}
}

func usageSamplePair() (UsageSample, UsageSample) {
	start := time.Unix(100, 0)
	first := UsageSample{
		observation: runnercpu.Observation{
			ProtocolVersion: runnercpu.ProtocolVersion, Scope: runnercpu.Scope,
			ObservationNonce: strings.Repeat("1", 32), ObservedBootTimeNS: 1_100_000_000,
			Identity: runnercpu.Identity{VMUID: "vm-one", ComputeInstanceID: "compute-one", Incarnation: strings.Repeat("2", 32),
				RunnerPodUID: "pod-one", RunnerBootID: strings.Repeat("3", 32), NodeUID: "node-one"},
			NodeCommitment: runnercpu.NodeCommitment{ProtocolVersion: 1, Scope: runnercpu.NodeCommitmentScope,
				LedgerOrigin: strings.Repeat("4", 32), LedgerSequence: 5, NodeResourceVersion: "1", CommittedMillicores: 2000},
			Generation: 7, CgroupDevice: 1, CgroupInode: 2, QEMUPID: 42, QEMUStartTicks: 7,
			QuotaUS: 50000, PeriodUS: 100000, Weight: 100, OnlineVCPUs: 1, MaximumVCPUs: 2,
			MaximumMillicores: 2000, CommittedMillicores: 2000, TargetMillicores: 500,
			Statistics: runnercpu.Statistics{Periods: 20, ThrottledPeriods: 4, ThrottledUS: 7, PressureSomeTotalUS: 11},
		},
		birth: budget.ObjectRef{Name: "birth", UID: "birth-one"}, containerID: "original",
		ledgerBefore: 4, ledgerAfter: 6, counterUS: 1 << 54, startNS: 1_000_000_000,
		started: start, finished: start.Add(200 * time.Millisecond),
	}
	last := first
	last.observation.ObservationNonce = strings.Repeat("5", 32)
	last.observation.NodeCommitment.LedgerSequence = 8
	last.observation.NodeCommitment.NodeResourceVersion = "opaque"
	last.ledgerBefore, last.ledgerAfter = 7, 9
	last.startNS += 3_000_000_000
	last.observation.ObservedBootTimeNS += 3_000_000_000
	last.started, last.finished = first.started.Add(3*time.Second), first.finished.Add(3*time.Second)
	last.counterUS += 1_234_567
	last.observation.Statistics.Periods += 30
	last.observation.Statistics.ThrottledPeriods++
	last.observation.Statistics.ThrottledUS += 123
	last.observation.Statistics.PressureSomeTotalUS += 456
	return first, last
}

func TestUsageBetweenRetainsExactCounterAndBootBounds(t *testing.T) {
	a, b := usageSamplePair()
	now := b.started.Add(time.Second)
	result, err := UsageBetween(&a, &b, now, 2900*time.Millisecond, 3200*time.Millisecond, time.Second)
	want := runnercpu.Statistics{Periods: 30, ThrottledPeriods: 1, ThrottledUS: 123, PressureSomeTotalUS: 456}
	if err != nil || result == nil || result.UsageUS != 1_234_567 || result.Statistics != want ||
		result.ElapsedMin != 2900*time.Millisecond || result.ElapsedMax != 3100*time.Millisecond || result.Current != b.observation {
		t.Fatalf("invalid original interval: %+v %v", result, err)
	}
	b.counterUS = a.counterUS
	result, err = UsageBetween(&a, &b, now, time.Second, 4*time.Second, time.Second)
	if err != nil || result == nil || result.UsageUS != 0 {
		t.Fatalf("measured zero was unavailable: %v", err)
	}
}

func TestUsageBetweenRejectsUnknownStaleOrMixedSources(t *testing.T) {
	for _, mode := range []string{"first", "missing", "future", "expired", "slow-read", "short", "long", "no-age",
		"overlap", "local-overlap", "clock-divergence", "overflow", "no-start", "nonce", "pending", "generation",
		"container", "birth", "boot", "vm", "cgroup", "qemu", "quota", "weight", "ledger-origin", "ledger-back",
		"commitment", "usage", "periods", "limited", "throttled", "pressure"} {
		t.Run(mode, func(t *testing.T) {
			first, last := usageSamplePair()
			a, b := &first, &last
			now := b.finished
			minWindow, maxWindow, maxAge := time.Second, 4*time.Second, time.Second
			switch mode {
			case "first":
				a = nil
			case "missing":
				b = nil
			case "future":
				now = b.finished.Add(-time.Nanosecond)
			case "expired":
				now = b.started.Add(time.Second + time.Nanosecond)
			case "slow-read":
				a.started = a.finished.Add(-time.Second - time.Nanosecond)
			case "short":
				minWindow = 2900*time.Millisecond + time.Nanosecond
			case "long":
				maxWindow = 3100*time.Millisecond - time.Nanosecond
			case "no-age":
				maxAge = 0
			case "overlap":
				b.startNS = a.observation.ObservedBootTimeNS
			case "local-overlap":
				b.started = a.finished
			case "clock-divergence":
				b.startNS += 500_000_000
				b.observation.ObservedBootTimeNS += 500_000_000
			case "overflow":
				b.startNS = ^uint64(0) - 1
				b.observation.ObservedBootTimeNS = ^uint64(0)
			case "no-start":
				a.startNS = 0
			case "nonce":
				b.observation.ObservationNonce = a.observation.ObservationNonce
			case "pending":
				b.observation.Pending = true
			case "generation":
				b.observation.Generation++
			case "container":
				b.containerID = "other"
			case "birth":
				b.birth.UID = "other"
			case "boot":
				b.observation.Identity.RunnerBootID = strings.Repeat("6", 32)
			case "vm":
				b.observation.Identity.VMUID = "other"
			case "cgroup":
				b.observation.CgroupInode++
			case "qemu":
				b.observation.QEMUStartTicks++
			case "quota":
				b.observation.QuotaUS, b.observation.TargetMillicores = 75000, 750
			case "weight":
				b.observation.Weight++
			case "ledger-origin":
				b.observation.NodeCommitment.LedgerOrigin = strings.Repeat("7", 32)
			case "ledger-back":
				b.ledgerBefore = a.ledgerAfter - 1
			case "commitment":
				b.observation.NodeCommitment.CommittedMillicores++
			case "usage":
				b.counterUS = a.counterUS - 1
			case "periods":
				b.observation.Statistics.Periods = a.observation.Statistics.Periods - 1
			case "limited":
				b.observation.Statistics.ThrottledPeriods = a.observation.Statistics.ThrottledPeriods - 1
			case "throttled":
				b.observation.Statistics.ThrottledUS = a.observation.Statistics.ThrottledUS - 1
			case "pressure":
				b.observation.Statistics.PressureSomeTotalUS = a.observation.Statistics.PressureSomeTotalUS - 1
			}
			if result, err := UsageBetween(a, b, now, minWindow, maxWindow, maxAge); err == nil || result != nil {
				t.Fatalf("unknown load returned a usable interval: %+v", result)
			}
		})
	}
}
