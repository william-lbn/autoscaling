package owner

import (
	"strings"
	"testing"
)

func TestCPUApprovalReviewRequiresIndependentExecution(t *testing.T) {
	for i, edit := range []func(*cpuPoint){
		func(p *cpuPoint) {},
		func(p *cpuPoint) { p.authority.Active = false },
		func(p *cpuPoint) { p.approvalUID = "" },
		func(p *cpuPoint) { p.approvalMissing = true },
		func(p *cpuPoint) { p.authority.Intent.EndpointVersion++ },
		func(p *cpuPoint) { p.authority.Runner.RunnerPodUID = "replacement" },
		func(p *cpuPoint) { p.authority.LedgerOrigin = strings.Repeat("5", 32) },
	} {
		now, c, e, m := reviewFixture(t)
		m.previous.approvalUID = "original"
		m.previous.authority = c.authority
		edit(m.previous)
		r := m.reviewEvidence(now, c.selection, c.applied, e)
		if r == nil || r.CandidateMillicores != 1000 || r.OriginalApprovalConfirmed != (i == 0) {
			t.Fatalf("incorrect approval state %d", i)
		}
	}
}

func TestCPUApprovalWindowCannotCrossRevocation(t *testing.T) {
	for _, p := range []cpuPoint{{approvalUID: "replacement"}, {approvalMissing: true}, {}} {
		now, _, _, m := reviewFixture(t)
		m.previous.approvalUID = "original"
		reason := ""
		m.observe = func(obs CPUDemandObservation) { reason = obs.ResetReason }
		if m.accept(p, now) != nil || m.previous != nil || reason != "cpu_approval_unavailable_or_changed" {
			t.Fatal("approval change retained a sample")
		}
	}
}
