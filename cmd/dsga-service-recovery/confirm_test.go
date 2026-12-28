package main

import (
	"testing"

	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
	"github.com/neondatabase/autoscaling/pkg/dsga/journal"
)

// 与选择器共用原仓首次预算夹具。只构造内存中的 journal.Model。
func confirmationClosed(t *testing.T) (journal.Model, control.AdmissionResponse) {
	t.Helper()
	m, fact := idleSelectionInput(t)
	m, err := m.StartServiceClosure(m.Owner, fact.Request)
	checkSelectionStep(t, err)
	m, err = m.RecordServiceClosure(m.Owner, fact, false)
	checkSelectionStep(t, err)
	return m, fact
}

func confirmationRead(pg control.Snapshot) control.ServiceAdmission {
	history, release := uint32(16), false
	i := pg.Instance
	caps := control.Capabilities{
		ProtocolVersion: 1, Supported: true, Enabled: true, InstanceBound: true,
		AdmissionPolicy: control.AdmissionPolicyEnforcedBudget, BufferAPIVersion: 6,
		HistoryCapacity: &history, ProviderCanRelease: &release,
		Instance: &control.DiscoveryIdentity{VMUID: i.VMUID, ComputeInstanceID: i.ComputeInstanceID, PGBootID: &i.PGBootID},
	}
	return control.ServiceAdmission{Budget: &control.BudgetAdmissionRead{
		Capabilities: caps, Memory: control.MemoryResponse{ProtocolVersion: 1, Observed: pg},
	}}
}

func confirmationComplete(t *testing.T, before, opened journal.Model) journal.Model {
	t.Helper()
	r := opened.ServiceClosure.Reopen
	fact := control.AdmissionResponse{ProtocolVersion: 1, Request: r.Request, Disposition: control.AdmissionApplied,
		ContextSHA256: r.CommandSHA256, Observed: r.Before.Snapshot()}
	fact.Observed.AdmissionOpen, fact.Observed.AdmissionRevision = true, r.Request.Revision
	settled, err := opened.RecordServiceReopen(opened.Owner, fact, false)
	checkSelectionStep(t, err)
	if confirmRecovery(&before, &settled) == nil {
		t.Fatal("a native reply alone must not complete recovery")
	}
	done, err := settled.CompleteServiceReopenObserved(settled.Owner, r.CommandSHA256, confirmationRead(fact.Observed))
	checkSelectionStep(t, err)
	checkSelectionStep(t, confirmRecovery(&before, &done))
	return done
}

func TestRecoveryConfirmationRequiresExactCompletion(t *testing.T) {
	before, fact := confirmationClosed(t)
	start, err := before.StartServiceReopenObserved(before.Owner, fact.ContextSHA256, confirmationRead(fact.Observed))
	checkSelectionStep(t, err)
	done := confirmationComplete(t, before, start)
	next := done.Clone()
	next.Sequence++
	if confirmRecovery(&before, &next) == nil {
		t.Fatal("later journal head accepted")
	}
	next = done.Clone()
	next.Owner.HolderID = "different-owner"
	if confirmRecovery(&before, &next) == nil {
		t.Fatal("different owner accepted")
	}
	next = done.Clone()
	next.ServiceLifecycle.Current.Budget.Memory.Observed.AdmissionOpen = false
	if confirmRecovery(&before, &next) == nil {
		t.Fatal("closed service accepted")
	}
}

func TestRecoveryConfirmationPreservesUnknown(t *testing.T) {
	original, fact := confirmationClosed(t)
	read := confirmationRead(fact.Observed)
	m, err := original.StartServiceReopenObserved(original.Owner, fact.ContextSHA256, read)
	checkSelectionStep(t, err)
	m, err = m.StartServiceReopenClosureObserved(m.Owner, m.ServiceClosure.Reopen.CommandSHA256, read)
	checkSelectionStep(t, err)
	close := m.ServiceClosure.Reopen.Closing.Close
	fact.Request, fact.ContextSHA256 = close.Request, close.CommandSHA256
	fact.Observed.AdmissionRevision = close.Request.Revision
	closure := control.AdmissionClosure{ProtocolVersion: 1, Original: *close.Original, ClosedBy: fact, PriorMayHaveApplied: true}
	before, err := m.RecordServiceReopenClosure(m.Owner, closure, false)
	checkSelectionStep(t, err)
	start, err := before.RetryServiceReopenObserved(before.Owner, fact.ContextSHA256, confirmationRead(fact.Observed))
	checkSelectionStep(t, err)
	done := confirmationComplete(t, before, start)
	if confirmRecovery(&original, &done) == nil {
		t.Fatal("earlier close substituted for the confirmed reclosure")
	}
	changed := before.Clone()
	changed.ServiceClosure.Reopen.Phase = journal.Settled
	if confirmRecovery(&changed, &done) == nil || before.ServiceClosure.Reopen.Phase != journal.Unconfirmed {
		t.Fatal("unknown opening rewritten")
	}
}
