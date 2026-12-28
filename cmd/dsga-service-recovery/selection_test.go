package main

import (
	"encoding/json"
	"os"
	"testing"

	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
	"github.com/neondatabase/autoscaling/pkg/dsga/budget"
	"github.com/neondatabase/autoscaling/pkg/dsga/journal"
)

func checkSelectionStep(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func rejectSelection(t *testing.T, m *journal.Model) {
	t.Helper()
	if got, err := recoverySelector(m); err == nil || got != "" {
		t.Fatal("ineligible state yielded a recovery selection")
	}
}

// 复用原仓的首次准入数据，以纯 Model 方法构造关闭及后继状态。
func idleSelectionInput(t *testing.T) (journal.Model, control.AdmissionResponse) {
	t.Helper()
	raw, err := os.ReadFile("../../pkg/dsga/journal/testdata/initial-domain.json")
	checkSelectionStep(t, err)
	var data struct {
		Initial budget.Initial                 `json:"initial"`
		Command budget.InitialAdmissionCommand `json:"command"`
		Receipt budget.InitialAdmissionReceipt `json:"receipt"`
	}
	checkSelectionStep(t, json.Unmarshal(raw, &data))
	i := data.Initial
	m, err := journal.New(i.Instance.VMUID, i.Incarnation, "selection-owner")
	checkSelectionStep(t, err)
	m, err = m.BindResource(m.Owner, i.PGAggregate.Identity)
	checkSelectionStep(t, err)
	m, err = m.BindPG(m.Owner, i.Instance)
	checkSelectionStep(t, err)
	m, err = m.BindInitialBudget(m.Owner, i)
	checkSelectionStep(t, err)
	m, err = m.StartInitialAdmission(m.Owner, data.Command)
	checkSelectionStep(t, err)
	m, err = m.RecordInitialAdmission(m.Owner, data.Receipt)
	checkSelectionStep(t, err)
	proof := data.Receipt.Response
	proof.Request.Open = false
	proof.Request.Revision++
	proof.ContextSHA256, err = proof.Request.ContextSHA256()
	checkSelectionStep(t, err)
	proof.Disposition = control.AdmissionApplied
	proof.Observed.AdmissionOpen = false
	proof.Observed.AdmissionRevision = proof.Request.Revision
	return m, proof
}

func TestRecoverySelectorRequiresBoundIdleClosure(t *testing.T) {
	rejectSelection(t, nil)
	m, proof := idleSelectionInput(t)
	rejectSelection(t, &m)
	suspended, err := m.StartComputeSuspension(m.Owner, proof.Request, "op_suspend")
	checkSelectionStep(t, err)
	suspended, err = suspended.RecordServiceClosure(m.Owner, proof, false)
	checkSelectionStep(t, err)
	rejectSelection(t, &suspended)
	m, err = m.StartServiceClosure(m.Owner, proof.Request)
	checkSelectionStep(t, err)
	rejectSelection(t, &m)
	m, err = m.RecordServiceClosure(m.Owner, proof, false)
	checkSelectionStep(t, err)
	got, err := recoverySelector(&m)
	checkSelectionStep(t, err)
	if got != proof.ContextSHA256 {
		t.Fatal("wrong idle closure selected")
	}
	other, err := m.Takeover(m.Owner, "next-owner")
	checkSelectionStep(t, err)
	rejectSelection(t, &other)
	changed := m.Clone()
	changed.PGInstance.PGBootID++
	rejectSelection(t, &changed)
	changed = m.Clone()
	changed.InitialHeld = nil
	rejectSelection(t, &changed)
	changed = m.Clone()
	changed.Active = new(journal.Operation)
	rejectSelection(t, &changed)
	changed = m.Clone()
	changed.Migration = new(journal.MigrationOperation)
	rejectSelection(t, &changed)
}

func TestRecoverySelectorUsesLatestConfirmedClose(t *testing.T) {
	m, proof := idleSelectionInput(t)
	m, err := m.StartServiceClosure(m.Owner, proof.Request)
	checkSelectionStep(t, err)
	m, err = m.RecordServiceClosure(m.Owner, proof, false)
	checkSelectionStep(t, err)
	// 与 journal/service_budget_recovery_test.go 共用硬预算读数合同。
	bound := *m.PGInstance
	history, release := uint32(16), false
	caps := control.Capabilities{ProtocolVersion: 1, Supported: true, Enabled: true, InstanceBound: true,
		AdmissionPolicy: control.AdmissionPolicyEnforcedBudget, BufferAPIVersion: 6,
		HistoryCapacity: &history, ProviderCanRelease: &release,
		Instance: &control.DiscoveryIdentity{VMUID: bound.VMUID, ComputeInstanceID: bound.ComputeInstanceID, PGBootID: &bound.PGBootID}}
	before := control.ServiceAdmission{Budget: &control.BudgetAdmissionRead{
		Capabilities: caps, Memory: control.MemoryResponse{ProtocolVersion: 1, Observed: proof.Observed}}}
	m, err = m.StartServiceReopenObserved(m.Owner, proof.ContextSHA256, before)
	checkSelectionStep(t, err)
	rejectSelection(t, &m)
	m, err = m.StartServiceReopenClosureObserved(m.Owner, m.ServiceClosure.Reopen.CommandSHA256, before)
	checkSelectionStep(t, err)
	rejectSelection(t, &m)
	c := m.ServiceClosure.Reopen.Closing.Close
	latest := proof
	latest.Request = c.Request
	latest.ContextSHA256, err = c.Request.ContextSHA256()
	checkSelectionStep(t, err)
	latest.Observed.AdmissionRevision = c.Request.Revision
	fact := control.AdmissionClosure{ProtocolVersion: 1, VMShrinkPermit: false,
		Original: *c.Original, ClosedBy: latest, PriorMayHaveApplied: true}
	m, err = m.RecordServiceReopenClosure(m.Owner, fact, false)
	checkSelectionStep(t, err)
	got, err := recoverySelector(&m)
	checkSelectionStep(t, err)
	if got != latest.ContextSHA256 || got == proof.ContextSHA256 ||
		m.ServiceClosure.Reopen.Phase != journal.Unconfirmed || m.ServiceClosure.Reopen.Receipt != nil {
		t.Fatal("recovery must select only the reclosure and preserve the unknown opening")
	}
	other, err := m.Takeover(m.Owner, "next-owner")
	checkSelectionStep(t, err)
	rejectSelection(t, &other)
	changed := m.Clone()
	changed.ServiceClosure.Reopen.Closing.Close.ClosureReceipt = nil
	rejectSelection(t, &changed)
	changed = m.Clone()
	changed.ServiceClosure.Reopen.Closing.Close.Request.Instance.PGBootID++
	rejectSelection(t, &changed)
}
