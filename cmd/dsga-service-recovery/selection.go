package main

import (
	"errors"
	"math"

	"github.com/neondatabase/autoscaling/pkg/dsga/journal"
)

// recoverySelector 只从原账本选择关闭摘要。调用方仍须独立核对当前实例、
// Owner 和整份日志摘要，现场资格、租约及原生门禁由 Owner 再审。
func recoverySelector(m *journal.Model) (string, error) {
	if m == nil || m.PGInstance == nil || m.ResourceIdentity == nil || m.Active != nil ||
		m.MigrationBlocksResources() || m.ServiceClosure == nil {
		return "", errors.New("no idle recovery boundary")
	}
	// CurrentRetainedSource 先执行 Model.Validate，核实唯一永久头、关闭
	// 和已有生命周期的先后关系。已归档的上一轮恢复可以与新关闭共存。
	source, err := m.CurrentRetainedSource()
	if err != nil {
		return "", errors.New("invalid recovery journal or retained budget")
	}
	c := m.ServiceClosure
	if c.Reason != "idle_source_unconfirmed" || c.SuspensionOperation != "" ||
		c.Origin != m.Owner || c.Pending() || c.Rearm != nil || c.RearmContinuation != nil {
		return "", errors.New("original idle closure unavailable")
	}
	// 已选重开时只认其独立再关闭。未确认的开放仍保留原相位，
	// 再关闭缺失或未决时绝不退回早先的关闭选择。
	if r := c.Reopen; r != nil {
		if r.Origin != m.Owner || r.Rearm != nil || r.Closing == nil || r.Closing.Close == nil {
			return "", errors.New("reopen has no eligible reclosure")
		}
		c = r.Closing.Close
	}
	actor, _, closed, selector := c.Selection()
	if c.Origin != m.Owner || actor != m.Owner || c.Pending() || c.SuspensionOperation != "" ||
		closed.Open || closed.Instance != *m.PGInstance || closed.IssuerEpoch != actor.Epoch ||
		closed.Revision == math.MaxUint64 || selector == "" {
		return "", errors.New("latest closure is not recoverable by this owner")
	}
	instance, err := source.Instance()
	if err != nil || instance != closed.Instance {
		return "", errors.New("retained instance differs from closure")
	}
	generation, err := source.CapacityGeneration()
	if err != nil || generation != closed.ExpectedCapacityGeneration {
		return "", errors.New("retained capacity differs from closure")
	}
	budgetID, err := source.BudgetCommitmentID()
	if err != nil || budgetID != closed.BudgetCommitmentID {
		return "", errors.New("retained commitment differs from closure")
	}
	// 原生 replay 回执允许容量代次向前。本入口只接受同一永久预算边界。
	proof := c.Receipt
	if n := c.Continuation; n != nil {
		if n.Receipt == nil {
			return "", errors.New("missing continuation confirmation")
		}
		proof = &n.Receipt.ClosedBy
	} else if c.ClosureReceipt != nil {
		proof = &c.ClosureReceipt.ClosedBy
	}
	if proof == nil || !proof.Confirms() || proof.Observed.CapacityGeneration != generation {
		return "", errors.New("latest closure lacks matching confirmation")
	}
	return selector, nil
}
