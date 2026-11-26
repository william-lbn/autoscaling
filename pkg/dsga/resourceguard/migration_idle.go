package resourceguard

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
)

var ErrMigrationIdleUnsupported = errors.New("original Root migration idle observation unsupported")

const migrationIdleScope = "original-root-migration-idle-observation-v1"

// 同原Root锁的一次只读快照。成功不锁住后续时间，不授迁移/VM释放/Host或PG许可；
// Owner还必须独立核原PG/LFC/CPU/Host及同原操作的前后代次。摘要不是新预算权威。
type MigrationIdleReadback struct {
	ProtocolVersion            uint32                      `json:"protocol_version"`
	Scope                      string                      `json:"scope"`
	Idle                       bool                        `json:"idle"`
	VMShrinkPermit             bool                        `json:"vm_shrink_permit"`
	VMMigrationPermit          bool                        `json:"vm_migration_permit"`
	Identity                   Identity                    `json:"identity"`
	IssuerFloorEpoch           control.Uint64              `json:"issuer_floor_epoch"`
	BudgetCommitmentID         string                      `json:"budget_commitment_id"`
	ResourceRevision           control.Uint64              `json:"resource_revision"`
	Birth                      ProcessIdentity             `json:"birth"`
	NormalQuotaProtocolVersion uint32                      `json:"normal_quota_protocol_version"`
	RootRecordSHA256           string                      `json:"root_record_sha256"`
	RootJournalSHA256          string                      `json:"root_journal_sha256"`
	QuotaJournalSHA256         string                      `json:"quota_journal_sha256"`
	ArrayRegistrySHA256        string                      `json:"array_registry_sha256"`
	NativePolicySHA256         string                      `json:"native_policy_sha256"`
	ResourceSourceSHA256       string                      `json:"resource_source_sha256"`
	PGBootID                   control.Uint64              `json:"pg_boot_id"`
	ArrayMappingGeneration     control.Uint64              `json:"array_mapping_generation"`
	HugeCgroupJournalSHA256    string                      `json:"huge_cgroup_journal_sha256,omitempty"`
	GuestPagePoolStage         *GuestPagePoolStageEvidence `json:"guest_page_pool_stage,omitempty"`
	Limits                     Limits                      `json:"limits"`
	Actual                     Evidence                    `json:"actual"`
}

func (v MigrationIdleReadback) snapshotDigest() (string, error) {
	type plain MigrationIdleReadback
	p := plain(v)
	p.RootJournalSHA256 = ""
	b, e := json.Marshal(p)
	if e != nil {
		return "", e
	}
	return physicalDigest(b), nil
}
func (v MigrationIdleReadback) Validate() error {
	if v.ProtocolVersion != 1 || v.Scope != migrationIdleScope || !v.Idle || v.VMShrinkPermit || v.VMMigrationPermit || validateResourceContext(v.Identity, v.IssuerFloorEpoch, v.BudgetCommitmentID) != nil || v.Birth.Validate() != nil || v.Birth.Identity != v.Identity || v.PGBootID == 0 || v.ArrayMappingGeneration == 0 || (v.NormalQuotaProtocolVersion != 1 && v.NormalQuotaProtocolVersion != 3) {
		return fmt.Errorf("original Root idle identity/protocol unavailable")
	}
	if v.ResourceRevision == 0 || v.Birth.AddressSpaceMaxBytes != v.Limits.AddressSpaceMaxBytes {
		return fmt.Errorf("original Root idle revision/address-space source differs")
	}
	for _, s := range []string{v.RootRecordSHA256, v.RootJournalSHA256, v.QuotaJournalSHA256, v.ArrayRegistrySHA256, v.NativePolicySHA256, v.ResourceSourceSHA256} {
		if !physicalDigestValid(s) {
			return fmt.Errorf("original Root idle reference unavailable")
		}
	}
	if v.Limits.Validate() != nil || v.Actual.matchesLimits(v.Identity, v.Limits) != nil || v.Actual.systemPlacementMatches(v.Limits.SystemMemoryMaxBytes) != nil {
		return fmt.Errorf("original Root idle actual constraints unavailable")
	}
	if v.GuestPagePoolStage == nil {
		if v.HugeCgroupJournalSHA256 != "" || v.Actual.HugeArrayPools != nil {
			return fmt.Errorf("huge domain lacks original Root pool stage")
		}
		for _, p := range v.Limits.HugePools {
			if p.Pages != 0 {
				return fmt.Errorf("full pool domain lacks original Root stage")
			}
		}
	} else {
		s := v.GuestPagePoolStage
		if s.Actual.HugeArrayPools == nil || v.Actual.HugeArrayPools == nil || s.Actual.HugeArrayPools.PolicySHA256 != v.NativePolicySHA256 || v.Actual.HugeArrayPools.PolicySHA256 != v.NativePolicySHA256 || s.ProtocolVersion != 1 || s.Scope != "original-full-source-guest-pool-stage-observation-v1" || s.VMShrinkPermit || s.Identity != v.Identity || s.IssuerFloor != v.IssuerFloorEpoch || s.ResourceSourceSHA256 != v.ResourceSourceSHA256 || s.Actual.matchesLimits(v.Identity, v.Limits) != nil || !physicalDigestValid(v.HugeCgroupJournalSHA256) {
			return fmt.Errorf("original full Guest stage differs")
		}
		for _, d := range []string{s.RuntimeDocumentSHA256, s.PolicySHA256, s.OriginalBootstrapSHA256, s.EarlyZeroSHA256, s.NormalObservedSHA256, s.FinalObservedSHA256} {
			if !physicalDigestValid(d) {
				return fmt.Errorf("original full Guest stage reference missing")
			}
		}
	}
	d, e := v.snapshotDigest()
	if e != nil || d != v.RootJournalSHA256 {
		return fmt.Errorf("original Root idle snapshot reference differs")
	}
	return nil
}
func (v *MigrationIdleReadback) UnmarshalJSON(b []byte) error {
	type plain MigrationIdleReadback
	var p plain
	if e := control.UnmarshalObject(b, &p); e != nil {
		return e
	}
	n := MigrationIdleReadback(p)
	if e := n.Validate(); e != nil {
		return e
	}
	*v = n
	return nil
}

// 使用已有观察连接。只读期间占用本Client原busy栅栏，不能与同Client写并发；
// 不创建pending、不清任何未知。网络错误也不能变成Root/PG完成或恢复。
func (c *Client) ObserveMigrationIdle(ctx context.Context) (MigrationIdleReadback, error) {
	var z MigrationIdleReadback
	if c == nil || ctx == nil || ctx.Err() != nil {
		return z, errors.Join(ErrUnknown, &ClientError{Code: "migration_idle_unavailable"})
	}
	c.mu.Lock()
	if c.busy || c.pending != nil || c.repair != nil || c.arrayPending != nil || c.normalPending != nil {
		c.mu.Unlock()
		return z, errors.Join(ErrUnknown, &ClientError{Code: "migration_idle_original_pending"})
	}
	c.busy = true
	c.mu.Unlock()
	defer func() { c.mu.Lock(); c.busy = false; c.mu.Unlock() }()
	if e := c.call(ctx, true, "migration-idle", nil, &z); e != nil {
		var ce *ClientError
		status := 0
		if errors.As(e, &ce) {
			status = ce.HTTPStatus
		}
		failure := &ClientError{Code: "migration_idle_unconfirmed", HTTPStatus: status}
		if status == 501 || status == 404 {
			failure.Code = "migration_idle_unsupported"
			return MigrationIdleReadback{}, errors.Join(ErrUnknown, ErrMigrationIdleUnsupported, failure)
		}
		return MigrationIdleReadback{}, errors.Join(ErrUnknown, failure)
	}
	if z.Validate() != nil || z.Identity != c.config.Identity || z.IssuerFloorEpoch != c.config.IssuerEpoch {
		return MigrationIdleReadback{}, errors.Join(ErrUnknown, &ClientError{Code: "migration_idle_binding_changed"})
	}
	return z, nil
}
