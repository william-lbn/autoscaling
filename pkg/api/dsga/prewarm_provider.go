package dsga

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"

	"github.com/google/uuid"
)

// PrewarmProviderPlan 只冻结原 Compute、PG boot 和真实存储路由。
// 分片放置及额度仍由对应 Scheduler 和 Pageserver 发放。
type PrewarmProviderPlan struct {
	ProtocolVersion uint32   `json:"protocol_version"`
	Scope           string   `json:"scope"`
	Origin          string   `json:"origin"`
	Key             Key      `json:"key"`
	OperationDigest string   `json:"operation_digest"`
	TenantID        string   `json:"tenant_id"`
	TimelineID      string   `json:"timeline_id"`
	ShardCount      uint8    `json:"shard_count"`
	StripeSize      *uint32  `json:"stripe_size"`
	Shards          []string `json:"shards"`
}

func (p *PrewarmProviderPlan) UnmarshalJSON(raw []byte) error {
	type plain PrewarmProviderPlan
	var next plain
	if err := UnmarshalObject(raw, &next); err != nil {
		return err
	}
	*p = PrewarmProviderPlan(next)
	return nil
}

func (p PrewarmProviderPlan) Validate(intent PrewarmIntent) error {
	if intent.Validate() != nil || p.ProtocolVersion != 1 ||
		p.Scope != "compute_prewarm_provider_plan" || p.Origin != intent.Origin || p.Key != intent.Key {
		return fmt.Errorf("prewarm provider plan changed original intent")
	}
	count := max(1, int(p.ShardCount))
	if len(p.Shards) != count || (p.ShardCount == 0) != (p.StripeSize == nil) ||
		p.StripeSize != nil && *p.StripeSize == 0 {
		return fmt.Errorf("prewarm provider plan has an incomplete shard layout")
	}
	for index, shard := range p.Shards {
		if shard != fmt.Sprintf("%02x%02x", index, p.ShardCount) {
			return fmt.Errorf("prewarm provider plan changed ordered original shards")
		}
	}
	tenant, tenantErr := hex.DecodeString(p.TenantID)
	timeline, timelineErr := hex.DecodeString(p.TimelineID)
	if tenantErr != nil || timelineErr != nil || len(tenant) != 16 || len(timeline) != 16 ||
		hex.EncodeToString(tenant) != p.TenantID || hex.EncodeToString(timeline) != p.TimelineID {
		return fmt.Errorf("prewarm provider plan has incomplete original storage identity")
	}
	if p.OperationDigest != p.digest(uuid.MustParse(p.Origin), tenant, timeline) {
		return fmt.Errorf("prewarm provider plan changed original operation digest")
	}
	return nil
}

// The layout and key are validated before hashing. The signed grant will bind
// one exact destination shard and process to this complete semantic digest.
func (p PrewarmProviderPlan) digest(origin uuid.UUID, tenant, timeline []byte) string {
	hash := sha256.New()
	hash.Write([]byte("neon-dsga-prewarm-provider-intent-v1\x00"))
	hash.Write(origin[:])
	hash.Write(tenant)
	hash.Write(timeline)
	for _, name := range []string{p.Key.Instance.VMUID, p.Key.Instance.ComputeInstanceID} {
		hash.Write([]byte{byte(len(name))})
		hash.Write([]byte(name))
	}
	var data [8]byte
	for _, value := range []Uint64{
		p.Key.Instance.PGBootID, p.Key.IssuerEpoch, p.Key.Revision,
		p.Key.OperationID.High, p.Key.OperationID.Low,
	} {
		binary.BigEndian.PutUint64(data[:], uint64(value))
		hash.Write(data[:])
	}
	hash.Write([]byte{p.ShardCount})
	var stripe uint32
	if p.StripeSize != nil {
		stripe = *p.StripeSize
	}
	binary.BigEndian.PutUint32(data[:4], stripe)
	hash.Write(data[:4])
	return hex.EncodeToString(hash.Sum(nil))
}
