package dsga

import (
	"encoding/hex"
	"fmt"
	"math"

	"github.com/google/uuid"
)

const PrewarmOwnerAnnotation = "internal.autoscaling.neon.tech/dsga-prewarm-v1"
const (
	PrewarmProviderPlanning        = "provider_planning"
	PrewarmProviderDispatchPending = "provider_dispatch_pending"
)

// PrewarmProviderAuthorization identifies the original Compute layout and the
// exact outbound request bytes. Credentials remain with the trusted caller.
type PrewarmProviderAuthorization struct {
	PlanSHA256    string `json:"provider_plan_sha256"`
	RequestSHA256 string `json:"provider_request_sha256"`
}

func (a PrewarmProviderAuthorization) Validate() error {
	for _, value := range []string{a.PlanSHA256, a.RequestSHA256} {
		digest, err := hex.DecodeString(value)
		if err != nil || len(digest) != 32 || hex.EncodeToString(digest) != value {
			return fmt.Errorf("invalid original prewarm provider digest")
		}
	}
	return nil
}

type PrewarmOrigin struct {
	ProtocolVersion uint32   `json:"protocol_version"`
	Origin          string   `json:"origin"`
	Instance        Instance `json:"instance"`
}

func (o PrewarmOrigin) Validate() error {
	id, err := uuid.Parse(o.Origin)
	if err != nil || id == uuid.Nil || id.String() != o.Origin || o.ProtocolVersion != 1 {
		return fmt.Errorf("invalid original Compute prewarm process")
	}
	return o.Instance.Validate()
}

type PrewarmIntent struct {
	ProtocolVersion uint32 `json:"protocol_version"`
	Origin          string `json:"origin"`
	Key             Key    `json:"key"`
}

func (i PrewarmIntent) Validate() error {
	if err := (PrewarmOrigin{i.ProtocolVersion, i.Origin, i.Key.Instance}).Validate(); err != nil {
		return err
	}
	return i.Key.Validate()
}

// PrewarmResult 只记录原任务的退出结果。零值仅表示旧协议未携带此字段。
// installed 与 skipped 是本地页数，Pageserver 确认数是独立证据，不授予资源释放权限。
type PrewarmResult struct {
	Outcome           string `json:"outcome"`
	TotalPages        uint32 `json:"total_pages"`
	InstalledPages    uint32 `json:"installed_pages"`
	SkippedPages      uint32 `json:"skipped_pages"`
	AcknowledgedPages uint32 `json:"acknowledged_pages"`
	AcknowledgedKnown bool   `json:"acknowledged_known"`
}

func (r PrewarmResult) Validate() error {
	switch r.Outcome {
	case "completed":
		// PG 按非负 int32 计页。先扩大加法，再依据非负分量及总数限制各分量。
		if r.TotalPages > math.MaxInt32 || uint64(r.InstalledPages)+uint64(r.SkippedPages) != uint64(r.TotalPages) ||
			r.AcknowledgedPages > r.TotalPages || !r.AcknowledgedKnown && r.AcknowledgedPages != 0 {
			return fmt.Errorf("invalid completed prewarm page counts")
		}
	case "skipped", "failed", "cancelled", "unconfirmed":
		if r != (PrewarmResult{Outcome: r.Outcome}) {
			return fmt.Errorf("noncompleted prewarm carries page evidence")
		}
	default:
		return fmt.Errorf("invalid prewarm outcome")
	}
	return nil
}

func (r *PrewarmResult) UnmarshalJSON(raw []byte) error {
	type plain PrewarmResult
	var value plain
	if err := UnmarshalObject(raw, &value); err != nil {
		return err
	}
	next := PrewarmResult(value)
	if err := next.Validate(); err != nil {
		return err
	}
	*r = next
	return nil
}

func (r PrewarmResult) validateFor(phase string) error {
	if r == (PrewarmResult{}) {
		return nil
	}
	if phase != "local_exited" {
		return fmt.Errorf("prewarm result before local exit")
	}
	return r.Validate()
}

type PrewarmCheckpoint struct {
	ProtocolVersion       uint32        `json:"protocol_version"`
	Incarnation           string        `json:"incarnation"`
	Intent                PrewarmIntent `json:"intent"`
	Phase                 string        `json:"phase"`
	ProviderPlanSHA256    string        `json:"provider_plan_sha256,omitempty"`
	ProviderRequestSHA256 string        `json:"provider_request_sha256,omitempty"`
	Result                PrewarmResult `json:"result,omitempty,omitzero"`
}

func (c PrewarmCheckpoint) ProviderAuthorization() PrewarmProviderAuthorization {
	return PrewarmProviderAuthorization{PlanSHA256: c.ProviderPlanSHA256, RequestSHA256: c.ProviderRequestSHA256}
}

func (c PrewarmCheckpoint) Validate() error {
	if c.ProtocolVersion != 1 || ValidateIncarnation(c.Incarnation) != nil || c.Intent.Validate() != nil {
		return fmt.Errorf("invalid original prewarm checkpoint")
	}
	if err := c.Result.validateFor(c.Phase); err != nil {
		return err
	}
	authorization := c.ProviderAuthorization()
	switch c.Phase {
	case PrewarmProviderPlanning, "dispatch_pending":
		if authorization != (PrewarmProviderAuthorization{}) {
			return fmt.Errorf("prewarm cannot use provider authorization before the original freeze")
		}
		return nil
	case PrewarmProviderDispatchPending:
		return authorization.Validate()
	case "admitted", "running", "cancel_pending", "stop_requested", "local_exited":
		if authorization != (PrewarmProviderAuthorization{}) {
			return authorization.Validate()
		}
		return nil
	}
	return fmt.Errorf("invalid prewarm checkpoint phase")
}

type PrewarmReceipt struct {
	ProtocolVersion   uint32        `json:"protocol_version"`
	Scope             string        `json:"scope"`
	ReleaseAuthorized *bool         `json:"release_authorized"`
	Origin            string        `json:"origin"`
	Key               Key           `json:"key"`
	State             string        `json:"state"`
	Result            PrewarmResult `json:"result,omitempty,omitzero"`
}

func (r PrewarmReceipt) Validate(intent PrewarmIntent) error {
	if r.ProtocolVersion != 1 || r.Scope != "compute_local_prewarm_task" || r.ReleaseAuthorized == nil || *r.ReleaseAuthorized ||
		r.Origin != intent.Origin || r.Key != intent.Key {
		return fmt.Errorf("original Compute prewarm receipt differs")
	}
	if err := r.Result.validateFor(r.State); err != nil {
		return err
	}
	switch r.State {
	case "admitted", "running", "stop_requested", "local_exited", "unknown":
		return nil
	}
	return fmt.Errorf("unknown Compute prewarm phase")
}

func (r *PrewarmReceipt) UnmarshalJSON(raw []byte) error {
	type plain PrewarmReceipt
	// 即使调用方复用接收变量，旧回执也不能继承前一份结果。
	var value plain
	if err := UnmarshalObject(raw, &value); err != nil {
		return err
	}
	*r = PrewarmReceipt(value)
	return nil
}

func (o *PrewarmOrigin) UnmarshalJSON(raw []byte) error {
	type plain PrewarmOrigin
	return UnmarshalObject(raw, (*plain)(o))
}
