package dsga

import (
	"encoding/hex"
	"fmt"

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

type PrewarmCheckpoint struct {
	ProtocolVersion       uint32        `json:"protocol_version"`
	Incarnation           string        `json:"incarnation"`
	Intent                PrewarmIntent `json:"intent"`
	Phase                 string        `json:"phase"`
	ProviderPlanSHA256    string        `json:"provider_plan_sha256,omitempty"`
	ProviderRequestSHA256 string        `json:"provider_request_sha256,omitempty"`
}

func (c PrewarmCheckpoint) ProviderAuthorization() PrewarmProviderAuthorization {
	return PrewarmProviderAuthorization{PlanSHA256: c.ProviderPlanSHA256, RequestSHA256: c.ProviderRequestSHA256}
}

func (c PrewarmCheckpoint) Validate() error {
	if c.ProtocolVersion != 1 || ValidateIncarnation(c.Incarnation) != nil || c.Intent.Validate() != nil {
		return fmt.Errorf("invalid original prewarm checkpoint")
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
	ProtocolVersion   uint32 `json:"protocol_version"`
	Scope             string `json:"scope"`
	ReleaseAuthorized *bool  `json:"release_authorized"`
	Origin            string `json:"origin"`
	Key               Key    `json:"key"`
	State             string `json:"state"`
}

func (r PrewarmReceipt) Validate(intent PrewarmIntent) error {
	if r.ProtocolVersion != 1 || r.Scope != "compute_local_prewarm_task" || r.ReleaseAuthorized == nil || *r.ReleaseAuthorized ||
		r.Origin != intent.Origin || r.Key != intent.Key {
		return fmt.Errorf("original Compute prewarm receipt differs")
	}
	switch r.State {
	case "admitted", "running", "stop_requested", "local_exited", "unknown":
		return nil
	}
	return fmt.Errorf("unknown Compute prewarm phase")
}

func (r *PrewarmReceipt) UnmarshalJSON(raw []byte) error {
	type plain PrewarmReceipt
	return UnmarshalObject(raw, (*plain)(r))
}

func (o *PrewarmOrigin) UnmarshalJSON(raw []byte) error {
	type plain PrewarmOrigin
	return UnmarshalObject(raw, (*plain)(o))
}
