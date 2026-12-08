package dsga

import (
	"fmt"

	"github.com/google/uuid"
)

const PrewarmOwnerAnnotation = "internal.autoscaling.neon.tech/dsga-prewarm-v1"
const PrewarmProviderPlanning = "provider_planning"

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
	ProtocolVersion uint32        `json:"protocol_version"`
	Incarnation     string        `json:"incarnation"`
	Intent          PrewarmIntent `json:"intent"`
	Phase           string        `json:"phase"`
}

func (c PrewarmCheckpoint) Validate() error {
	if c.ProtocolVersion != 1 || ValidateIncarnation(c.Incarnation) != nil || c.Intent.Validate() != nil {
		return fmt.Errorf("invalid original prewarm checkpoint")
	}
	switch c.Phase {
	case PrewarmProviderPlanning, "dispatch_pending", "admitted", "running", "cancel_pending", "stop_requested", "local_exited":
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
