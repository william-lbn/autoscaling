package dsga

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"time"
)

const (
	PrewarmCommandAnnotation = "internal.autoscaling.neon.tech/dsga-prewarm-command-v1"
	PrewarmReplyAnnotation   = "internal.autoscaling.neon.tech/dsga-prewarm-reply-v1"
)

const prewarmCommandDomain = "neon-dsga-prewarm-owner-command-v1\x00"

// The original VM's Control key signs commands for its own active PG Owner.
// Only scoped prewarm actions are transported here. Agent local management keeps
// its existing private socket and does not expose other coordination actions.
type PrewarmOwnerCommand struct {
	Operation      string              `json:"operation"`
	Incarnation    string              `json:"incarnation"`
	OriginalOrigin string              `json:"original_origin,omitempty"`
	IssuedAt       Uint64              `json:"issued_at"`
	ExpiresAt      Uint64              `json:"expires_at"`
	Command        CoordinationCommand `json:"command"`
}

type SignedPrewarmOwnerCommand struct {
	Body      PrewarmOwnerCommand `json:"body"`
	Signature string              `json:"signature"`
}

type PrewarmOwnerReply struct {
	Operation     string               `json:"operation"`
	RequestSHA256 string               `json:"request_sha256"`
	Instance      CoordinationBinding  `json:"instance"`
	OwnerEpoch    Uint64               `json:"owner_epoch"`
	Checkpoint    *PrewarmCheckpoint   `json:"checkpoint,omitempty"`
	ProviderPlan  *PrewarmProviderPlan `json:"provider_plan,omitempty"`
	Unconfirmed   bool                 `json:"unconfirmed,omitempty"`
}

func DecodePrewarmOwnerReply(raw []byte, original PrewarmOwnerCommand, requestSHA string) (PrewarmOwnerReply, error) {
	var reply PrewarmOwnerReply
	if len(raw) > 8192 || UnmarshalObject(raw, &reply) != nil || reply.Validate(original, requestSHA) != nil {
		return PrewarmOwnerReply{}, fmt.Errorf("cannot confirm original prewarm Owner reply")
	}
	canonical, err := json.Marshal(reply)
	if err != nil || string(canonical) != string(raw) {
		return PrewarmOwnerReply{}, fmt.Errorf("noncanonical prewarm Owner reply")
	}
	return reply, nil
}

// An unconfirmed call carries no guessed state. The caller follows the
// original durable Owner checkpoint or underlying provider before retrying.
func (r PrewarmOwnerReply) Validate(original PrewarmOwnerCommand, requestSHA string) error {
	request := original.Command
	digest, err := hex.DecodeString(requestSHA)
	if request.Key == nil || r.Operation != original.Operation || err != nil || len(digest) != sha256.Size ||
		hex.EncodeToString(digest) != requestSHA ||
		r.RequestSHA256 != requestSHA || r.Instance != request.Instance || r.OwnerEpoch != request.ExpectedOwnerEpoch {
		return fmt.Errorf("prewarm reply differs from its original Owner command")
	}
	if r.Unconfirmed {
		if r.Checkpoint == nil && r.ProviderPlan == nil {
			return nil
		}
		return fmt.Errorf("unconfirmed prewarm Owner reply carried an asserted result")
	}
	if request.Action == CoordinationPrewarmProviderPlan {
		if r.ProviderPlan == nil || r.Checkpoint != nil {
			return fmt.Errorf("prewarm Owner plan is absent")
		}
		intent := PrewarmIntent{ProtocolVersion: 1, Origin: original.OriginalOrigin, Key: *request.Key}
		return r.ProviderPlan.Validate(intent)
	}
	checkpoint := r.Checkpoint
	if r.ProviderPlan != nil || checkpoint == nil || checkpoint.Validate() != nil ||
		checkpoint.Incarnation != original.Incarnation || checkpoint.Intent.Key != *request.Key ||
		original.OriginalOrigin != "" && checkpoint.Intent.Origin != original.OriginalOrigin {
		return fmt.Errorf("prewarm reply lost the original checkpoint")
	}
	if request.Action == CoordinationFreezeScopedPrewarm &&
		(request.PrewarmProvider == nil || checkpoint.ProviderAuthorization() != *request.PrewarmProvider) {
		return fmt.Errorf("original prewarm authorization differs from the Owner reply")
	}
	return nil
}

// One public operation always selects the same embedded Owner operation.
// Boot, revision and issuer epoch remain independent parts of the complete key.
func PrewarmOperationID(operation string) (OperationID, error) {
	if ValidateID(operation, "prewarm Operation") != nil {
		return OperationID{}, fmt.Errorf("invalid original prewarm Operation")
	}
	sum := sha256.Sum256([]byte("neon-dsga-prewarm-operation-id-v1\x00" + operation))
	return OperationID{High: Uint64(binary.BigEndian.Uint64(sum[:8])), Low: Uint64(binary.BigEndian.Uint64(sum[8:16]))}, nil
}

func (c PrewarmOwnerCommand) bytes(now time.Time) ([]byte, error) {
	switch c.Command.Action {
	case CoordinationPrepareScopedPrewarm:
		if c.OriginalOrigin != "" {
			return nil, fmt.Errorf("prewarm preparation must read the original Compute process")
		}
	case CoordinationPrewarmProviderPlan, CoordinationFreezeScopedPrewarm, CoordinationStatusPrewarm, CoordinationCancelPrewarm:
		if (PrewarmOrigin{ProtocolVersion: 1, Origin: c.OriginalOrigin, Instance: Instance(c.Command.Instance)}).Validate() != nil {
			return nil, fmt.Errorf("original Compute process is required")
		}
	default:
		return nil, fmt.Errorf("unapproved scoped prewarm Owner action")
	}
	id, err := PrewarmOperationID(c.Operation)
	if err != nil || ValidateIncarnation(c.Incarnation) != nil || c.Command.Validate() != nil ||
		c.Command.Key == nil || c.Command.Key.OperationID != id || c.IssuedAt == 0 || c.ExpiresAt <= c.IssuedAt ||
		c.ExpiresAt-c.IssuedAt > 120 || now.Unix() <= 0 || c.IssuedAt > Uint64(now.Unix())+5 || c.ExpiresAt <= Uint64(now.Unix()) {
		return nil, fmt.Errorf("invalid or expired original prewarm Owner command")
	}
	raw, err := json.Marshal(c)
	if err != nil || len(raw) > 2048 {
		return nil, fmt.Errorf("original prewarm Owner command exceeds its bound")
	}
	return append([]byte(prewarmCommandDomain), raw...), nil
}

func SignPrewarmOwnerCommand(command PrewarmOwnerCommand, key ed25519.PrivateKey, now time.Time) (SignedPrewarmOwnerCommand, error) {
	body, err := command.bytes(now)
	if err != nil || len(key) != ed25519.PrivateKeySize {
		return SignedPrewarmOwnerCommand{}, fmt.Errorf("original prewarm Owner issuer is unavailable")
	}
	return SignedPrewarmOwnerCommand{Body: command, Signature: base64.RawURLEncoding.EncodeToString(ed25519.Sign(key, body))}, nil
}

func VerifyPrewarmOwnerCommand(raw []byte, key ed25519.PublicKey, now time.Time) (PrewarmOwnerCommand, string, error) {
	var envelope SignedPrewarmOwnerCommand
	if len(raw) > 4096 || len(key) != ed25519.PublicKeySize || UnmarshalObject(raw, &envelope) != nil {
		return PrewarmOwnerCommand{}, "", fmt.Errorf("invalid original prewarm Owner command envelope")
	}
	canonical, err := json.Marshal(envelope)
	if err != nil || string(raw) != string(canonical) {
		return PrewarmOwnerCommand{}, "", fmt.Errorf("noncanonical prewarm Owner command envelope")
	}
	body, bodyErr := envelope.Body.bytes(now)
	signature, signatureErr := base64.RawURLEncoding.DecodeString(envelope.Signature)
	if bodyErr != nil || signatureErr != nil || len(signature) != ed25519.SignatureSize || !ed25519.Verify(key, body, signature) {
		return PrewarmOwnerCommand{}, "", fmt.Errorf("unconfirmed prewarm Owner command issuer")
	}
	digest := sha256.Sum256(raw)
	return envelope.Body, hex.EncodeToString(digest[:]), nil
}
