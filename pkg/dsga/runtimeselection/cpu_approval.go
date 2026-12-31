package runtimeselection

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"reflect"
	"time"

	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
	"github.com/neondatabase/autoscaling/pkg/api/runnercpu"
	"github.com/neondatabase/autoscaling/pkg/dsga/journal"
	core "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// The approval is issued by the platform Worker from the accepted endpoint
// operation, original PG boot, Runner birth and Node ledger. It must never be
// populated by copying the selection under evaluation. The Worker publishes
// an immutable record first, then links its UID on the protected platform
// selection. An unlinked record cannot authorize a proposal.
const (
	CPUApprovalKey = "cpu-approval.json"
	CPUApprovalUID = "internal.autoscaling.neon.tech/cpu-approval-uid"
)

type CPUApproval struct {
	Version             uint32             `json:"version"`
	SelectionUID        string             `json:"selection_uid"`
	SelectionGeneration control.Uint64     `json:"selection_generation"`
	SelectionSHA256     string             `json:"selection_sha256"`
	Instance            control.Instance   `json:"instance"`
	Accepted            CPUIntent          `json:"accepted"`
	Runner              runnercpu.Identity `json:"runner"`
	LedgerOrigin        string             `json:"ledger_origin"`
}

// One UID per generation. Never fall back to tenant-controlled VM metadata.
func CPUApprovalName(uid string, generation control.Uint64) string {
	sum := sha256.Sum256([]byte(fmt.Sprintf("%s/%d", uid, generation)))
	return "dsga-cpu-" + hex.EncodeToString(sum[:])[:48]
}

func (a CPUApproval) Check(now time.Time, uid string, s Selection) error {
	if now.IsZero() || now.Unix() <= 0 || a.Version != 1 || control.ValidateID(uid, "platform selection") != nil ||
		a.SelectionUID != uid || a.SelectionGeneration != s.Generation || a.SelectionSHA256 != s.Digest() ||
		s.Validate() != nil || s.ProtocolVersion != CPUIntentVersion || s.SuspensionOperation != "" || s.CPU == nil ||
		a.Accepted.Mode != CPUAutomatic || a.Accepted.Validate() != nil || !reflect.DeepEqual(a.Accepted, *s.CPU) ||
		a.Accepted.IssuedAtUnix > control.Uint64(now.Unix()) || a.Accepted.ExpiresAtUnix <= control.Uint64(now.Unix()) ||
		a.Instance != s.Instance || a.Runner.Validate() != nil || a.Runner.VMUID != a.Instance.VMUID ||
		a.Runner.ComputeInstanceID != a.Instance.ComputeInstanceID || a.Runner.Incarnation != s.Incarnation ||
		control.ValidateIncarnation(a.LedgerOrigin) != nil {
		return fmt.Errorf("CPU approval does not match the accepted operation and original boot")
	}
	return nil
}

func decodeCPUApproval(now time.Time, selection, proof *core.ConfigMap, binding journal.Binding, namespace, uid, digest string) (CPUAuthority, error) {
	empty := CPUAuthority{}
	s, err := Decode(selection, binding, namespace)
	if err != nil || uid == "" || string(selection.UID) != uid || s.Digest() != digest || proof == nil ||
		proof.Namespace != namespace || proof.Name != CPUApprovalName(uid, s.Generation) ||
		proof.Immutable == nil || !*proof.Immutable || proof.ResourceVersion == "" || proof.DeletionTimestamp != nil ||
		proof.UID == "" || proof.UID == selection.UID || string(proof.UID) != selection.Annotations[CPUApprovalUID] ||
		len(proof.Data) != 1 || len(proof.BinaryData) != 0 || len(proof.OwnerReferences) != 1 {
		return empty, fmt.Errorf("missing original CPU approval")
	}
	ref := proof.OwnerReferences[0]
	if ref.UID != selection.UID || ref.APIVersion != "v1" || ref.Kind != "ConfigMap" || ref.Name != selection.Name {
		return empty, fmt.Errorf("CPU approval belongs to another platform selection")
	}
	var a CPUApproval
	raw := []byte(proof.Data[CPUApprovalKey])
	if control.UnmarshalObject(raw, &a) != nil || a.Check(now, uid, s) != nil {
		return empty, fmt.Errorf("invalid CPU approval")
	}
	// The Worker and Reader use the same SDK. Require its canonical encoding,
	// including nested Runner fields, to reject unknown keys and lossy coercion.
	if canonical, err := json.Marshal(a); err != nil || string(canonical) != string(raw) {
		return empty, fmt.Errorf("noncanonical CPU approval")
	}
	return CPUAuthority{Active: true, Instance: a.Instance, Intent: a.Accepted, Runner: a.Runner, LedgerOrigin: a.LedgerOrigin}, nil
}

// CPUCheck is read-only. All GETs must use the original, budgeted sampling
// context. Its result is local to a single CPU observation, never a CAS permit.
type CPUCheck func(context.Context) (CPUAuthority, string, error)

// CPUVerifier captures only immutable input on the serial Owner loop. The
// asynchronous read never touches Reader.uid while Read refreshes selection.
func (r *Reader) CPUVerifier(generation control.Uint64, digest string) CPUCheck {
	if r == nil || r.uid == "" || generation == 0 || digest == "" {
		return nil
	}
	binding, uid, ns, client := r.binding, r.uid, r.namespace, r.core
	return func(ctx context.Context) (CPUAuthority, string, error) {
		cms := client.ConfigMaps(ns)
		proof, err := cms.Get(ctx, CPUApprovalName(uid, generation), metav1.GetOptions{})
		if err != nil {
			return CPUAuthority{}, "", fmt.Errorf("original CPU approval unavailable")
		}
		// Read selection last. Revocation, suspension, replacement and newer
		// selection versions supersede even a valid immutable approval.
		selected, err := cms.Get(ctx, Name(string(binding.VMUID)), metav1.GetOptions{})
		if err != nil || ctx.Err() != nil {
			return CPUAuthority{}, "", fmt.Errorf("original CPU selection unavailable")
		}
		a, err := decodeCPUApproval(time.Now(), selected, proof, binding, ns, uid, digest)
		if err != nil {
			return CPUAuthority{}, "", err
		}
		return a, string(proof.UID), nil
	}
}
