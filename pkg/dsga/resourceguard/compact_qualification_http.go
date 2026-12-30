package resourceguard

import (
	"context"
	"encoding/json"
)

func (h *resourceHTTP) attachCompactGuestQualification(ctx context.Context, state *View) error {
	// 仍按原约定附带可选证明。单独保留来源错误，供状态读在截止时判别并发故障。
	var sourceErr error
	reason := "backend_unsupported"
	if reader, ok := h.guard.(interface {
		InspectCompactGuestQualification(context.Context) (CompactGuestQualification, error)
	}); ok {
		// matchView cannot accept a pre-birth, modified, or held state.
		// Avoid acquiring the same journal again for an impossible join.
		if _, native := h.guard.(*Guard); native && !compactProofCandidate(state) {
			state.GuestQualificationUnavailable = &GuestQualificationUnavailable{ProtocolVersion: 1, Reason: "original_source_unconfirmed"}
			return ErrUnknown
		}
		proof, err := reader.InspectCompactGuestQualification(ctx)
		sourceErr = err
		reason = "original_source_unconfirmed"
		if err == nil {
			reason = "source_changed_during_collection"
			sourceErr = proof.matchView(*state)
			if sourceErr == nil {
				state.CompactGuestQualification = &proof
				raw, sizeErr := json.Marshal(state)
				if sizeErr != nil || len(raw) > 32*1024 {
					state.CompactGuestQualification = nil
					reason = "response_size_limit"
				} else {
					reason = ""
				}
			}
		}
	}
	if reason != "" {
		state.GuestQualificationUnavailable = &GuestQualificationUnavailable{ProtocolVersion: 1, Reason: reason}
	}
	return sourceErr
}
