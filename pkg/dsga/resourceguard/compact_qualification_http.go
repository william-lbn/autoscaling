package resourceguard

import (
	"context"
	"encoding/json"
)

func (h *resourceHTTP) attachCompactGuestQualification(ctx context.Context, state *View) {
	reason := "backend_unsupported"
	if reader, ok := h.guard.(interface {
		InspectCompactGuestQualification(context.Context) (CompactGuestQualification, error)
	}); ok {
		proof, err := reader.InspectCompactGuestQualification(ctx)
		reason = "original_source_unconfirmed"
		if err == nil {
			reason = "source_changed_during_collection"
			if proof.matchView(*state) == nil {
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
}
