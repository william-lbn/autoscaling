package vmguard

import (
	"bytes"
	"encoding/json"
	"sync/atomic"

	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
	"github.com/neondatabase/autoscaling/pkg/dsga/budget"
	"github.com/neondatabase/autoscaling/pkg/dsga/journal"
)

// A Runner can see one unchanged publication many times. Only remember
// successful deterministic checks. A hit cannot supply an observation,
// permission, command, or live identity. Callers still read the original
// claim by UID on both paths and compare the local sequence on every write.
type runnerValidation struct {
	lastPublication atomic.Pointer[verifiedPublication]
	lastCompletion  atomic.Pointer[verifiedCompletion]
}

type publicationFacts struct {
	converged     bool
	sequence      control.Uint64
	bindingAgrees bool
}

type verifiedPublication struct {
	birth Birth
	ref   budget.ObjectRef
	body  string
	facts publicationFacts
}

func retainedBirth(b Birth) Birth {
	b.InitialMode = cloneInitialMode(b.InitialMode)
	return b
}

func (c *runnerValidation) publication(body string, b Birth, ref budget.ObjectRef) (publicationFacts, error) {
	if c != nil {
		if v := c.lastPublication.Load(); v != nil && v.ref == ref && sameBirth(v.birth, b) && v.body == body {
			return v.facts, nil
		}
	}
	var p Publication
	if err := json.Unmarshal([]byte(body), &p); err != nil {
		return publicationFacts{}, err
	}
	if err := initialPublicationMatches(p, b, &ref, true); err != nil {
		return publicationFacts{}, err
	}
	facts := publicationFacts{bindingAgrees: p.BindingClaim == nil || *p.BindingClaim == ref}
	if p.State != nil {
		facts.sequence = p.State.Sequence
		facts.converged = p.InitialBootstrap != nil && p.BindingClaim != nil && p.State.Pending == nil &&
			(p.State.Last == nil || p.State.LastPublished != nil) && p.Actual != nil &&
			p.Actual.RequestedBytes == p.Actual.ActualBytes
	}
	if c != nil && facts.bindingAgrees && len(body) <= journal.MaxObservationBytes {
		c.lastPublication.Store(&verifiedPublication{birth: retainedBirth(b), ref: ref, body: body, facts: facts})
	}
	return facts, nil
}

// Only the completed, immutable boot proof is deterministic. The lifecycle
// must still re-open the stage journal and check the process, native memory,
// current backing and OS handles. Never keep caller-owned slices or pointers.
type verifiedCompletion struct {
	birth Birth
	ref   budget.ObjectRef
	proof InitialBootstrapPublication
}

func (v *verifiedCompletion) same(b Birth, ref budget.ObjectRef, p InitialBootstrapPublication) bool {
	if v == nil || v.ref != ref || !sameBirth(v.birth, b) {
		return false
	}
	a := v.proof
	return a.ProtocolVersion == p.ProtocolVersion && a.Scope == p.Scope && a.Completion == p.Completion &&
		((a.Compact == nil && p.Compact == nil) || (a.Compact != nil && p.Compact != nil && *a.Compact == *p.Compact)) &&
		bytes.Equal(a.CompletedEntryJSON, p.CompletedEntryJSON)
}
func (c *runnerValidation) completion(b Birth, ref budget.ObjectRef, p InitialBootstrapPublication) error {
	if c != nil && c.lastCompletion.Load().same(b, ref, p) {
		return nil
	}
	if err := validateInitialLifecyclePublication(b, ref, p); err != nil {
		return err
	}
	if c != nil {
		p.CompletedEntryJSON = bytes.Clone(p.CompletedEntryJSON)
		if p.Compact != nil {
			v := *p.Compact
			p.Compact = &v
		}
		c.lastCompletion.Store(&verifiedCompletion{birth: retainedBirth(b), ref: ref, proof: p})
	}
	return nil
}
