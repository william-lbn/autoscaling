package main

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/neondatabase/autoscaling/pkg/dsga/budget"
	"github.com/neondatabase/autoscaling/pkg/dsga/journal"
	"github.com/neondatabase/autoscaling/pkg/dsga/qualificationissuer"
	"k8s.io/client-go/rest"
)

func recoveryConfig() qualificationissuer.Config {
	return qualificationissuer.Config{ProtocolVersion: 1, Binding: journal.Binding{Namespace: "site", Name: "vm", VMUID: "vm-uid", Incarnation: strings.Repeat("a", 32)}, NodeName: "worker", NodeUID: "node-uid", ReportSHA256: strings.Repeat("b", 64), TimeoutSeconds: 1}
}
func TestAutomaticPublicationRecoversOnlyOriginalReturnedUID(t *testing.T) {
	c := recoveryConfig()
	ref := budget.ObjectRef{Name: "dsga-q-" + c.ReportSHA256[:56], UID: "original-created-uid"}
	calls, creates := 0, 0
	result, err := publishAutomaticWithInterval(context.Background(), c, false, func(ctx context.Context, next qualificationissuer.Config) (qualificationissuer.Result, error) {
		calls++
		if next.ResumeClaimUID == "" {
			creates++
			return qualificationissuer.Result{}, &qualificationissuer.Unconfirmed{Claim: ref, Err: fmt.Errorf("original platform sources changed after publication")}
		}
		if next.ResumeClaimUID != ref.UID || next.ReportSHA256 != c.ReportSHA256 || next.Binding != c.Binding {
			t.Fatal("recovery changed original input")
		}
		if calls == 2 {
			return qualificationissuer.Result{}, fmt.Errorf("original platform sources changed before publication")
		}
		return qualificationissuer.Result{Source: budget.QualificationSource{Claim: ref, SHA256: strings.Repeat("c", 64)}, ReportSHA256: c.ReportSHA256}, nil
	}, time.Millisecond)
	if err != nil || creates != 1 || calls != 3 || result.Source.Claim != ref {
		t.Fatalf("original publication not reconciled: creates=%d calls=%d err=%v", creates, calls, err)
	}
}
func TestAutomaticPublicationNeverAdoptsUnknownCreateIdentity(t *testing.T) {
	for _, ref := range []budget.ObjectRef{{Name: "dsga-q-" + strings.Repeat("b", 56)}, {Name: "foreign", UID: "foreign-uid"}} {
		calls := 0
		_, err := publishAutomaticWithInterval(context.Background(), recoveryConfig(), false, func(context.Context, qualificationissuer.Config) (qualificationissuer.Result, error) {
			calls++
			return qualificationissuer.Result{}, &qualificationissuer.Unconfirmed{Claim: ref, Err: errors.New("unknown create")}
		}, time.Millisecond)
		if err == nil || calls != 1 {
			t.Fatal("unknown CREATE was replayed or adopted")
		}
	}
}
func TestAutomaticPublicationRetainsOriginalOnRecoveryDrift(t *testing.T) {
	c := recoveryConfig()
	ref := budget.ObjectRef{Name: "dsga-q-" + c.ReportSHA256[:56], UID: "original"}
	calls := 0
	_, err := publishAutomaticWithInterval(context.Background(), c, false, func(context.Context, qualificationissuer.Config) (qualificationissuer.Result, error) {
		calls++
		if calls == 1 {
			return qualificationissuer.Result{}, &qualificationissuer.Unconfirmed{Claim: ref, Err: errors.New("unknown")}
		}
		return qualificationissuer.Result{Source: budget.QualificationSource{Claim: budget.ObjectRef{Name: ref.Name, UID: "replacement"}}, ReportSHA256: c.ReportSHA256}, nil
	}, time.Millisecond)
	var unknown *qualificationissuer.Unconfirmed
	if !errors.As(err, &unknown) || unknown.Claim != ref || calls != 2 {
		t.Fatal("recovery accepted replacement identity or lost original")
	}
}
func TestAutomaticPublicationUsesOneBoundedRecoveryContext(t *testing.T) {
	c := recoveryConfig()
	ref := budget.ObjectRef{Name: "dsga-q-" + c.ReportSHA256[:56], UID: "original"}
	ctx, cancel := context.WithCancel(context.Background())
	calls := 0
	_, err := publishAutomaticWithInterval(ctx, c, false, func(ctx context.Context, next qualificationissuer.Config) (qualificationissuer.Result, error) {
		calls++
		cancel()
		return qualificationissuer.Result{}, &qualificationissuer.Unconfirmed{Claim: ref, Err: errors.New("original platform sources changed after publication")}
	}, time.Second)
	var unknown *qualificationissuer.Unconfirmed
	if !errors.As(err, &unknown) || unknown.Claim != ref || !errors.Is(err, context.Canceled) || calls != 1 {
		t.Fatal("cancelled original recovery was extended or lost")
	}
}
func TestQualifierReadDefaultsRespectExplicitLimits(t *testing.T) {
	defaults := &rest.Config{}
	configureQualifierReads(defaults)
	if defaults.QPS <= 0 || defaults.Burst <= 0 {
		t.Fatal("unbounded read defaults")
	}
	explicit := &rest.Config{QPS: 7, Burst: 11}
	configureQualifierReads(explicit)
	if explicit.QPS != 7 || explicit.Burst != 11 {
		t.Fatal("explicit client policy changed")
	}
}

func TestAutomaticPublicationRetriesOnlyProvenPreCreateSourceDrift(t *testing.T) {
	c := recoveryConfig()
	calls := 0
	_, err := publishAutomaticWithInterval(context.Background(), c, false, func(ctx context.Context, next qualificationissuer.Config) (qualificationissuer.Result, error) {
		calls++
		if next.ResumeClaimUID != "" || next != c {
			t.Fatal("pre-create retry changed original inputs")
		}
		if calls < 3 {
			return qualificationissuer.Result{}, qualificationissuer.ErrSourcesChangedBeforePublication
		}
		return qualificationissuer.Result{ReportSHA256: c.ReportSHA256}, nil
	}, time.Millisecond)
	if err != nil || calls != 3 {
		t.Fatalf("proven no-write read was not bounded/retried: calls=%d err=%v", calls, err)
	}
}
func TestAutomaticPublicationDoesNotRetryUnconfirmedCreateWithPreCreateCause(t *testing.T) {
	calls := 0
	c := recoveryConfig()
	_, err := publishAutomaticWithInterval(context.Background(), c, false, func(context.Context, qualificationissuer.Config) (qualificationissuer.Result, error) {
		calls++
		return qualificationissuer.Result{}, &qualificationissuer.Unconfirmed{Claim: budget.ObjectRef{Name: "dsga-q-" + c.ReportSHA256[:56]}, Err: qualificationissuer.ErrSourcesChangedBeforePublication}
	}, time.Millisecond)
	if err == nil || calls != 1 {
		t.Fatal("unknown CREATE identity replayed")
	}
}
func TestAutomaticPreCreateReadHonorsCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	calls := 0
	_, err := publishAutomaticWithInterval(ctx, recoveryConfig(), false, func(context.Context, qualificationissuer.Config) (qualificationissuer.Result, error) {
		calls++
		cancel()
		return qualificationissuer.Result{}, qualificationissuer.ErrSourcesChangedBeforePublication
	}, time.Second)
	var unknown *qualificationissuer.Unconfirmed
	if calls != 1 || !errors.Is(err, context.Canceled) || errors.As(err, &unknown) {
		t.Fatal("no-write cancellation extended or mislabeled")
	}
}

func TestAutomaticAllocationRecoveryIsBoundToOriginalClaim(t *testing.T) {
	c := recoveryConfig()
	q := budget.ObjectRef{Name: "dsga-q-" + c.ReportSHA256[:56], UID: "base-uid"}
	aq := budget.ObjectRef{Name: "dsga-aq-" + c.ReportSHA256[:55], UID: "allocation-uid"}
	missing := budget.ObjectRef{Name: aq.Name}
	foreign := budget.ObjectRef{Name: "dsga-aq-" + strings.Repeat("c", 55), UID: aq.UID}
	replaced := budget.ObjectRef{Name: aq.Name, UID: "replacement-uid"}
	for _, tc := range []struct {
		name       string
		allocation bool
		created    budget.ObjectRef
		recovered  budget.ObjectRef
		report     string
		calls      int
		success    bool
	}{
		{"allocation", true, aq, aq, c.ReportSHA256, 3, true},
		{"base", false, q, q, c.ReportSHA256, 3, true},
		{"missing UID", true, missing, aq, c.ReportSHA256, 1, false},
		{"wrong report", true, foreign, aq, c.ReportSHA256, 1, false},
		{"base as allocation", true, q, aq, c.ReportSHA256, 1, false},
		{"allocation as base", false, aq, q, c.ReportSHA256, 1, false},
		{"replacement UID", true, aq, replaced, c.ReportSHA256, 3, false},
		{"changed report", true, aq, aq, strings.Repeat("d", 64), 3, false},
	} {
		calls, creates := 0, 0
		result, err := publishAutomaticWithInterval(context.Background(), c, tc.allocation, func(_ context.Context, next qualificationissuer.Config) (qualificationissuer.Result, error) {
			calls++
			if calls == 1 {
				if next != c {
					t.Fatalf("%s: unexpected first input", tc.name)
				}
				creates++
				return qualificationissuer.Result{}, &qualificationissuer.Unconfirmed{Claim: tc.created, Err: errors.New("original platform sources changed after publication")}
			}
			resume := c
			resume.ResumeClaimUID = tc.created.UID
			if calls > tc.calls || next != resume || next.ResumeClaimUID == "" {
				t.Fatalf("%s: retried without the exact original UID and inputs", tc.name)
			}
			if calls == 2 {
				return qualificationissuer.Result{}, qualificationissuer.ErrSourcesChangedBeforePublication
			}
			return qualificationissuer.Result{Source: budget.QualificationSource{Claim: tc.recovered}, ReportSHA256: tc.report}, nil
		}, 0)
		if calls != tc.calls || creates != 1 || (err == nil) != tc.success {
			t.Fatalf("%s: calls=%d creates=%d err=%v", tc.name, calls, creates, err)
		}
		if tc.success {
			if result.Source.Claim != tc.created || result.ReportSHA256 != c.ReportSHA256 {
				t.Fatal(tc.name, "lost the original reference")
			}
		} else {
			var u *qualificationissuer.Unconfirmed
			if !errors.As(err, &u) || u.Claim != tc.created || result.Source.Claim.UID != "" {
				t.Fatal(tc.name, "unconfirmed claim was lost or returned as usable")
			}
		}
	}
}
