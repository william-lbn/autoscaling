package resourceguard

import (
	"context"
	"errors"
	"os"
	"testing"
)

func TestRootReadSharedOnlyWithinOneObservation(t *testing.T) {
	ctx := context.Background()
	calls := 0
	read := func(context.Context) (normalSplitInputs, error) {
		calls++
		in := normalSplitInputs{originSHA: physicalDigest([]byte{byte(calls)})}
		in.policy = NormalSplitTopologyPolicy{ProtocolVersion: 5, MemoryOriginProtocolVersion: 2, Scope: normalSplitScope,
			PhysicalProfileID: GuestHugePhysicalKernelProfileID, GuestPagePoolProtocolVersion: 1, GuestPagePoolPolicySHA256: in.originSHA,
			RuntimeDocumentSHA256: in.originSHA, ResourceSourceSHA256: in.originSHA, PrivateMemoryMaxBytes: 1 << 20,
			PrivateBaseFloorBytes: 1 << 20, InitialArraysMemoryMaxBytes: 1 << 20, PrivatePidsMaxTasks: 6}
		if calls == 2 {
			in.policy.ProtocolVersion = 4
			in.policy.PrivateBaseFloorBytes = 0
		}
		if err := in.policy.validate(); err != nil {
			t.Fatal(err)
		}
		return in, nil
	}
	for i, want := range []uint32{3, 0} {
		protocol, _, err := readStateQualification(ctx, true, read, func(call context.Context, get splitInputReader) (GuestQualificationArtifact, error) {
			in, e := get(call)
			if e != nil || in.originSHA != physicalDigest([]byte{byte(i + 1)}) {
				t.Fatal("stale or duplicate input")
			}
			return GuestQualificationArtifact{}, ErrUnknown
		})
		if protocol != want || calls != i+1 || !errors.Is(err, ErrUnknown) {
			t.Fatal(protocol, calls, err)
		}
	}
}
func TestRootReadFailureKeepsSeparateRetry(t *testing.T) {
	n := 0
	read := func(context.Context) (normalSplitInputs, error) {
		n++
		if n == 1 {
			return normalSplitInputs{}, ErrUnknown
		}
		return normalSplitInputs{originSHA: "new"}, nil
	}
	protocol, a, e := readStateQualification(context.Background(), true, read, func(ctx context.Context, get splitInputReader) (GuestQualificationArtifact, error) {
		in, err := get(ctx)
		return GuestQualificationArtifact{Scope: in.originSHA}, err
	})
	if n != 2 || protocol != 0 || e != nil || a.Scope != "new" {
		t.Fatal(n, protocol, e)
	}
}
func TestRootReadCancellationAndLockAccounting(t *testing.T) {
	c, cancel := context.WithCancel(context.Background())
	defer cancel()
	ctx, cost := startRootRead(c)
	_, _, err := readStateQualification(ctx, true, func(context.Context) (normalSplitInputs, error) {
		cancel()
		return normalSplitInputs{}, nil
	}, func(ctx context.Context, get splitInputReader) (GuestQualificationArtifact, error) {
		_, err := get(ctx)
		return GuestQualificationArtifact{}, err
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if s, e := lockState(ctx, dir); s != nil || e == nil || cost.locks.Load() != 1 {
		t.Fatal("failed lock accounting")
	}
	_, other := startRootRead(context.Background())
	if other.locks.Load() != 0 {
		t.Fatal("cross-request accounting")
	}
}

func TestRootReadOrdinaryPolicy5(t *testing.T) {
	ctx := context.Background()
	reads := 0
	legacy := false
	read := func(ctx context.Context) (normalSplitInputs, error) {
		reads++
		sha := physicalDigest([]byte{byte(reads)})
		in := normalSplitInputs{originSHA: sha}
		in.policy = NormalSplitTopologyPolicy{ProtocolVersion: 5, MemoryOriginProtocolVersion: 2, Scope: normalSplitScope,
			PhysicalProfileID: NormalSplitMetadataV1PhysicalKernelProfileID, RuntimeDocumentSHA256: sha, ResourceSourceSHA256: sha,
			PrivateMemoryMaxBytes: 1 << 20, PrivateBaseFloorBytes: 1 << 20, InitialArraysMemoryMaxBytes: 1 << 20, PrivatePidsMaxTasks: 6}
		if legacy {
			in.policy.ProtocolVersion = 4
			in.policy.PrivateBaseFloorBytes = 0
		}
		if err := in.policy.validate(); err != nil {
			t.Fatal(err)
		}
		return in, nil
	}
	qualify := func(ctx context.Context, get splitInputReader) (GuestQualificationArtifact, error) {
		in, err := get(ctx)
		return GuestQualificationArtifact{Scope: in.originSHA}, err
	}
	for _, want := range []int{1, 2, 4} {
		legacy = want == 4
		protocol, a, err := readStateQualification(ctx, false, read, qualify)
		if err != nil || reads != want || a.Scope != physicalDigest([]byte{byte(want)}) || (!legacy && protocol != 3) || (legacy && protocol != 0) {
			t.Fatal(want, reads, protocol, a.Scope, err)
		}
	}
	legacy = false
	c, cancel := context.WithCancel(ctx)
	defer cancel()
	_, _, err := readStateQualification(c, false, read, func(ctx context.Context, get splitInputReader) (GuestQualificationArtifact, error) {
		cancel()
		return qualify(ctx, get)
	})
	if !errors.Is(err, context.Canceled) || reads != 5 {
		t.Fatal(reads, err)
	}
}
