package qualificationissuer

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
	"github.com/neondatabase/autoscaling/pkg/dsga/budget"
	"github.com/neondatabase/autoscaling/pkg/dsga/journal"
	"github.com/neondatabase/autoscaling/pkg/dsga/localcontrol"
	"github.com/neondatabase/autoscaling/pkg/dsga/owner"
	"github.com/neondatabase/autoscaling/pkg/dsga/resourceguard"
	"github.com/stretchr/testify/require"
)

func ownerReadFixture(t *testing.T) (*LocalRoot, net.Listener, OwnerReadTarget, journal.Model, resourceguard.View) {
	t.Helper()
	raw, err := os.ReadFile("../journal/testdata/initial-domain.json")
	require.NoError(t, err)
	var domain struct {
		Initial budget.Initial `json:"initial"`
	}
	require.NoError(t, json.Unmarshal(raw, &domain))
	i := domain.Initial
	a := i.PGAggregate
	m, err := journal.New(i.Instance.VMUID, i.Incarnation, "private-owner")
	require.NoError(t, err)
	m, err = m.BindResource(m.Owner, a.Identity)
	require.NoError(t, err)
	m, err = m.BindPG(m.Owner, i.Instance)
	require.NoError(t, err)
	m, err = m.BindInitialBudget(m.Owner, i)
	require.NoError(t, err)
	raw, err = json.Marshal(m)
	require.NoError(t, err)
	target := OwnerReadTarget{Owner: localcontrol.OwnerBinding{ProtocolVersion: 1, Instance: control.CoordinationBinding(i.Instance), OwnerEpoch: m.Owner.Epoch}, JournalSHA256: SHA256(raw)}
	l := a.Bootstrap.Limits
	v := resourceguard.View{ProtocolVersion: 1, NormalQuotaProtocolVersion: 1, ArrayAuthorityProtocolVersion: 1, Identity: a.Identity, IssuerFloorEpoch: m.Owner.Epoch,
		Bootstrap: a.Bootstrap, BootstrapApplied: true, SystemPlacementObserved: true, Birth: &a.Birth,
		Actual: resourceguard.Evidence{ProtocolVersion: 1, Identity: a.Identity, MemoryMaxBytes: l.MemoryMaxBytes, MemoryCurrentBytes: 64 << 20,
			GuestMemTotalBytes: i.GuestUsableMemoryBytes, HugePools: l.HugePools, WholePoolUpperBytes: 16 << 20, HugeOvercommitDisabled: true, CgroupPopulated: true,
			TaskLimit: &resourceguard.TaskLimitEvidence{MaxTasks: l.PidsMaxTasks, CurrentTasks: 1},
			System:    &resourceguard.SystemEvidence{Scope: resourceguard.SystemChargedScope, MemoryMaxBytes: l.SystemMemoryMaxBytes, PID1Member: true, ProcessCount: 1},
		}}
	require.NoError(t, a.Match(v))
	dir, err := os.MkdirTemp("", "owner-")
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.Remove(dir) })
	path := filepath.Join(dir, "a.sock")
	listener, err := net.Listen("unix", path)
	require.NoError(t, err)
	t.Cleanup(func() { _ = listener.Close() })
	require.NoError(t, os.Chmod(path, 0600))
	root, err := NewLocalRoot(path, 3*time.Second)
	require.NoError(t, err)
	t.Cleanup(root.Close)
	return root, listener, target, m, v
}

func TestOwnerReadOnlyUsesBoundSerialQueries(t *testing.T) {
	root, listener, target, m, v := ownerReadFixture(t)
	b := target.Owner
	var calls atomic.Int32
	srv := &http.Server{ReadHeaderTimeout: time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		n := calls.Add(1)
		if n == 1 && r.Method == http.MethodGet && r.URL.RequestURI() == localcontrol.OwnerPath+"?vm_uid="+b.Instance.VMUID {
			_ = json.NewEncoder(w).Encode(b)
			return
		}
		action := control.CoordinationState
		reply := owner.CoordinationResult{ProtocolVersion: 1, Instance: b.Instance, OwnerEpoch: b.OwnerEpoch, State: &m}
		if n == 3 {
			action = control.CoordinationResourceState
			reply.ResourceState = &v
		}
		var cmd control.CoordinationCommand
		want := control.CoordinationCommand{ProtocolVersion: 1, Instance: b.Instance, ExpectedOwnerEpoch: b.OwnerEpoch, Action: action}
		if n < 2 || n > 4 || r.Method != http.MethodPost || r.URL.RequestURI() != localcontrol.CommandPath ||
			r.Header.Get("Content-Type") != "application/json" || json.NewDecoder(r.Body).Decode(&cmd) != nil || cmd != want {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		_ = json.NewEncoder(w).Encode(reply)
	})}
	go func() { _ = srv.Serve(listener) }()
	defer srv.Close()
	got, err := root.ReadOwnerSnapshot(context.Background(), target)
	require.NoError(t, err)
	require.EqualValues(t, 4, calls.Load())
	require.Equal(t, target.Owner, got.Owner)
	require.Equal(t, target.JournalSHA256, got.JournalSHA256)
	require.Equal(t, m.Sequence, got.Sequence)
	require.Equal(t, v.Actual.MemoryCurrentBytes, got.MemoryCurrentBytes)
	require.NotNil(t, got.InitialAggregateMatch)
	require.True(t, *got.InitialAggregateMatch)
	encoded, err := json.Marshal(got)
	require.NoError(t, err)
	for _, value := range []string{"private-owner", "postmaster_pid", "fixture-initial-bootstrap", "initial_held", "admission", "guest_boot_id"} {
		require.NotContains(t, string(encoded), value)
	}
}

func TestOwnerReadRejectsDriftAndStopsAtFirstFailure(t *testing.T) {
	root, _, target, m, v := ownerReadFixture(t)
	for _, tc := range []struct {
		name   string
		count  int
		reason string
	}{
		{"zero-boot", 0, "root_target_invalid"},
		{"different-owner", 1, "root_discovery_owner_mismatch"},
		{"service-busy", 2, "root_state_busy"},
		{"wrong-digest", 2, "root_state_journal_changed"},
		{"wrong-epoch", 3, "root_resource_owner_mismatch"},
		{"missing-view", 3, "root_resource_binding"},
		{"missing-journal", 3, "root_resource_journal_binding"},
		{"floor-changed", 3, "root_resource_binding"},
		{"journal-moved", 4, "root_repeat_journal_changed"},
		{"limits-drift", 4, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			request := target
			if tc.name == "zero-boot" {
				request.Owner.Instance.PGBootID = 0
			}
			if tc.name == "wrong-digest" {
				request.JournalSHA256 = SHA256([]byte("another journal"))
			}
			count := 0
			root.client.Transport = rootReasonTransport(func(r *http.Request) (*http.Response, error) {
				count++
				b := target.Owner
				state := m
				view := v
				reply := owner.CoordinationResult{ProtocolVersion: 1, Instance: b.Instance, OwnerEpoch: b.OwnerEpoch, State: &state}
				code := http.StatusOK
				if count == 3 {
					reply.ResourceState = &view
				}
				switch tc.name {
				case "different-owner":
					b.Instance.PGBootID++
				case "service-busy":
					if count == 2 {
						code = http.StatusTooManyRequests
					}
				case "wrong-epoch":
					if count == 3 {
						reply.OwnerEpoch++
					}
				case "missing-view":
					reply.ResourceState = nil
				case "missing-journal":
					if count == 3 {
						reply.State = nil
					}
				case "floor-changed":
					view.IssuerFloorEpoch++
				case "journal-moved":
					if count == 4 {
						state.Sequence++
					}
				case "limits-drift":
					view.Actual.MemoryMaxBytes++
				}
				var payload any = reply
				if count == 1 {
					payload = b
				}
				raw, err := json.Marshal(payload)
				require.NoError(t, err)
				return &http.Response{StatusCode: code, Header: http.Header{"Cache-Control": []string{"no-store"}}, Body: io.NopCloser(bytes.NewReader(raw))}, nil
			})
			got, err := root.ReadOwnerSnapshot(context.Background(), request)
			require.Equal(t, tc.count, count)
			if tc.reason == "" {
				require.NoError(t, err)
				require.NotNil(t, got.InitialAggregateMatch)
				require.False(t, *got.InitialAggregateMatch)
				return
			}
			require.Equal(t, tc.reason, RootReadReason(err))
			require.Equal(t, OwnerSnapshot{}, got)
		})
	}
}
