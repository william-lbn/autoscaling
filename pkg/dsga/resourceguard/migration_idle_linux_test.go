//go:build linux

package resourceguard

import (
	"context"
	"encoding/json"
	"errors"
	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
	"github.com/stretchr/testify/require"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// array/pin和kernel来源为明确模型；同一生产Root observer的flock、原quota/handoff
// WAL/durable/inode、HTTP/TLS/Ed25519及零写故障边界真实。不冒充生产Guest/B6资格。
func migrationIdleModelArray(*Guard, *lockedState, *record) (migrationIdleArrayStamp, error) {
	return migrationIdleArrayStamp{strings.Repeat("21", 32), strings.Repeat("32", 32), strings.Repeat("43", 32), 7, 1}, nil
}
func migrationIdleModelRead(g *Guard) (MigrationIdleReadback, error) {
	var v MigrationIdleReadback
	e := g.withRecord(context.Background(), func(r *record, s *lockedState) error {
		var e error
		v, e = g.observeMigrationIdleLocked(context.Background(), s, r, migrationIdleModelArray)
		return e
	})
	return v, e
}
func migrationIdleDisk(t *testing.T, dir string) map[string]string {
	t.Helper()
	entries, e := os.ReadDir(dir)
	require.NoError(t, e)
	m := map[string]string{}
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		raw, e := os.ReadFile(filepath.Join(dir, entry.Name()))
		require.NoError(t, e)
		m[entry.Name()] = string(raw)
	}
	return m
}
func migrationIdleHandoff(t *testing.T) (*handoffFixture, MigrationIdleReadback) {
	t.Helper()
	f := newHandoffFixture(t)
	_, e := f.run(context.Background(), f.q.auth, "apply", normalQuotaHandoffDiskIO())
	require.NoError(t, e)
	v, e := migrationIdleModelRead(f.q.f.g)
	require.NoError(t, e)
	require.NoError(t, v.Validate())
	return f, v
}

func TestMigrationIdleOriginalHandoffReadonly(t *testing.T) {
	f, v := migrationIdleHandoff(t)
	before := migrationIdleDisk(t, f.q.f.dir)
	writes := len(f.k.quotaWrites)
	again, e := migrationIdleModelRead(f.q.f.g)
	require.NoError(t, e)
	require.Equal(t, v, again)
	require.Equal(t, before, migrationIdleDisk(t, f.q.f.dir))
	require.Len(t, f.k.quotaWrites, writes)
	require.False(t, v.VMMigrationPermit)
	require.False(t, v.VMShrinkPermit)
	raw, e := json.Marshal(v)
	require.NoError(t, e)
	var parsed MigrationIdleReadback
	require.NoError(t, json.Unmarshal(raw, &parsed))
	require.Equal(t, v, parsed)
	for _, field := range []string{"digest", "floor", "boot", "permit", "protocol"} {
		t.Run(field, func(t *testing.T) {
			n := v
			switch field {
			case "digest":
				n.RootRecordSHA256 = strings.Repeat("54", 32)
			case "floor":
				n.IssuerFloorEpoch++
			case "boot":
				n.PGBootID++
			case "permit":
				n.VMMigrationPermit = true
			case "protocol":
				n.NormalQuotaProtocolVersion = 2
			}
			require.Error(t, n.Validate())
		})
	}
}
func TestMigrationIdleUnknownIsReadonly(t *testing.T) {
	for _, name := range []string{"generic-visible-applied", "new-guard-no-handoff-witness", "lost-handoff-witness", "huge-pending", "actual-drift", "birth-drift", "array-unavailable"} {
		t.Run(name, func(t *testing.T) {
			var f *handoffFixture
			if name == "generic-visible-applied" {
				f = newHandoffFixture(t)
			} else {
				f, _ = migrationIdleHandoff(t)
			}
			g := f.q.f.g
			switch name {
			case "new-guard-no-handoff-witness":
				g = &Guard{config: g.config, kernel: g.kernel}
			case "lost-handoff-witness":
				normalQuotaHandoffJournals.Delete(g)
			case "huge-pending":
				require.NoError(t, os.WriteFile(filepath.Join(f.q.f.dir, hugeArrayCgroupPending), []byte("{}"), 0600))
			case "actual-drift":
				f.k.snapshot.Parent.MemoryMaxBytes++
			case "birth-drift":
				f.k.fixtureKernel.process = nil
			}
			before := migrationIdleDisk(t, f.q.f.dir)
			writes := len(f.k.quotaWrites)
			var e error
			if name == "array-unavailable" {
				_, e = g.ObserveMigrationIdle(context.Background())
			} else {
				_, e = migrationIdleModelRead(g)
			}
			require.ErrorIs(t, e, ErrUnknown)
			if name == "generic-visible-applied" || name == "array-unavailable" {
				require.ErrorIs(t, e, ErrMigrationIdleUnsupported)
			}
			require.Equal(t, before, migrationIdleDisk(t, f.q.f.dir))
			require.Len(t, f.k.quotaWrites, writes)
		})
	}
}
func TestMigrationIdleArrayAuthorityOriginalDurability(t *testing.T) {
	for _, name := range []string{"exact", "pending", "new-journal", "replacement-inode", "foreign-birth", "future-floor"} {
		t.Run(name, func(t *testing.T) {
			s, original := arrayAuthorityWALFixture(t)
			b := &arrayGuardBinding{original: &arrayRegistryOriginal{birthRef: original.Birth}}
			disk := arrayAuthorityDiskIO()
			if name == "pending" {
				create := disk.create
				disk.create = func(s *lockedState, n string, raw []byte) error {
					if strings.HasSuffix(n, ".complete.json") {
						return errors.New("injected complete write refusal")
					}
					return create(s, n, raw)
				}
			}
			_, e := b.journal.applyLocked(context.Background(), s, original, "authorize", disk)
			if name == "pending" {
				require.ErrorIs(t, e, ErrUnknown)
			} else {
				require.NoError(t, e)
			}
			floor := original.Command.IssuerEpoch
			switch name {
			case "new-journal":
				b = &arrayGuardBinding{original: b.original}
			case "replacement-inode":
				file := filepath.Join(s.dir.Name(), arrayAuthorityName(arrayAuthorityKey(original.Command), "complete"))
				raw, e := os.ReadFile(file)
				require.NoError(t, e)
				require.NoError(t, os.WriteFile(file+".replacement", raw, 0600))
				require.NoError(t, os.Rename(file+".replacement", file))
			case "foreign-birth":
				b.original.birthRef.Nonce = strings.Repeat("65", 32)
			case "future-floor":
				floor--
			}
			before := migrationIdleDisk(t, s.dir.Name())
			digest, e := migrationIdleArrayHistoryLocked(s, b, original.Command.Identity, floor)
			if name == "exact" {
				require.NoError(t, e)
				require.True(t, physicalDigestValid(digest))
			} else {
				require.ErrorIs(t, e, ErrUnknown)
				require.Empty(t, digest)
			}
			require.Equal(t, before, migrationIdleDisk(t, s.dir.Name()))
		})
	}
}

type migrationIdleHTTPModel struct {
	resourceBackend
	result MigrationIdleReadback
	err    error
	calls  int
}

func (m *migrationIdleHTTPModel) ObserveMigrationIdle(context.Context) (MigrationIdleReadback, error) {
	m.calls++
	return m.result, m.err
}
func TestMigrationIdleActualAuthenticatedHTTPClient(t *testing.T) {
	_, v := migrationIdleHandoff(t)
	h, key, guard, _, _ := resourceHTTPFixture(t)
	h.source.Config.VMUID = v.Identity.VMUID
	h.source.Config.ComputeInstanceID = v.Identity.ComputeInstanceID
	h.source.Config.ExecutionModel = TrustedControllerExecutionModel
	h.arrayProtocolVersion = 1
	model := &migrationIdleHTTPModel{resourceBackend: guard, result: v}
	h.guard = model
	token := resourceToken(t, h, key, func(c *resourceClaims) { c.IssuerEpoch = v.IssuerFloorEpoch })
	server := httptest.NewTLSServer(h)
	defer server.Close()
	client, e := NewClient(ClientConfig{Context: context.Background(), BaseURL: server.URL, Identity: v.Identity, IssuerEpoch: v.IssuerFloorEpoch, Timeout: 2 * time.Second, Transport: server.Client().Transport.(*http.Transport), Token: func(context.Context) (string, error) { return token, nil }})
	require.NoError(t, e)
	defer client.CloseIdleConnections()
	got, e := client.ObserveMigrationIdle(context.Background())
	require.NoError(t, e)
	require.Equal(t, v, got)
	require.Equal(t, 1, model.calls)
	// 本地未知不发请求、不清源，原Root未知/假同代摘要同样不能成为idle。
	for _, name := range []string{"local-pending", "local-repair", "local-array", "local-normal", "local-busy", "root-unknown", "root-unsupported", "root-digest-drift", "root-floor-drift"} {
		t.Run(name, func(t *testing.T) {
			before := model.calls
			model.result = v
			model.err = nil
			client.mu.Lock()
			client.pending = nil
			client.repair = nil
			client.arrayPending = nil
			client.normalPending = nil
			client.busy = false
			switch name {
			case "local-pending":
				client.pending = &Command{}
			case "local-repair":
				client.repair = &HeldRepairRequest{}
			case "local-array":
				client.arrayPending = &ArrayAuthorityCommand{}
			case "local-normal":
				client.normalPending = &NormalQuotaEnvelope{}
			case "local-busy":
				client.busy = true
			case "root-unknown":
				model.err = ErrUnknown
			case "root-unsupported":
				model.err = errors.Join(ErrUnknown, ErrMigrationIdleUnsupported)
			case "root-digest-drift":
				model.result.RootRecordSHA256 = strings.Repeat("76", 32)
			case "root-floor-drift":
				model.result.IssuerFloorEpoch++
				model.result.RootJournalSHA256, _ = model.result.snapshotDigest()
			}
			client.mu.Unlock()
			_, e := client.ObserveMigrationIdle(context.Background())
			require.ErrorIs(t, e, ErrUnknown)
			if name == "root-unsupported" {
				require.ErrorIs(t, e, ErrMigrationIdleUnsupported)
			} else {
				require.NotErrorIs(t, e, ErrMigrationIdleUnsupported)
			}
			var ce *ClientError
			require.ErrorAs(t, e, &ce)
			require.False(t, ce.MayHaveExecuted)
			if strings.HasPrefix(name, "local-") {
				require.Equal(t, before, model.calls)
			}
			client.mu.Lock()
			if name == "local-pending" {
				require.NotNil(t, client.pending)
			}
			if name == "local-repair" {
				require.NotNil(t, client.repair)
			}
			if name == "local-array" {
				require.NotNil(t, client.arrayPending)
			}
			if name == "local-normal" {
				require.NotNil(t, client.normalPending)
			}
			client.pending = nil
			client.repair = nil
			client.arrayPending = nil
			client.normalPending = nil
			client.busy = false
			client.mu.Unlock()
		})
	}
	model.result = v
	model.err = nil
	for _, suffix := range []string{"?x=1", "?", "-alias"} {
		r := httptest.NewRequest(http.MethodGet, "/dsg/v1/resource/migration-idle"+suffix, nil)
		r.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		require.NotEqual(t, http.StatusOK, w.Code)
	}
	// 新协议的原ref3不升级Command1；旧getter按真实版本回显，不自行授予PAN3资格。
	n := v
	n.NormalQuotaProtocolVersion = 3
	n.RootJournalSHA256, _ = n.snapshotDigest()
	require.NoError(t, n.Validate())
	require.Equal(t, control.Uint64(7), n.PGBootID)
}

func TestMigrationIdleExistingLockOnly(t *testing.T) {
	for _, name := range []string{"missing", "symlink", "held"} {
		t.Run(name, func(t *testing.T) {
			f, _ := migrationIdleHandoff(t)
			g := f.q.f.g
			ctx := context.Background()
			file := filepath.Join(g.config.StateDir, "lock")
			if name == "held" {
				s, e := lockState(ctx, g.config.StateDir)
				require.NoError(t, e)
				defer s.close()
				var cancel context.CancelFunc
				ctx, cancel = context.WithTimeout(ctx, 25*time.Millisecond)
				defer cancel()
			} else {
				require.NoError(t, os.Remove(file))
				if name == "symlink" {
					require.NoError(t, os.Symlink("state.json", file))
				}
			}
			before := migrationIdleDisk(t, g.config.StateDir)
			_, e := g.ObserveMigrationIdle(ctx)
			require.ErrorIs(t, e, ErrUnknown)
			if name == "held" {
				require.ErrorIs(t, e, context.DeadlineExceeded)
			}
			require.Equal(t, before, migrationIdleDisk(t, g.config.StateDir))
			if name == "missing" {
				_, e = os.Lstat(file)
				require.True(t, os.IsNotExist(e), "readonly observation recreated lock")
			}
		})
	}
}
