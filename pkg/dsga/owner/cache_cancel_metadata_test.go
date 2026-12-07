package owner

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"sync"
	"testing"
	"time"

	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
	"github.com/neondatabase/autoscaling/pkg/dsga/compute"
	"github.com/neondatabase/autoscaling/pkg/dsga/journal"
	"github.com/neondatabase/autoscaling/pkg/dsga/pgexec"
	"github.com/neondatabase/autoscaling/pkg/dsga/resourceguard"
	"github.com/stretchr/testify/require"
)

type cacheMetadataPeer struct {
	mu      sync.Mutex
	calls   []string
	ready   bool
	floor   control.Uint64
	mode    string
	entered chan struct{}
	exited  chan struct{}
}

// 真实 Session/client-go、typed Store、SDK 与 TLS；Root/PG/预算为明确 peer。
// 原 C3 Model 来自公开状态转换，所有外层未知在管理动作后逐字段保持。
func withCacheMetadataOwner(t *testing.T, mode string, verify func(context.Context, *Session, *ResourceWorker, *cacheMetadataPeer, resourceguard.ClientConfig, control.Key)) {
	t.Helper()
	m, command, fact := cacheMetadataModelFixture(t)
	api, store, coord := newAPI(t)
	cacheMetadataSeedModel(t, api, m)
	peer := &cacheMetadataPeer{floor: m.Owner.Epoch, mode: mode, entered: make(chan struct{}), exited: make(chan struct{})}
	root := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer cache-metadata-fixture" {
			t.Error("missing authenticated Session credential")
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		peer.mu.Lock()
		defer peer.mu.Unlock()
		peer.calls = append(peer.calls, r.URL.Path)
		switch r.URL.Path {
		case "/dsg/v1/resource/state":
			if !peer.ready {
				if mode == "initial-502" {
					w.WriteHeader(http.StatusBadGateway)
				} else {
					w.WriteHeader(http.StatusConflict)
				}
				return
			}
			if mode == "post-state-error" {
				w.WriteHeader(http.StatusBadGateway)
				return
			}
			c := command.CacheBeforePG.Root.Command
			birth := command.CacheBeforePG.BeforeRoot.Birth
			v := resourceguard.View{ProtocolVersion: 1, Identity: c.Identity, IssuerFloorEpoch: peer.floor,
				NormalQuotaProtocolVersion: 3, CacheCancellationProtocolVersion: 1, ArrayAuthorityProtocolVersion: 1,
				Bootstrap: command.CacheBeforePG.BeforeRoot.Bootstrap, BootstrapApplied: true,
				Original: &c, Held: &c, Applied: true, Birth: &birth, Actual: fact.Actual}
			if mode == "missing-capability" {
				v.CacheCancellationProtocolVersion = 0
			}
			require.NoError(t, v.Validate())
			pgReply(w, v)
		case "/dsg/v1/resource/fence":
			var f resourceguard.FenceRequest
			if json.NewDecoder(r.Body).Decode(&f) != nil || f.Identity != command.CacheBeforePG.Root.Command.Identity || f.IssuerEpoch <= command.CacheBeforePG.Root.Command.IssuerEpoch {
				t.Error("Fence lost same original Guest and higher Session epoch")
				w.WriteHeader(http.StatusConflict)
				return
			}
			if mode == "fence-error" {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			peer.floor = f.IssuerEpoch
			pgReply(w, f.Identity)
		case "/dsg/v1/resource/normal-recover":
			var v resourceguard.NormalQuotaEnvelope
			if json.NewDecoder(r.Body).Decode(&v) != nil || !reflect.DeepEqual(v, command.CacheBeforePG.Root) || peer.floor <= v.Command.IssuerEpoch {
				t.Error("metadata RPC changed original envelope or preceded Fence")
				w.WriteHeader(http.StatusConflict)
				return
			}
			first := !peer.ready
			peer.ready = true
			if mode == "caller-cancel" {
				close(peer.entered)
				<-r.Context().Done()
				close(peer.exited)
				return
			}
			if mode == "recover-reply-lost" && first {
				w.WriteHeader(http.StatusBadGateway)
				return
			}
			if mode == "rv-after-recover" {
				api.mu.Lock()
				api.vmVersion++
				api.vm.ResourceVersion = fmt.Sprintf("vm-rv-%d", api.vmVersion)
				api.mu.Unlock()
			}
			pgReply(w, fact)
		default:
			t.Errorf("metadata stage reached forbidden Root/PG/cap action %s", r.URL.Path)
			w.WriteHeader(http.StatusForbidden)
		}
	}))
	t.Cleanup(root.Close)
	roots := x509.NewCertPool()
	roots.AddCert(root.Certificate())
	transport := &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots}}
	t.Cleanup(transport.CloseIdleConnections)
	cfg := resourceguard.ClientConfig{BaseURL: root.URL, Identity: resourceguard.Identity{VMUID: m.VMUID, ComputeInstanceID: m.Active.Request.Key.Instance.ComputeInstanceID},
		Timeout: 15 * time.Second, Transport: transport, Token: func(context.Context) (string, error) { return "cache-metadata-fixture", nil }}
	// This fixture deliberately decodes and validates a large, real C3 journal
	// for each typed API and credential check. On the two-CPU race runner, the
	// fixture needs time to reach the intended action before test cancellation.
	// The caller-cancellation case still explicitly cancels while Root is blocked.
	elector, err := New(coord, store, DefaultOptions())
	require.NoError(t, err)
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	err = elector.Run(ctx, func(ctx context.Context, session *Session) error {
		require.Greater(t, session.Actor().Epoch, m.Owner.Epoch)
		if mode == "initial-502" {
			_, err := session.NewResourceRecoveryWorker(ctx, cfg)
			require.Error(t, err)
			peer.mu.Lock()
			require.Equal(t, []string{"/dsg/v1/resource/state"}, peer.calls)
			peer.mu.Unlock()
			return nil
		}
		// 普通构造保留既有拒门；只有专门 recovery 构造可持有受限等待。
		_, err := session.NewResourceWorker(ctx, cfg)
		require.Error(t, err)
		resources, err := session.NewResourceRecoveryWorker(ctx, cfg)
		require.NoError(t, err)
		defer resources.CloseIdleConnections()
		require.True(t, resources.cacheMetadataPending.Load())
		pending, err := resources.PrepareRetainedPGRecovery(ctx)
		require.NoError(t, err)
		require.False(t, pending)
		var pgCalls int
		pgConfig := compute.Config{BaseURL: root.URL, Instance: m.Active.Request.Key.Instance, IssuerEpoch: session.Actor().Epoch,
			Timeout: time.Second, Transport: transport, Token: func(context.Context) (string, error) { pgCalls++; return "unused", nil }}
		_, err = session.NewPGWorker(ctx, pgConfig, resources)
		require.ErrorContains(t, err, "metadata must be confirmed before PG discovery")
		require.Zero(t, pgCalls)
		peer.mu.Lock()
		for _, action := range peer.calls {
			require.Equal(t, "/dsg/v1/resource/state", action, "constructor没有Fence或Recover")
		}
		peer.mu.Unlock()
		verify(ctx, session, resources, peer, cfg, m.Active.Request.Key)
		return nil
	})
	require.NoError(t, err)
}

func cacheMetadataCommand(e *ControlEndpoint, key control.Key) control.CoordinationCommand {
	instance, epoch := e.Binding()
	return control.CoordinationCommand{ProtocolVersion: 1, Instance: control.CoordinationBinding(instance), ExpectedOwnerEpoch: epoch, Action: control.CoordinationConfirmCacheCancelDurability, Key: &key}
}

func TestCacheMetadataRecoveryRetirementKeepsQueuedReply(t *testing.T) {
	ctx := context.Background()
	e := &ControlEndpoint{session: &Session{ctx: ctx}, done: make(chan struct{})}
	close(e.done)
	result := make(chan controlReply, 1)
	want := CoordinationResult{Progress: pgexec.AwaitingFact, OwnerEpoch: 8}
	for range 64 {
		result <- controlReply{value: want}
		got, err := e.awaitControlReply(ctx, result)
		require.NoError(t, err)
		require.Equal(t, want, got)
	}
	_, err := e.awaitControlReply(ctx, result)
	require.ErrorIs(t, err, ErrControlUnavailable)
}

func TestCacheMetadataOwnerExplicitConfirmationPreservesOuterUnknown(t *testing.T) {
	withCacheMetadataOwner(t, "success", func(ctx context.Context, session *Session, resources *ResourceWorker, peer *cacheMetadataPeer, _ resourceguard.ClientConfig, key control.Key) {
		before, err := session.store.Load(ctx)
		require.NoError(t, err)
		pending := resources.client.Pending()
		require.NotNil(t, pending)
		e := resources.NewRecoveryControlEndpoint()
		loop, stop := context.WithCancel(ctx)
		defer stop()
		done := make(chan error, 1)
		go func() { done <- e.RunResourceRecovery(loop, 5*time.Millisecond) }()
		read := cacheMetadataCommand(e, key)
		read.Action, read.Key = control.CoordinationResourceState, nil
		_, err = e.Submit(ctx, read)
		require.Error(t, err, "409仍未知，普通状态查询不代替显式恢复")
		peer.mu.Lock()
		for _, call := range peer.calls {
			require.Equal(t, "/dsg/v1/resource/state", call)
		}
		peer.mu.Unlock()
		result, err := e.Submit(ctx, cacheMetadataCommand(e, key))
		require.NoError(t, err)
		require.Equal(t, pgexec.AwaitingFact, result.Progress)
		require.NotNil(t, result.CacheMetadataEvidence)
		require.Equal(t, *pending, result.CacheMetadataEvidence.Command)
		require.NoError(t, <-done)
		require.False(t, resources.cacheMetadataPending.Load())
		after, err := session.store.Load(ctx)
		require.NoError(t, err)
		require.Equal(t, before.ResourceVersion(), after.ResourceVersion())
		require.Equal(t, before.State(), after.State(), "metadata不完成Cleanup、CapacityHeld或服务开放")
		require.Equal(t, journal.Unconfirmed, after.State().Active.Cleanup.Phase)
		peer.mu.Lock()
		defer peer.mu.Unlock()
		var writes []string
		for _, call := range peer.calls {
			if call != "/dsg/v1/resource/state" {
				writes = append(writes, call)
			}
		}
		require.Equal(t, []string{"/dsg/v1/resource/fence", "/dsg/v1/resource/normal-recover"}, writes)
	})
}

func TestCacheMetadataOwnerFailureRetainsOriginalSDKAndFullWAL(t *testing.T) {
	for _, mode := range []string{"fence-error", "recover-reply-lost", "rv-after-recover", "post-state-error", "missing-capability"} {
		t.Run(mode, func(t *testing.T) {
			withCacheMetadataOwner(t, mode, func(ctx context.Context, session *Session, resources *ResourceWorker, peer *cacheMetadataPeer, _ resourceguard.ClientConfig, key control.Key) {
				before, err := session.store.Load(ctx)
				require.NoError(t, err)
				original := resources.client.Pending()
				e := resources.NewRecoveryControlEndpoint()
				loop, stop := context.WithCancel(ctx)
				done := make(chan error, 1)
				go func() { done <- e.RunResourceRecovery(loop, 5*time.Millisecond) }()
				_, err = e.Submit(ctx, cacheMetadataCommand(e, key))
				require.Error(t, err)
				stop()
				require.ErrorIs(t, <-done, context.Canceled)
				require.True(t, resources.cacheMetadataPending.Load())
				require.Equal(t, original, resources.client.Pending(), "丢回复或后验失败不清SDK原pending")
				after, err := session.store.Load(ctx)
				require.NoError(t, err)
				require.Equal(t, before.State(), after.State(), "原父预算/Outer unknown保留")
				peer.mu.Lock()
				defer peer.mu.Unlock()
				var writes []string
				for _, call := range peer.calls {
					if call != "/dsg/v1/resource/state" {
						writes = append(writes, call)
					}
				}
				want := []string{"/dsg/v1/resource/fence"}
				if mode != "fence-error" {
					want = append(want, "/dsg/v1/resource/normal-recover")
				}
				require.Equal(t, want, writes, "失败不自动恢复或调用cap writer")
			})
		})
	}
}

func TestCacheMetadataOwnerRejectsOtherOriginalBeforeRootWrite(t *testing.T) {
	withCacheMetadataOwner(t, "success", func(ctx context.Context, session *Session, resources *ResourceWorker, peer *cacheMetadataPeer, _ resourceguard.ClientConfig, key control.Key) {
		e := resources.NewRecoveryControlEndpoint()
		loop, stop := context.WithCancel(ctx)
		done := make(chan error, 1)
		go func() { done <- e.RunResourceRecovery(loop, 5*time.Millisecond) }()
		for _, mode := range []string{"other-key", "other-boot", "old-owner", "held-repair"} {
			c := cacheMetadataCommand(e, key)
			switch mode {
			case "other-key":
				c.Key.Revision++
			case "other-boot":
				c.Key.Instance.PGBootID++
			case "old-owner":
				c.ExpectedOwnerEpoch--
			case "held-repair":
				c.Action, c.Key, c.Selector = control.CoordinationRepairHeld, nil, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
			}
			_, err := e.Submit(ctx, c)
			require.Error(t, err, mode)
		}
		stop()
		require.ErrorIs(t, <-done, context.Canceled)
		peer.mu.Lock()
		defer peer.mu.Unlock()
		for _, call := range peer.calls {
			require.Equal(t, "/dsg/v1/resource/state", call)
		}
		require.True(t, resources.cacheMetadataPending.Load())
	})
}

func TestCacheMetadataOwnerDoesNotAdoptNonConflictRootFailure(t *testing.T) {
	withCacheMetadataOwner(t, "initial-502", func(context.Context, *Session, *ResourceWorker, *cacheMetadataPeer, resourceguard.ClientConfig, control.Key) {
		t.Fatal("unreachable")
	})
}

func TestCacheMetadataOwnerLostReplyRequiresExplicitSameKeyConfirmation(t *testing.T) {
	withCacheMetadataOwner(t, "recover-reply-lost", func(ctx context.Context, session *Session, resources *ResourceWorker, peer *cacheMetadataPeer, _ resourceguard.ClientConfig, key control.Key) {
		before, err := session.store.Load(ctx)
		require.NoError(t, err)
		e := resources.NewRecoveryControlEndpoint()
		loop, stop := context.WithCancel(ctx)
		defer stop()
		done := make(chan error, 1)
		go func() { done <- e.RunResourceRecovery(loop, 5*time.Millisecond) }()
		command := cacheMetadataCommand(e, key)
		_, err = e.Submit(ctx, command)
		require.Error(t, err)
		require.True(t, resources.cacheMetadataPending.Load())
		require.NotNil(t, resources.client.NormalQuotaPending())
		read := command.Clone()
		read.Action, read.Key = control.CoordinationResourceState, nil
		observed, err := e.Submit(ctx, read)
		require.NoError(t, err, "健康读仍只用于观察")
		require.True(t, resources.cacheMetadataPending.Load(), "一次健康读不能退出原显式管理阶段")
		require.NotEmpty(t, observed.HeldSourceSHA256)
		_, err = resources.RepairHeld(ctx, observed.HeldSourceSHA256)
		require.ErrorIs(t, err, resourceguard.ErrUnknown, "公开资源SDK也必须拒绝受限阶段cap写")
		peer.mu.Lock()
		var recovered int
		for _, path := range peer.calls {
			if path == "/dsg/v1/resource/normal-recover" {
				recovered++
			}
		}
		peer.mu.Unlock()
		require.Equal(t, 1, recovered, "轮询和read不会隐式重放metadata确认")
		result, err := e.Submit(ctx, command)
		require.NoError(t, err)
		require.NotNil(t, result.CacheMetadataEvidence)
		require.NoError(t, <-done)
		after, err := session.store.Load(ctx)
		require.NoError(t, err)
		require.Equal(t, before.State(), after.State())
		require.Equal(t, before.ResourceVersion(), after.ResourceVersion())
	})
}

func TestCacheMetadataOwnerCallerCancellationJoinsOriginalIO(t *testing.T) {
	withCacheMetadataOwner(t, "caller-cancel", func(ctx context.Context, session *Session, resources *ResourceWorker, peer *cacheMetadataPeer, _ resourceguard.ClientConfig, key control.Key) {
		before, err := session.store.Load(ctx)
		require.NoError(t, err)
		pending := resources.client.Pending()
		e := resources.NewRecoveryControlEndpoint()
		loop, stop := context.WithCancel(ctx)
		defer stop()
		done := make(chan error, 1)
		go func() { done <- e.RunResourceRecovery(loop, 5*time.Millisecond) }()
		call, abort := context.WithCancel(ctx)
		defer abort()
		reply := make(chan error, 1)
		go func() { _, err := e.Submit(call, cacheMetadataCommand(e, key)); reply <- err }()
		select {
		case <-peer.entered:
		case <-ctx.Done():
			t.Fatal("original metadata call did not start")
		}
		abort()
		require.ErrorIs(t, <-reply, context.Canceled)
		stop()
		require.ErrorIs(t, <-done, context.Canceled)
		select {
		case <-peer.exited:
		case <-time.After(time.Second):
			t.Fatal("original HTTP call did not exit after cancellation")
		}
		require.True(t, resources.cacheMetadataPending.Load())
		require.Equal(t, pending, resources.client.Pending())
		after, err := session.store.Load(ctx)
		require.NoError(t, err)
		require.Equal(t, before.State(), after.State())
	})
}
