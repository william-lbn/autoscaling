package resourceguard

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
)

func TestRootStateObservationDiagnosticPreservesUnknown(t *testing.T) {
	causes := []struct {
		err  error
		want string
	}{
		{errors.Join(ErrUnknown, errAddressSpaceChurn), "process_membership_changed"},
		{fmt.Errorf("private source: %w", syscall.EINTR), "interrupted"},
		{context.DeadlineExceeded, "request_ended"},
		{errors.New("private source detail"), "source_rejected"},
	}
	for _, c := range causes {
		err := &stateObservationError{"kernel_bounds", c.err}
		if stage, reason := stateObservationDiagnostic(err); stage != "kernel_bounds" || reason != c.want || !errors.Is(err, c.err) {
			t.Fatalf("state observation stage %q, reason %q, original error retained %t", stage, reason, errors.Is(err, c.err))
		}
	}
	if stage, reason := stateObservationDiagnostic(ErrUnknown); stage != "open_original_record" || reason != "source_unconfirmed" {
		t.Fatalf("early failure classification %q / %q", stage, reason)
	}
}

// 实际Ed25519/HTTP/TLS/客户端及Mac文件锁和fsync；fixtureKernel明确不是真实
// Linux cgroup/HugeTLB，也不是K8s/TokenReview/完整预算/物理回收端到端验收。
func resourceHTTPFixture(t *testing.T) (*resourceHTTP, ed25519.PrivateKey, *Guard, *fixtureKernel, Command) {
	t.Helper()
	g, k, c := fixtureGuard(t)
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	source := sourceFixture(c)
	source.ControlPublicKey = base64.RawURLEncoding.EncodeToString(public)
	h, err := newResourceHandler(source, g)
	if err != nil {
		t.Fatal(err)
	}
	return h, private, g, k, c
}
func resourceToken(t *testing.T, h *resourceHTTP, key ed25519.PrivateKey, change func(*resourceClaims)) string {
	t.Helper()
	now := uint64(h.now().Unix())
	c := resourceClaims{Audience: "neon-dsga", Scope: "compute_ctl:dsga", ComputeID: "compute-one", VMUID: h.source.Config.VMUID, ComputeInstanceID: h.source.Config.ComputeInstanceID, IssuerEpoch: 1, Expires: now + 60, NotBefore: now - 2}
	if change != nil {
		change(&c)
	}
	header, _ := json.Marshal(map[string]string{"alg": "EdDSA", "typ": "JWT", "kid": h.kid})
	payload, _ := json.Marshal(c)
	input := base64.RawURLEncoding.EncodeToString(header) + "." + base64.RawURLEncoding.EncodeToString(payload)
	return input + "." + base64.RawURLEncoding.EncodeToString(ed25519.Sign(key, []byte(input)))
}
func resourceRequest(h http.Handler, path, token string, body []byte) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(body))
	r.Header.Set("Authorization", "Bearer "+token)
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}
func TestResourceHTTPAuthenticatesOriginalKeyScopeAndTimeBeforeWrites(t *testing.T) {
	h, key, _, k, c := resourceHTTPFixture(t)
	body, _ := json.Marshal(c)
	for name, change := range map[string]func(*resourceClaims){
		"foreign_vm":           func(c *resourceClaims) { c.VMUID = "foreign" },
		"foreign_instance":     func(c *resourceClaims) { c.ComputeInstanceID = "foreign" },
		"initialization_scope": func(c *resourceClaims) { c.Scope = "compute_ctl:dsga_initialization" },
		"wrong_audience":       func(c *resourceClaims) { c.Audience = "general" },
		"expired":              func(c *resourceClaims) { c.Expires = c.NotBefore + 1 },
		"future":               func(c *resourceClaims) { c.NotBefore += 120; c.Expires += 120 },
		"overlong_lifetime":    func(c *resourceClaims) { c.Expires = c.NotBefore + 301 },
		"zero_epoch":           func(c *resourceClaims) { c.IssuerEpoch = 0 },
	} {
		t.Run(name, func(t *testing.T) {
			w := resourceRequest(h, "/dsg/v1/resource/apply", resourceToken(t, h, key, change), body)
			if w.Code != 401 || w.Header().Get("Cache-Control") != "no-store" {
				t.Fatalf("got %d", w.Code)
			}
		})
	}
	_, foreign, _ := ed25519.GenerateKey(rand.Reader)
	for _, token := range []string{"", "unsigned", resourceToken(t, h, foreign, nil)} {
		if w := resourceRequest(h, "/dsg/v1/resource/apply", token, body); w.Code != 401 {
			t.Fatalf("foreign signature %d", w.Code)
		}
	}
	token := resourceToken(t, h, key, nil)
	for _, malformed := range [][]byte{
		[]byte(`{"protocol_version":1}`),
		bytes.Replace(body, []byte(`"issuer_epoch":"1"`), []byte(`"issuer_epoch":1`), 1),
		bytes.Replace(body, []byte(`"revision":"1"`), []byte(`"revision":null`), 1),
		append([]byte(`{"protocol_version":1,`), body[1:]...),
	} {
		if w := resourceRequest(h, "/dsg/v1/resource/apply", token, malformed); w.Code == 200 {
			t.Fatal("malformed resource original accepted")
		}
	}
	r := httptest.NewRequest(http.MethodPost, "/dsg/v1/resource/apply", bytes.NewReader(body))
	r.Header.Add("Authorization", "Bearer "+token)
	r.Header.Add("Authorization", "Bearer "+token)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 401 {
		t.Fatal("duplicate authorization accepted")
	}
	for _, path := range []string{"/dsg/v1/resource/initialize", "/dsg/v1/resource/bootstrap", "/dsg/v1/resource/apply?override=1", "/dsg/v1/resource/%61pply"} {
		if w := resourceRequest(h, path, token, body); w.Code == 200 {
			t.Fatalf("unsafe path accepted %s", path)
		}
	}
	if resourceHTTPKernelWrites(k) != 0 {
		t.Fatal("unauthorized write")
	}
	if w := resourceRequest(h, "/dsg/v1/resource/apply", token, body); w.Code != 200 {
		t.Fatalf("valid original rejected %d %s", w.Code, w.Body)
	}
	if resourceHTTPKernelWrites(k) != 1 {
		t.Fatal("expected one actual executor call")
	}
}

func TestResourceHTTPBoundFenceRetainsOriginalAcrossLargeEpoch(t *testing.T) {
	h, key, g, k, c := resourceHTTPFixture(t)
	ctx := context.Background()
	if _, err := g.Apply(ctx, c); err != nil {
		t.Fatal(err)
	}
	const epoch = control.Uint64(9007199254740993)
	token := resourceToken(t, h, key, func(c *resourceClaims) { c.IssuerEpoch = epoch })
	request := FenceRequest{ProtocolVersion: 1, Identity: c.Identity, IssuerEpoch: epoch}
	wrong := request
	wrong.Identity.CgroupInode++
	raw, _ := json.Marshal(wrong)
	if w := resourceRequest(h, "/dsg/v1/resource/fence", token, raw); w.Code != 409 {
		t.Fatalf("foreign Guest fenced %d", w.Code)
	}
	// 原epoch仍可写，证明错误身份没有提前推进floor。
	if _, err := g.Apply(ctx, c); err != nil {
		t.Fatal(err)
	}
	raw, _ = json.Marshal(request)
	if w := resourceRequest(h, "/dsg/v1/resource/fence", token, raw); w.Code != 200 {
		t.Fatalf("bound fence failed %d", w.Code)
	}
	raw, _ = json.Marshal(c)
	if w := resourceRequest(h, "/dsg/v1/resource/observe", token, raw); w.Code != 200 {
		t.Fatalf("new owner cannot read retained original %d", w.Code)
	}
	if w := resourceRequest(h, "/dsg/v1/resource/replay-original", token, raw); w.Code != 403 {
		t.Fatalf("old epoch replay authorized %d", w.Code)
	}
	if w := resourceRequest(h, "/dsg/v1/resource/apply", resourceToken(t, h, key, nil), raw); w.Code != 409 {
		t.Fatalf("stale signed owner wrote %d", w.Code)
	}
	if resourceHTTPKernelWrites(k) != 1 {
		t.Fatal("fence/readback caused unexpected write")
	}
}

func resourceClientFixture(t *testing.T, h http.Handler, c Command, token string, pending *Command) *Client {
	t.Helper()
	s := httptest.NewTLSServer(h)
	t.Cleanup(s.Close)
	roots := x509.NewCertPool()
	roots.AddCert(s.Certificate())
	client, err := NewClient(ClientConfig{Context: context.Background(), BaseURL: s.URL, Identity: c.Identity, IssuerEpoch: c.IssuerEpoch, Timeout: time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots}}, Token: func(context.Context) (string, error) { return token, nil }, Pending: pending})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(client.CloseIdleConnections)
	return client
}

func TestResourceHTTPClientUnknownHasNoAutomaticReplayAndRestoresOriginal(t *testing.T) {
	h, key, _, k, c := resourceHTTPFixture(t)
	k.fail = true
	client := resourceClientFixture(t, h, c, resourceToken(t, h, key, nil), nil)
	if _, err := client.Apply(context.Background(), c); err == nil || client.Pending() == nil {
		t.Fatal("partial write lost original")
	}
	if _, err := client.Apply(context.Background(), c); err == nil || resourceHTTPKernelWrites(k) != 1 {
		t.Fatal("ordinary apply replayed unknown")
	}
	p := client.Pending()
	p.HugePools[0].Pages++
	if reflect.DeepEqual(*p, *client.Pending()) {
		t.Fatal("pending exposes shared pool slice")
	}
	restored := resourceClientFixture(t, h, c, resourceToken(t, h, key, nil), client.Pending())
	k.mu.Lock()
	k.fail = false
	k.mu.Unlock()
	if _, err := restored.ReplayOriginal(context.Background(), c); err != nil {
		t.Fatal(err)
	}
	if restored.Pending() != nil || resourceHTTPKernelWrites(k) != 2 {
		t.Fatal("explicit original not completed")
	}
	if _, err := restored.InspectIdentity(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func TestResourceHTTPClientLostCompletionUsesReadbackAndRejectsIncompleteEvidence(t *testing.T) {
	h, key, _, k, c := resourceHTTPFixture(t)
	var calls atomic.Int32
	drop := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if strings.HasSuffix(r.URL.Path, "/apply") {
			recorder := httptest.NewRecorder()
			h.ServeHTTP(recorder, r)
			if recorder.Code != 200 {
				t.Error("executor did not complete")
			}
			conn, _, err := w.(http.Hijacker).Hijack()
			if err != nil {
				t.Error(err)
				return
			}
			_ = conn.Close()
			return
		}
		h.ServeHTTP(w, r)
	})
	client := resourceClientFixture(t, drop, c, resourceToken(t, h, key, nil), nil)
	if _, err := client.Apply(context.Background(), c); err == nil || client.Pending() == nil || calls.Load() != 1 || resourceHTTPKernelWrites(k) != 1 {
		t.Fatal("lost reply was replayed or original lost")
	}
	if _, err := client.Observe(context.Background(), c); err != nil || client.Pending() != nil || resourceHTTPKernelWrites(k) != 1 {
		t.Fatal("readback failed or caused write", err)
	}
	bad := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = io.WriteString(w, `{"protocol_version":1}`)
	})
	malformed := resourceClientFixture(t, bad, c, resourceToken(t, h, key, nil), nil)
	if _, err := malformed.Apply(context.Background(), c); err == nil || malformed.Pending() == nil {
		t.Fatal("incomplete evidence cleared pending")
	}
}

// HTTP回复丢失/ctx超时可能早于服务端apply返回；计数必须与fixture写方同锁，
// 不靠网络完成时序建立Go内存HB，也不放宽原作用次数断言。
func resourceHTTPKernelWrites(k *fixtureKernel) int {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.writes
}
func TestStateObservationPreservesKernelSourceWithoutReturningPrivateDetail(t *testing.T) {
	inner := &kernelBoundsSourceError{step: "address_process_limits", err: syscall.EINTR}
	err := &stateObservationError{stage: "kernel_bounds", err: inner}
	stage, reason := stateObservationDiagnostic(err)
	if stage != "kernel_bounds" || reason != "interrupted" || kernelBoundsSource(err) != "address_process_limits" || !errors.Is(err, syscall.EINTR) {
		t.Fatalf("lost fixed kernel source or errno: %q, %q, %q", stage, reason, kernelBoundsSource(err))
	}
	if got := kernelBoundsSource(errors.New("private source detail")); got != "" {
		t.Fatalf("unrecognized error became a source step: %q", got)
	}
}

// 沿用正式处理器及原有签名夹具。只替换待测读取，禁止访问真实节点或集群。
type rootBudgetProbe struct {
	resourceBackend
	read                                 func(context.Context) error
	idle                                 func(context.Context) error
	qualification                        func(context.Context) error
	reads, idleReads, qualificationReads int
	compactReads                         int
}

func (p *rootBudgetProbe) InspectState(ctx context.Context) (View, error) {
	p.reads++
	var view View
	if p.idle != nil {
		view.Actual.HugeArrayPools = &HugeArrayPoolsEvidence{}
	}
	return view, p.read(ctx)
}

func (p *rootBudgetProbe) InspectProcess(ctx context.Context) (ProcessIdentity, error) {
	p.reads++
	return ProcessIdentity{}, p.read(ctx)
}

func (p *rootBudgetProbe) ObserveMigrationIdle(ctx context.Context) (MigrationIdleReadback, error) {
	p.idleReads++
	return MigrationIdleReadback{}, p.idle(ctx)
}

func (p *rootBudgetProbe) InspectGuestQualificationArtifact(ctx context.Context) (GuestQualificationArtifact, error) {
	p.qualificationReads++
	if p.qualification != nil {
		return GuestQualificationArtifact{}, p.qualification(ctx)
	}
	return GuestQualificationArtifact{}, errors.New("qualification unavailable")
}

func (p *rootBudgetProbe) InspectCompactGuestQualification(ctx context.Context) (CompactGuestQualification, error) {
	p.qualificationReads++
	p.compactReads++
	if p.qualification != nil {
		return CompactGuestQualification{}, p.qualification(ctx)
	}
	return CompactGuestQualification{}, errors.New("qualification unavailable")
}

func rootBudgetGET(ctx context.Context, h *resourceHTTP, path, token string, budget, deadline []string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodGet, "/dsg/v1/resource/"+path, nil).WithContext(ctx)
	r.Header.Set("Authorization", "Bearer "+token)
	for _, v := range budget {
		r.Header.Add("X-Neon-Dsga-Read-Budget-Ms", v)
	}
	for _, v := range deadline {
		r.Header.Add("X-Neon-Dsga-Read-Deadline-Ms", v)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func TestRootReadBudgetArrivalAndCanonicalLimits(t *testing.T) {
	now := time.UnixMilli(1700000000000).Add(999 * time.Microsecond)
	negative := time.UnixMilli(-1)
	headers := make(http.Header)
	if end, ok := rootReadDeadline(headers, negative); !ok || !end.IsZero() {
		t.Fatal("unbudgeted legacy request rejected")
	}
	headers.Set("X-Neon-Dsga-Read-Budget-Ms", "120000")
	headers.Set("X-Neon-Dsga-Read-Deadline-Ms", "9223372036854775807")
	if end, ok := rootReadDeadline(headers, negative); !ok || !end.Equal(negative) {
		t.Fatal("negative arrival time extended the deadline")
	}
	for _, tc := range []struct {
		budget, end string
		ms          int64
	}{
		{"1", "9223372036854775807", 1},
		{"120000", "9223372036854775807", 120000},
		{"80", "1700000000011", 11},
		{"80", "1700000000081", 80},
		{"80", "1700000000000", 0},
		{"80", "1", 0},
	} {
		headers := make(http.Header)
		headers.Set("X-Neon-Dsga-Read-Budget-Ms", tc.budget)
		headers.Set("X-Neon-Dsga-Read-Deadline-Ms", tc.end)
		end, ok := rootReadDeadline(headers, now)
		if !ok || end.Sub(now) != time.Duration(tc.ms)*time.Millisecond {
			t.Fatalf("arrival-relative deadline mismatch for %#v", tc)
		}
	}
}

func TestRootReadBudgetMalformedHeadersAndAuthentication(t *testing.T) {
	h, key, g, k, _ := resourceHTTPFixture(t)
	p := &rootBudgetProbe{resourceBackend: g, read: func(context.Context) error { return nil }}
	h.guard = p
	token := resourceToken(t, h, key, nil)
	budget, end := []string{"120000"}, []string{"9223372036854775807"}
	for _, path := range []string{"state", "process"} {
		check := func(token string, b, d []string, want int) {
			t.Helper()
			w := rootBudgetGET(context.Background(), h, path, token, b, d)
			if w.Code != want || w.Header().Get("Cache-Control") != "no-store" || w.Body.String() != `{"error":"resource_unconfirmed","vm_shrink_permit":false}` {
				t.Fatalf("%s status %d, expected original denial %d", path, w.Code, want)
			}
		}
		check("", []string{"bad"}, nil, 401)
		check(resourceToken(t, h, key, func(c *resourceClaims) { c.VMUID = "different" }), budget, end, 401)
		check(token, nil, end, 400)
		check(token, budget, nil, 400)
		check(token, []string{"120001"}, end, 400)
		check(token, []string{"4", "4"}, end, 400)
		check(token, budget, []string{"5", "5"}, 400)
		for _, bad := range []string{"", "0", "00", "01", "+1", "-1", " 1", "1 ", "1e2", "1.0", "1,1", "1_0", "9223372036854775808", "10000000000000000000"} {
			check(token, []string{bad}, end, 400)
			check(token, budget, []string{bad}, 400)
		}
		check(token, budget, []string{"1"}, 504)
		expired, stop := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
		w := rootBudgetGET(expired, h, path, token, budget, end)
		stop()
		if w.Code != 504 {
			t.Errorf("expired parent %s status %d", path, w.Code)
		}
	}
	if p.reads != 0 || p.qualificationReads != 0 || resourceHTTPKernelWrites(k) != 0 {
		t.Fatal("early rejection reached a backend")
	}
}

func TestRootReadBudgetLegacyAndParent(t *testing.T) {
	h, key, g, _, _ := resourceHTTPFixture(t)
	token := resourceToken(t, h, key, nil)
	p := &rootBudgetProbe{resourceBackend: g}
	h.guard = p
	for _, path := range []string{"state", "process"} {
		p.read = func(ctx context.Context) error {
			if _, ok := ctx.Deadline(); ok {
				t.Fatal("missing headers changed the old read")
			}
			if ctx.Value(rootReadCostKey{}) == nil {
				t.Fatal("missing original read audit")
			}
			return nil
		}
		first := rootBudgetGET(context.Background(), h, path, token, nil, nil)
		ctx, stop := context.WithTimeout(context.Background(), 5*time.Second)
		want, _ := ctx.Deadline()
		p.read = func(ctx context.Context) error {
			got, ok := ctx.Deadline()
			if !ok || !got.Equal(want) || ctx.Value(rootReadCostKey{}) == nil {
				t.Fatal("parent or audit lost")
			}
			return nil
		}
		second := rootBudgetGET(ctx, h, path, token, []string{"120000"}, []string{"9223372036854775807"})
		stop()
		if first.Code != 200 || second.Code != 200 || first.Body.String() != second.Body.String() {
			t.Fatalf("%s original success changed", path)
		}
	}
	if p.reads != 4 {
		t.Fatalf("unexpected primary calls %d", p.reads)
	}
}

func TestRootReadBudgetLateCompletionAndSourceFailures(t *testing.T) {
	for _, path := range []string{"state", "process"} {
		h, key, g, _, _ := resourceHTTPFixture(t)
		token := resourceToken(t, h, key, nil)
		h.source.Config.ExecutionModel = TrustedControllerExecutionModel
		h.source.CompactBoot = nil
		for _, tc := range []struct {
			name string
			err  error
			wait bool
			want int
		}{
			{"late-success", nil, true, 504},
			{"expired", context.DeadlineExceeded, true, 504},
			{"source-error", ErrUnknown, true, 409},
			{"combined", errors.Join(ErrUnknown, context.DeadlineExceeded), true, 409},
			{"cancelled-and-expired", context.Canceled, true, 409},
			{"inner-deadline", context.DeadlineExceeded, false, 409},
			{"cancelled", context.Canceled, false, 409},
		} {
			t.Run(path+"-"+tc.name, func(t *testing.T) {
				p := &rootBudgetProbe{resourceBackend: g}
				h.guard = p
				p.read = func(ctx context.Context) error {
					if tc.wait {
						select {
						case <-ctx.Done():
							if ctx.Err() != context.DeadlineExceeded {
								t.Fatal("wrong deadline cause")
							}
						case <-time.After(3 * time.Second):
							t.Fatal("deadline did not reach backend")
						}
					}
					return tc.err
				}
				ms := "120000"
				if tc.wait {
					ms = "100"
				}
				w := rootBudgetGET(context.Background(), h, path, token, []string{ms}, []string{"9223372036854775807"})
				if w.Code != tc.want || p.reads != 1 || p.qualificationReads != 0 || w.Header().Get("Cache-Control") != "no-store" {
					t.Fatalf("status %d, primary %d, qualification %d", w.Code, p.reads, p.qualificationReads)
				}
			})
		}
	}
}

func TestRootReadBudgetStopsBeforeAdditionalObservation(t *testing.T) {
	h, key, g, _, _ := resourceHTTPFixture(t)
	token := resourceToken(t, h, key, nil)
	h.source.Config.ExecutionModel = TrustedControllerExecutionModel
	h.source.CompactBoot = nil
	for _, duringIdle := range []bool{false, true} {
		ctx, cancel := context.WithCancel(context.Background())
		p := &rootBudgetProbe{resourceBackend: g}
		h.guard = p
		p.read = func(context.Context) error {
			if !duringIdle {
				cancel()
			}
			return nil
		}
		p.idle = func(context.Context) error { cancel(); return context.Canceled }
		expectedIdle := 0
		if duringIdle {
			expectedIdle = 1
		}
		w := rootBudgetGET(ctx, h, "state", token, []string{"120000"}, []string{"9223372036854775807"})
		cancel()
		if w.Code != 409 || p.reads != 1 || p.idleReads != expectedIdle || p.qualificationReads != 0 {
			t.Fatalf("status %d, primary %d, idle %d, qualification %d", w.Code, p.reads, p.idleReads, p.qualificationReads)
		}
	}
}

func TestRootReadBudgetIgnoresOtherRoutes(t *testing.T) {
	h, key, _, k, c := resourceHTTPFixture(t)
	token := resourceToken(t, h, key, nil)
	if w := rootBudgetGET(context.Background(), h, "identity", token, []string{"bad"}, nil); w.Code != 200 {
		t.Fatalf("identity status %d", w.Code)
	}
	body, _ := json.Marshal(c)
	request := httptest.NewRequest(http.MethodPost, "/dsg/v1/resource/apply", bytes.NewReader(body))
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("X-Neon-Dsga-Read-Deadline-Ms", "1")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, request)
	if w.Code != 200 || resourceHTTPKernelWrites(k) != 1 {
		t.Fatalf("unexpected write path status %d", w.Code)
	}
}

// 首读成功后，可选来源可能在回包时与上级截止并发。没有读取错误也必须
// 核对证明所属的 Root。特意返回空证明以触发真实匹配函数拒绝。
func TestRootReadBudgetSourceMismatchAndDeadline(t *testing.T) {
	for _, tc := range []struct {
		name                        string
		idle, compact, expireAtIdle bool
		failure                     error
		want                        int
	}{
		{"idle-mismatch", true, false, true, nil, 409},
		{"idle-deadline", true, false, true, context.DeadlineExceeded, 504},
		{"idle-mismatch-then-deadline", true, false, false, context.DeadlineExceeded, 409},
		{"artifact-mismatch", false, false, false, nil, 409},
		{"artifact-deadline", false, false, false, context.DeadlineExceeded, 504},
		{"compact-mismatch", false, true, false, nil, 409},
		{"compact-mixed", false, true, false, errors.Join(ErrUnknown, context.DeadlineExceeded), 409},
		{"compact-deadline", false, true, false, context.DeadlineExceeded, 504},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, key, g, k, _ := resourceHTTPFixture(t)
			h.source.Config.ExecutionModel = TrustedControllerExecutionModel
			h.source.CompactBoot = nil
			if tc.compact {
				h.source.CompactBoot = compactBindingSource(t).CompactBoot
			}
			token := resourceToken(t, h, key, nil)
			late := func(ctx context.Context) error {
				select {
				case <-ctx.Done():
					if ctx.Err() != context.DeadlineExceeded {
						t.Fatal("未触发上级截止")
					}
				case <-time.After(3 * time.Second):
					t.Fatal("可选读取没有收到上级截止")
				}
				return tc.failure
			}
			p := &rootBudgetProbe{resourceBackend: g, read: func(context.Context) error { return nil }, qualification: late}
			wantIdle, wantQualification, wantCompact := 0, 1, 0
			if tc.compact {
				wantCompact = 1
			}
			if tc.idle {
				wantIdle = 1
				p.idle = func(context.Context) error { return nil }
				if tc.expireAtIdle {
					p.idle = late
					wantQualification = 0
				}
			}
			h.guard = p
			parent, cancel := context.WithTimeout(t.Context(), 500*time.Millisecond)
			defer cancel()
			w := rootBudgetGET(parent, h, "state", token, []string{"120000"}, []string{"9223372036854775807"})
			if parent.Err() != context.DeadlineExceeded || w.Code != tc.want ||
				p.reads != 1 || p.idleReads != wantIdle || p.qualificationReads != wantQualification || p.compactReads != wantCompact ||
				w.Header().Get("Cache-Control") != "no-store" || resourceHTTPKernelWrites(k) != 0 ||
				w.Body.String() != `{"error":"resource_unconfirmed","vm_shrink_permit":false}` {
				t.Fatalf("状态 %d，主读 %d，空闲读 %d，资格读 %d", w.Code, p.reads, p.idleReads, p.qualificationReads)
			}
		})
	}
}

// 未耗尽时，资格不符只令可选能力不可用。预算协议不得改变旧响应。
func TestRootReadBudgetSourceMismatchPreservesOptionalResult(t *testing.T) {
	for _, name := range []string{"idle", "artifact", "compact", "compact-error"} {
		t.Run(name, func(t *testing.T) {
			h, key, g, k, _ := resourceHTTPFixture(t)
			h.source.Config.ExecutionModel = TrustedControllerExecutionModel
			h.source.CompactBoot = nil
			wantCompact := 0
			if strings.HasPrefix(name, "compact") {
				h.source.CompactBoot = compactBindingSource(t).CompactBoot
				wantCompact = 2
			}
			p := &rootBudgetProbe{resourceBackend: g, read: func(context.Context) error { return nil }, qualification: func(context.Context) error { return nil }}
			wantIdle := 0
			reason := "source_changed_during_collection"
			if name == "idle" {
				p.idle = func(context.Context) error { return nil }
				wantIdle = 2
			}
			if name == "compact-error" {
				p.qualification = func(context.Context) error { return ErrUnknown }
				reason = "original_source_unconfirmed"
			}
			h.guard = p
			token := resourceToken(t, h, key, nil)
			legacy := rootBudgetGET(t.Context(), h, "state", token, nil, nil)
			current := rootBudgetGET(t.Context(), h, "state", token, []string{"120000"}, []string{"9223372036854775807"})
			var fields map[string]json.RawMessage
			var unavailable GuestQualificationUnavailable
			if current.Code != 200 || legacy.Code != 200 || !bytes.Equal(legacy.Body.Bytes(), current.Body.Bytes()) ||
				json.Unmarshal(current.Body.Bytes(), &fields) != nil ||
				json.Unmarshal(fields["guest_qualification_unavailable"], &unavailable) != nil ||
				unavailable.Reason != reason || fields["guest_huge_readback"] != nil ||
				fields["guest_qualification"] != nil || fields["compact_guest_qualification"] != nil ||
				p.reads != 2 || p.idleReads != wantIdle || p.qualificationReads != 2 || p.compactReads != wantCompact || resourceHTTPKernelWrites(k) != 0 {
				t.Fatal("可选证明归属不符时改变了原有状态读语义")
			}
		})
	}
}
