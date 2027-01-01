package resourceguard

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
	"k8s.io/klog/v2"
)

const FixedSocketPath = "/run/neon-dsga/resource.sock"

// FenceRequest不依赖PG boot。完整Guest/cgroup身份随原意图提交，防止把旧Guest
// 的接管请求应用到同名新Guest；身份比较和floor落盘在同一资源锁内完成。
type FenceRequest struct {
	ProtocolVersion uint32         `json:"protocol_version"`
	Identity        Identity       `json:"identity"`
	IssuerEpoch     control.Uint64 `json:"issuer_epoch"`
}

func (v *FenceRequest) UnmarshalJSON(b []byte) error {
	type plain FenceRequest
	var p plain
	if err := control.UnmarshalObject(b, &p); err != nil {
		return err
	}
	*v = FenceRequest(p)
	return nil
}

// resourceClaims复用正式控制面的短期DSGA控制凭据，而不是接受Pod SA/通用admin
// token。独立root服务重新验Ed25519签名、固定aud/scope/实例和时间；Compute已
// 验签不是root跳过校验的理由。epoch只是调用权限，实际执行仍由持久floor裁决。
type resourceClaims struct {
	Audience          string              `json:"aud"`
	Scope             string              `json:"scope"`
	ComputeID         string              `json:"compute_id"`
	VMUID             string              `json:"vm_uid"`
	ComputeInstanceID string              `json:"compute_instance_id"`
	IssuerEpoch       control.Uint64      `json:"issuer_epoch"`
	Expires           uint64              `json:"exp"`
	NotBefore         uint64              `json:"nbf"`
	Request           *signedArrayRequest `json:"request,omitempty"`
}

type resourceBackend interface {
	InspectIdentity() (Identity, error)
	InspectProcess(context.Context) (ProcessIdentity, error)
	InspectState(context.Context) (View, error)
	FenceBound(context.Context, Identity, control.Uint64) (Identity, error)
	Apply(context.Context, Command) (Evidence, error)
	Observe(context.Context, Command) (Evidence, error)
	ReplayOriginal(context.Context, Command) (Evidence, error)
	RepairHeld(context.Context, HeldRepairRequest) (Evidence, error)
	CancelOriginal(context.Context, CancelRequest) (Cancellation, error)
}

type resourceHTTP struct {
	source               SourceConfig
	key                  ed25519.PublicKey
	kid                  string
	guard                resourceBackend
	now                  func() time.Time
	arrayProtocolVersion uint32
}

// newResourceHandler只能由root生产入口使用封存原来源创建。没有initialize或
// bootstrap网络动作；缺/坏日志始终交给受控恢复。固定UDS没有任意路径或命令，
// JWT、请求和错误中的敏感原值都不写响应/日志。内部接口仅用于协议夹具验证。
func newResourceHandler(source SourceConfig, guard resourceBackend) (*resourceHTTP, error) {
	if err := source.Validate(); err != nil {
		return nil, err
	}
	key, _ := base64.RawURLEncoding.DecodeString(source.ControlPublicKey)
	hash := sha256.Sum256(key)
	return &resourceHTTP{source: source, key: key, kid: hex.EncodeToString(hash[:16]), guard: guard, now: time.Now}, nil
}

func canonicalJWTPart(s string, maximum int) ([]byte, error) {
	if len(s) == 0 || len(s) > maximum {
		return nil, fmt.Errorf("invalid token component")
	}
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil || base64.RawURLEncoding.EncodeToString(b) != s {
		return nil, fmt.Errorf("invalid token encoding")
	}
	return b, nil
}

func (h *resourceHTTP) verify(r *http.Request) (resourceClaims, error) {
	var c resourceClaims
	values := r.Header.Values("Authorization")
	if len(values) != 1 || !strings.HasPrefix(values[0], "Bearer ") || len(values[0]) > 8199 {
		return c, fmt.Errorf("credential required")
	}
	parts := strings.Split(strings.TrimPrefix(values[0], "Bearer "), ".")
	if len(parts) != 3 {
		return c, fmt.Errorf("invalid credential")
	}
	header, err := canonicalJWTPart(parts[0], 2048)
	if err != nil {
		return c, err
	}
	var algorithm struct {
		Alg  string `json:"alg"`
		Type string `json:"typ"`
		Kid  string `json:"kid"`
	}
	if control.UnmarshalObject(header, &algorithm) != nil || algorithm.Alg != "EdDSA" || algorithm.Type != "JWT" || algorithm.Kid != h.kid {
		return c, fmt.Errorf("wrong signing key")
	}
	signature, err := canonicalJWTPart(parts[2], 128)
	if err != nil || !ed25519.Verify(h.key, []byte(parts[0]+"."+parts[1]), signature) {
		return c, fmt.Errorf("invalid signature")
	}
	claims, err := canonicalJWTPart(parts[1], 6144)
	if err != nil || control.UnmarshalObject(claims, &c) != nil {
		return c, fmt.Errorf("invalid claims")
	}
	now := h.now().Unix()
	if now < 0 || c.Audience != "neon-dsga" || (c.Scope != "compute_ctl:dsga" && c.Scope != arrayAuthorityScope) || control.ValidateID(c.ComputeID, "Compute") != nil || c.VMUID != h.source.Config.VMUID || c.ComputeInstanceID != h.source.Config.ComputeInstanceID || c.IssuerEpoch == 0 || c.Expires <= c.NotBefore || c.Expires-c.NotBefore > 300 || uint64(now) < c.NotBefore || uint64(now) >= c.Expires {
		return resourceClaims{}, fmt.Errorf("unauthorized resource credential")
	}
	return c, nil
}

// rootReadDeadline 只解析已认证的状态和进程读取。两个头都缺失时保留原协议。
// 时间提示只能缩短期限，不能替代身份验证或提供写入权限。
func rootReadDeadline(headers http.Header, arrived time.Time) (time.Time, bool) {
	budget := headers.Values("X-Neon-Dsga-Read-Budget-Ms")
	deadline := headers.Values("X-Neon-Dsga-Read-Deadline-Ms")
	if len(budget) == 0 && len(deadline) == 0 {
		return time.Time{}, true
	}
	number := func(values []string) (int64, bool) {
		if len(values) != 1 || len(values[0]) == 0 || len(values[0]) > 19 {
			return 0, false
		}
		n, err := strconv.ParseInt(values[0], 10, 64)
		return n, err == nil && n > 0 && strconv.FormatInt(n, 10) == values[0]
	}
	ms, valid := number(budget)
	end, ok := number(deadline)
	if !valid || ms > 120000 || !ok {
		return time.Time{}, false
	}
	// 先核实到达时间，防止有符号减法溢出。毫秒差取小后再转换为
	// Duration。保留到达时的单调时钟，从原预算中扣除验签时间。
	start := arrived.UnixMilli()
	if start < 0 || end <= start {
		return arrived, true
	}
	remaining := min(ms, end-start)
	return arrived.Add(time.Duration(remaining) * time.Millisecond), true
}

func (h *resourceHTTP) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	arrived := time.Now()
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")
	deny := func(code int) {
		w.WriteHeader(code)
		_, _ = io.WriteString(w, `{"error":"resource_unconfirmed","vm_shrink_permit":false}`)
	}
	claims, err := h.verify(r)
	if err != nil {
		deny(http.StatusUnauthorized)
		return
	}
	// Go/Rust/网关均只接受准确路径，禁止通过query/编码别名改变路由。资源动作
	// 不以PG是否running为前提：PG断连时原Guest约束/floor仍必须可以对账。
	if r.URL.RawQuery != "" || r.URL.ForceQuery || r.URL.RawPath != "" || r.Header.Get("Content-Encoding") != "" {
		deny(http.StatusBadRequest)
		return
	}
	// 专用scope不能进入普通apply，通用scope也不能进入数组授权。签名绑定
	// 必须按收到的准确原字节比较；验证失败前不调用backend/触任何WAL。
	if arrayAuthorityPath(r.URL.Path) {
		if claims.Scope != arrayAuthorityScope || claims.Request == nil || r.Method != http.MethodPost || r.Header.Get("Content-Type") != "application/json" {
			deny(http.StatusForbidden)
			return
		}
		raw, readErr := io.ReadAll(http.MaxBytesReader(w, r.Body, arrayAuthorityMaximumBodyBytes))
		if readErr != nil || !claims.Request.matches(r, raw) {
			deny(http.StatusForbidden)
			return
		}
		var command ArrayAuthorityCommand
		if json.Unmarshal(raw, &command) != nil || command.Identity.VMUID != claims.VMUID || command.Identity.ComputeInstanceID != claims.ComputeInstanceID || command.IssuerEpoch != claims.IssuerEpoch {
			deny(http.StatusForbidden)
			return
		}
		backend, ok := h.guard.(arrayAuthorityBackend)
		if !ok {
			deny(http.StatusConflict)
			return
		}
		var evidence ArrayAuthorityEvidence
		switch r.URL.Path {
		case "/dsg/v1/resource/array-authorize":
			evidence, err = backend.AuthorizeArrays(r.Context(), command)
		case "/dsg/v1/resource/array-observe":
			evidence, err = backend.ObserveArrayAuthority(r.Context(), command)
		case "/dsg/v1/resource/array-replay-original":
			evidence, err = backend.ReplayArrayAuthority(r.Context(), command)
		}
		if err != nil || evidence.validateFor(command) != nil {
			deny(http.StatusConflict)
			return
		}
		_ = json.NewEncoder(w).Encode(evidence)
		return
	}
	if claims.Scope != "compute_ctl:dsga" || claims.Request != nil {
		deny(http.StatusForbidden)
		return
	}
	if normalQuotaPath(r.URL.Path) {
		if h.source.Config.ExecutionModel != TrustedControllerExecutionModel || h.arrayProtocolVersion != 1 || r.Method != http.MethodPost || r.Header.Get("Content-Type") != "application/json" {
			deny(http.StatusForbidden)
			return
		}
		raw, readErr := io.ReadAll(http.MaxBytesReader(w, r.Body, MaxNormalQuotaEnvelopeBytes))
		var command NormalQuotaEnvelope
		if readErr != nil || json.Unmarshal(raw, &command) != nil || command.Command.Identity.VMUID != claims.VMUID || command.Command.Identity.ComputeInstanceID != claims.ComputeInstanceID || command.Command.IssuerEpoch > claims.IssuerEpoch ||
			(r.URL.Path != "/dsg/v1/resource/normal-observe" && r.URL.Path != "/dsg/v1/resource/normal-recover" && command.Command.IssuerEpoch != claims.IssuerEpoch) {
			deny(http.StatusForbidden)
			return
		}
		backend, ok := h.guard.(normalQuotaBackend)
		if !ok {
			deny(http.StatusConflict)
			return
		}
		var evidence NormalQuotaEvidence
		switch r.URL.Path {
		case "/dsg/v1/resource/normal-apply":
			evidence, err = backend.ApplyNormalQuota(r.Context(), command)
		case "/dsg/v1/resource/normal-observe":
			evidence, err = backend.ObserveNormalQuota(r.Context(), command)
		case "/dsg/v1/resource/normal-replay-original":
			evidence, err = backend.ReplayNormalQuota(r.Context(), command)
		case "/dsg/v1/resource/normal-recover":
			evidence, err = backend.RecoverNormalQuota(r.Context(), command)
		}
		if err != nil || evidence.validateFor(command) != nil {
			deny(http.StatusConflict)
			return
		}
		_ = json.NewEncoder(w).Encode(evidence)
		return
	}
	if r.URL.Path == "/dsg/v1/resource/migration-idle" {
		if h.source.Config.ExecutionModel != TrustedControllerExecutionModel || h.arrayProtocolVersion != 1 {
			deny(http.StatusNotImplemented)
			return
		}
		if r.Method != http.MethodGet || r.ContentLength != 0 || len(r.TransferEncoding) != 0 {
			deny(http.StatusForbidden)
			return
		}
		backend, ok := h.guard.(interface {
			ObserveMigrationIdle(context.Context) (MigrationIdleReadback, error)
		})
		if !ok {
			deny(http.StatusConflict)
			return
		}
		idle, e := backend.ObserveMigrationIdle(r.Context())
		if errors.Is(e, ErrMigrationIdleUnsupported) {
			deny(http.StatusNotImplemented)
			return
		}
		if e != nil || idle.Validate() != nil || idle.Identity.VMUID != claims.VMUID || idle.Identity.ComputeInstanceID != claims.ComputeInstanceID || idle.IssuerFloorEpoch != claims.IssuerEpoch {
			deny(http.StatusConflict)
			return
		}
		_ = json.NewEncoder(w).Encode(idle)
		return
	}
	readCtx := r.Context()
	budgeted := false
	if r.Method == http.MethodGet && (r.URL.Path == "/dsg/v1/resource/state" || r.URL.Path == "/dsg/v1/resource/process") {
		limit, valid := rootReadDeadline(r.Header, arrived)
		if !valid {
			deny(http.StatusBadRequest)
			return
		}
		if !limit.IsZero() {
			var cancel context.CancelFunc
			readCtx, cancel = context.WithDeadline(readCtx, limit)
			defer cancel()
			budgeted = true
		}
	}
	// 只有带预算且已耗尽时间的读取可以返回 504。记录原始来源错误，
	// 避免并发超时把身份漂移、取消或复合错误升级为自动恢复候选。
	sourceFailure := false
	readEnded := func() bool {
		if !budgeted {
			return false
		}
		end, _ := readCtx.Deadline()
		return readCtx.Err() != nil || !time.Now().Before(end)
	}
	stopRead := func(readErr error) bool {
		if !budgeted {
			return false
		}
		if readErr != nil && readErr != context.DeadlineExceeded {
			sourceFailure = true
		}
		if !readEnded() {
			return false
		}
		if sourceFailure || readCtx.Err() == context.Canceled {
			deny(http.StatusConflict)
		} else {
			deny(http.StatusGatewayTimeout)
		}
		return true
	}
	var result any
	if r.URL.Path == "/dsg/v1/resource/identity" && r.Method == http.MethodGet {
		result, err = h.guard.InspectIdentity()
	} else if r.URL.Path == "/dsg/v1/resource/process" && r.Method == http.MethodGet {
		markRootRead(1)
		defer markRootRead(-1)
		ctx, cost := startRootRead(readCtx)
		defer cost.report("process")
		if stopRead(nil) {
			return
		}
		result, err = h.guard.InspectProcess(ctx)
		cost.base = time.Since(cost.start)
	} else if r.URL.Path == "/dsg/v1/resource/state" && r.Method == http.MethodGet {
		var state View
		markRootRead(1)
		defer markRootRead(-1)
		ctx, cost := startRootRead(readCtx)
		defer cost.report("state")
		if stopRead(nil) {
			return
		}
		state, err = h.guard.InspectState(ctx)
		cost.base = time.Since(cost.start)
		if err != nil {
			stage, reason := stateObservationDiagnostic(err)
			// Retain the failing boundary in Guest logs without exposing the
			// underlying error, request, process details, or credentials.
			klog.InfoS("DSGA Root state observation unavailable", "stage", stage, "reason", reason,
				"source_step", kernelBoundsSource(err))
		}
		if stopRead(err) {
			return
		}
		state.ArrayAuthorityProtocolVersion = h.arrayProtocolVersion
		var pendingIdle *MigrationIdleReadback
		var artifact GuestQualificationArtifact
		var artifactErr error
		collected := false
		idleStart := time.Now()
		// 沿原认证GET state携带可选只读能力，无新路由/令牌/执行动作。
		// 不可用不能伪装成资格成功，也不能破坏旧state本身的有效观察。
		if err == nil && h.source.Config.ExecutionModel == TrustedControllerExecutionModel && state.Actual.HugeArrayPools != nil {
			if observe, ok := h.guard.(interface {
				ObserveMigrationIdle(context.Context) (MigrationIdleReadback, error)
			}); ok {
				if stopRead(err) {
					return
				}
				idle, readErr := observe.ObserveMigrationIdle(ctx)
				if readErr == nil {
					readErr = idle.matchHugeView(state)
				}
				if stopRead(readErr) {
					return
				}
				if readErr == nil {
					pendingIdle = &idle
				}
			}
		}
		cost.idle = time.Since(idleStart)
		if _, ok := h.guard.(normalQuotaBackend); ok && h.source.CompactBoot == nil && h.source.Config.ExecutionModel == TrustedControllerExecutionModel && h.arrayProtocolVersion == 1 {
			state.NormalQuotaProtocolVersion = 1
			var protocol uint32
			// Only the original Guard shares inputs. Preserve backend overrides
			// and unsupported platforms, including their failure semantics.
			_, original := h.guard.(*Guard)
			if combined, ok := h.guard.(interface {
				inspectStateQualification(context.Context, bool) (uint32, GuestQualificationArtifact, error)
			}); original && ok && err == nil {
				if stopRead(err) {
					return
				}
				protocol, artifact, artifactErr = combined.inspectStateQualification(ctx, state.Actual.HugeArrayPools != nil)
				collected = true
			} else if capability, ok := h.guard.(normalCacheQuotaCapability); ok {
				if stopRead(err) {
					return
				}
				protocol = capability.normalCacheQuotaProtocol(ctx)
			}
			if protocol == 3 {
				state.NormalQuotaProtocolVersion = 3
				// 合并采集可能已拿到证明。到期后不再查询可选能力，
				// 仍按下方原流程核实已采集的来源，以免将漂移误判为纯超时。
				if cancel, ok := h.guard.(cacheCancellationCapability); ok && !readEnded() && cancel.cacheCancellationProtocol() == CacheCancellationProtocolVersion {
					state.CacheCancellationProtocolVersion = CacheCancellationProtocolVersion
				}
			}
			state.OnlineShrinkProtocolVersion = 1
		}
		if pendingIdle != nil {
			state.GuestHugeReadback = pendingIdle
			if raw, marshalErr := json.Marshal(state); marshalErr != nil || len(raw) > 32*1024 {
				state.GuestHugeReadback = nil
			}
		}
		if err == nil && h.source.CompactBoot != nil {
			if stopRead(err) {
				return
			}
			compactErr := h.attachCompactGuestQualification(readCtx, &state)
			if stopRead(compactErr) {
				return
			}
		} else if err == nil && h.source.Config.ExecutionModel == TrustedControllerExecutionModel {
			observe, ok := h.guard.(interface {
				InspectGuestQualificationArtifact(context.Context) (GuestQualificationArtifact, error)
			})
			reason := "backend_unsupported"
			if ok {
				if !collected {
					if stopRead(err) {
						return
					}
					artifact, artifactErr = observe.InspectGuestQualificationArtifact(ctx)
				}
				if artifactErr != nil && stopRead(artifactErr) {
					return
				}
				reason = "original_source_unconfirmed"
				if artifactErr == nil {
					reason = "source_changed_during_collection"
					matchErr := artifact.MatchView(state)
					if stopRead(matchErr) {
						return
					}
					if matchErr == nil {
						previousIdle := state.GuestHugeReadback
						state.GuestQualification = &artifact
						raw, sizeErr := json.Marshal(state)
						if sizeErr == nil && len(raw) > 32*1024 && artifact.GuestHugeRoot != nil && state.GuestHugeReadback != nil {
							// The artifact already binds the original quota and array WAL. The full
							// migration-idle observation is redundant in this bounded response.
							state.GuestHugeReadback = nil
							raw, sizeErr = json.Marshal(state)
						}
						if sizeErr != nil || len(raw) > 32*1024 {
							state.GuestQualification = nil
							state.GuestHugeReadback = previousIdle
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
		result = state
	} else {
		if r.Method != http.MethodPost {
			deny(http.StatusNotFound)
			return
		}
		switch r.URL.Path {
		case "/dsg/v1/resource/fence", "/dsg/v1/resource/apply", "/dsg/v1/resource/observe", "/dsg/v1/resource/replay-original", "/dsg/v1/resource/repair-held", "/dsg/v1/resource/cancel-original":
		default:
			deny(http.StatusNotFound)
			return
		}
		if r.Header.Get("Content-Type") != "application/json" {
			deny(http.StatusBadRequest)
			return
		}
		raw, readErr := io.ReadAll(http.MaxBytesReader(w, r.Body, 16*1024))
		if readErr != nil {
			deny(http.StatusBadRequest)
			return
		}
		if r.URL.Path == "/dsg/v1/resource/fence" {
			var request FenceRequest
			if json.Unmarshal(raw, &request) != nil || request.ProtocolVersion != 1 || validateResourceContext(request.Identity, request.IssuerEpoch, "fence") != nil || request.IssuerEpoch != claims.IssuerEpoch || request.Identity.VMUID != claims.VMUID || request.Identity.ComputeInstanceID != claims.ComputeInstanceID {
				deny(http.StatusForbidden)
				return
			}
			result, err = h.guard.FenceBound(r.Context(), request.Identity, request.IssuerEpoch)
		} else if r.URL.Path == "/dsg/v1/resource/cancel-original" {
			// 当前签名只授权取消原WAL，不授权把旧命令epoch改成当前值。
			// Root持同一文件锁核缺席并fsync屏障；not-found回包本身不发NoEffect。
			var request CancelRequest
			if json.Unmarshal(raw, &request) != nil || request.IssuerEpoch != claims.IssuerEpoch || request.Command.Identity.VMUID != claims.VMUID || request.Command.Identity.ComputeInstanceID != claims.ComputeInstanceID {
				deny(http.StatusForbidden)
				return
			}
			result, err = h.guard.CancelOriginal(r.Context(), request)
		} else if r.URL.Path == "/dsg/v1/resource/repair-held" {
			// 新owner只能用自身短期签名/floor选择完整原持有来源；正文
			// 没有限额/PID/路径，root锁内再次核摘要，不能借网关认证改绑。
			var request HeldRepairRequest
			if json.Unmarshal(raw, &request) != nil || request.IssuerEpoch != claims.IssuerEpoch || request.Identity.VMUID != claims.VMUID || request.Identity.ComputeInstanceID != claims.ComputeInstanceID {
				deny(http.StatusForbidden)
				return
			}
			result, err = h.guard.RepairHeld(r.Context(), request)
		} else {
			var command Command
			observe := r.URL.Path == "/dsg/v1/resource/observe"
			if json.Unmarshal(raw, &command) != nil || command.Validate() != nil || command.Identity.VMUID != claims.VMUID || command.Identity.ComputeInstanceID != claims.ComputeInstanceID || command.IssuerEpoch > claims.IssuerEpoch || (!observe && command.IssuerEpoch != claims.IssuerEpoch) {
				deny(http.StatusForbidden)
				return
			}
			switch r.URL.Path {
			case "/dsg/v1/resource/apply":
				result, err = h.guard.Apply(r.Context(), command)
			case "/dsg/v1/resource/observe":
				result, err = h.guard.Observe(r.Context(), command)
			case "/dsg/v1/resource/replay-original":
				result, err = h.guard.ReplayOriginal(r.Context(), command)
			}
		}
	}
	if stopRead(err) {
		return
	}
	// 包括参数/内核/持久化/超时失败均不产生NoEffect。上层必须保留写前原意图；
	// 不把内部错误、部分Evidence或可能已写入的限额包装成成功回执。
	if err != nil {
		deny(http.StatusConflict)
		return
	}
	if budgeted {
		// 成功响应先序列化，再按原截止时刻检查。上游已预留返回
		// 余量，此处不启动新计时器，也不重复扣减。
		raw, marshalErr := json.Marshal(result)
		if marshalErr != nil {
			deny(http.StatusConflict)
			return
		}
		if stopRead(nil) {
			return
		}
		_, _ = w.Write(append(raw, '\n'))
		return
	}
	_ = json.NewEncoder(w).Encode(result)
}
