//go:build linux

package resourceguard

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"

	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
	"github.com/neondatabase/autoscaling/pkg/dsga/bootprotocol"
)

const hostBackingGuestCommitFile = "host-backing-origin.host-commit.json"
const hostBackingGuestCommitScope = "host-backing-origin-guest-host-commit-v1"

type hostBackingGuestCommitRecord struct {
	ProtocolVersion  uint32                                   `json:"protocol_version"`
	Scope            string                                   `json:"scope"`
	IntentSHA256     string                                   `json:"intent_sha256"`
	CompletionSHA256 string                                   `json:"completion_sha256"`
	OriginalRoot     nativeBirthConsumer                      `json:"original_root"`
	Commit           bootprotocol.HostBackingOriginHostCommit `json:"commit"`
}

// 只有真实同Root的单次8已验证、完整11文件/目录已同步后才构造；JSON不产此见证。
type hostBackingGuestCommitEvidence struct {
	record   hostBackingGuestCommitRecord
	rawSHA   string
	identity arrayPopulateHistoryIdentity
}

func hostBackingGuestReadGuestCommit1Locked(s *lockedState, o *hostBackingGuestOriginSource) (*hostBackingGuestCommitEvidence, error) {
	if s == nil || o == nil || o.currentRoot != o.intent.OriginalRoot {
		return nil, errors.Join(ErrUnknown, fmt.Errorf("commit1 requires the original live Root; new Root recovery is separate"))
	}
	raw, id, e := arrayPopulateHistoryRaw(s, hostBackingGuestCommitFile)
	if e != nil {
		return nil, errors.Join(ErrUnknown, e)
	}
	var v hostBackingGuestCommitRecord
	if e = control.UnmarshalObject(raw, &v); e != nil {
		return nil, errors.Join(ErrUnknown, e)
	}
	canonical, e := json.Marshal(v)
	if e != nil || !bytes.Equal(raw, canonical) || v.ProtocolVersion != 1 || v.Scope != hostBackingGuestCommitScope || v.IntentSHA256 != o.intentSHA || v.CompletionSHA256 != o.completeSHA || v.OriginalRoot != o.currentRoot || v.Commit.MatchReferenceAndAck(o.intent.Host, o.complete.Ack) != nil {
		return nil, errors.Join(ErrUnknown, fmt.Errorf("original commit1 Guest prefix differs"), e)
	}
	return &hostBackingGuestCommitEvidence{v, physicalDigest(raw), id}, nil
}
func (o *hostBackingGuestOriginSource) recheckCommit1Locked(s *lockedState) error {
	if o == nil || o.commit1 == nil {
		return errors.Join(ErrUnknown, fmt.Errorf("memory source2 lacks this Root's durable Host commit8"))
	}
	current, e := hostBackingGuestReadGuestCommit1Locked(s, o)
	if e != nil {
		return e
	}
	if current.identity != o.commit1.identity || current.rawSHA != o.commit1.rawSHA || current.record != o.commit1.record {
		return errors.Join(ErrUnknown, fmt.Errorf("Host commit8 Guest inode or original bytes changed"))
	}
	return nil
}

// 本方法只有显式恢复入口可调用。A只支持原liveRoot；新Root/旧port恢复未实现。
func hostBackingGuestRecoverGuestCommit1Locked(ctx context.Context, s *lockedState, g *Guard, o *hostBackingGuestOriginSource) error {
	in, e := g.initialPrebootInputs(o.intent.Host.Prepared.Challenge)
	if e != nil {
		return e
	}
	if in.requirements.MemoryOriginProtocolVersion() != 3 {
		return nil
	}
	before, e := hostBackingGuestReadGuestCommit1Locked(s, o)
	if e != nil {
		return e
	}
	if e = ctx.Err(); e != nil {
		return errors.Join(ErrUnknown, e)
	}
	if e = s.syncPhysicalFile(hostBackingGuestCommitFile); e != nil {
		return errors.Join(ErrUnknown, e)
	}
	if e = s.dir.Sync(); e != nil {
		return errors.Join(ErrUnknown, e)
	}
	after, e := hostBackingGuestReadGuestCommit1Locked(s, o)
	if e != nil {
		return e
	}
	if before.rawSHA != after.rawSHA || before.identity != after.identity {
		return errors.Join(ErrUnknown, fmt.Errorf("Guest commit8 changed across explicit sync"))
	}
	o.commit1 = after
	return nil
}

func hostBackingGuestAcceptGuestCommit1Locked(ctx context.Context, s *lockedState, g *Guard, o *hostBackingGuestOriginSource, c bootprotocol.HostBackingOriginHostCommit) error {
	if ctx == nil || ctx.Err() != nil || s == nil || g == nil || o == nil {
		return errors.Join(ErrUnknown, fmt.Errorf("original Guest memory commit inputs absent"))
	}
	in, e := g.initialPrebootInputs(o.intent.Host.Prepared.Challenge)
	if e != nil {
		return e
	}
	if in.requirements.MemoryOriginProtocolVersion() != 3 {
		return errors.Join(ErrUnknown, fmt.Errorf("original ISO did not select memory handshake2"))
	}
	if e = c.MatchReferenceAndAck(o.intent.Host, o.complete.Ack); e != nil {
		return errors.Join(ErrUnknown, e)
	}
	if e = o.recheckOriginalLocked(ctx, s, g); e != nil {
		return e
	}
	if o.currentRoot != o.intent.OriginalRoot {
		return errors.Join(ErrUnknown, fmt.Errorf("memory commit1 cannot replace original producer"))
	}
	v := hostBackingGuestCommitRecord{1, hostBackingGuestCommitScope, o.intentSHA, o.completeSHA, o.currentRoot, c}
	raw, e := json.Marshal(v)
	if e != nil {
		return e
	}
	// 不覆盖已有确认；任何partial/丢同步仍Unknown，普通观察不补签。
	if _, exists, e := s.readPhysicalFile(hostBackingGuestCommitFile); e != nil || exists {
		return errors.Join(ErrUnknown, e, fmt.Errorf("Guest Host-commit history requires explicit original recovery"))
	}
	if e = s.createPhysicalFile(hostBackingGuestCommitFile, raw); e != nil {
		return errors.Join(ErrUnknown, e)
	}
	if e = g.hostBackingGuestSyncSourceLocked(ctx, s, o.intent, o.complete); e != nil {
		return e
	}
	if e = hostBackingGuestRecoverGuestCommit1Locked(ctx, s, g, o); e != nil {
		return e
	}
	return o.recheckLocked(ctx, s, g)
}

// A仅走单次9/10/11正链。7完整写也不放行：还要真正收到精确11并持久化。
// 任何丢7/8/半帧/取消都返回Unknown，不重连、不双发、不假定Guest已就绪。
func hostBackingGuestExchangeV1(ctx context.Context, port io.ReadWriter, g *Guard, prepared bootprotocol.InitialPrebootReceipt, moved bootprotocol.InitialMovableReceipt, done bootprotocol.InitialCompletion) (*hostBackingGuestOriginSource, error) {
	if ctx == nil || ctx.Err() != nil || g == nil || port == nil || done.MatchReceipt(moved) != nil {
		return nil, errors.Join(ErrUnknown, fmt.Errorf("fixed original memory Guest channel2 required"))
	}
	in, e := g.initialPrebootInputs(prepared.Challenge)
	if e != nil {
		return nil, e
	}
	if in.requirements.MemoryOriginProtocolVersion() != 3 {
		return nil, errors.Join(ErrUnknown, fmt.Errorf("memory2 not selected by original full ISO"))
	}
	host, e := bootprotocol.ReadHostBackingOriginHostReference(port)
	if e != nil {
		return nil, errors.Join(ErrUnknown, e)
	}
	if host.Prepared != prepared || host.Movable != moved || host.Completion != done {
		return nil, errors.Join(ErrUnknown, fmt.Errorf("memory2 Host changed original1..5"))
	}
	s, e := lockState(ctx, g.config.StateDir)
	if e != nil {
		return nil, e
	}
	defer s.close()
	source, e := captureHostBackingGuestOriginLocked(ctx, s, g, prepared, moved, done, host)
	if e != nil {
		return nil, e
	}
	if e = source.recheckOriginalLocked(ctx, s, g); e != nil {
		return nil, e
	}
	if e = bootprotocol.WriteHostBackingOriginGuestAck(port, source.complete.Ack); e != nil {
		return nil, errors.Join(ErrUnknown, e)
	}
	commit, e := bootprotocol.ReadHostBackingOriginHostCommit(port)
	if e != nil {
		return nil, errors.Join(ErrUnknown, e)
	}
	if e = hostBackingGuestAcceptGuestCommit1Locked(ctx, s, g, source, commit); e != nil {
		return nil, e
	}
	if e = g.hostBackingGuestInstallOriginalConfirmedSourceLocked(ctx, s, source); e != nil {
		return nil, e
	}
	return source, nil
}
