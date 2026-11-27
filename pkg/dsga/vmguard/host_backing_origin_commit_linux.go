//go:build linux

package vmguard

import (
	"context"
	"fmt"
	"github.com/neondatabase/autoscaling/pkg/dsga/bootprotocol"
	"reflect"
)

type hostBackingHostCommitRecord struct {
	ProtocolVersion uint32                                   `json:"protocol_version"`
	Scope           string                                   `json:"scope"`
	Commit          bootprotocol.HostBackingOriginHostCommit `json:"commit"`
	SourceSHA256    string                                   `json:"source_sha256"`
	InitialWAL      [8]string                                `json:"initial_wal"`
	InitialFiles    [8][3]uint64                             `json:"initial_files"`
	Directory       [4]uint64                                `json:"directory"`
	OriginalFiles   [4][3]uint64                             `json:"original_files"`
}
type hostBackingHostCommitEvidence struct {
	record   hostBackingHostCommitRecord
	rawSHA   string
	identity [3]uint64
}

func (o *hostBackingHostOriginSource) recheckCommitLocked(s *lockedState) error {
	if o == nil || o.commit == nil || o.ack == nil {
		return ErrUnknown
	}
	v := o.commit.record
	if v.ProtocolVersion != 1 || v.Scope != "original-host-backing-durable-commit-v1" || v.SourceSHA256 != o.rawSHA || v.InitialWAL != o.record.InitialWAL || v.InitialFiles != o.record.InitialFiles || v.Directory != o.record.Directory || v.OriginalFiles != o.files || v.Commit.MatchReferenceAndAck(o.reference, *o.ack) != nil {
		return ErrUnknown
	}
	raw := initialBootCanonical(v)
	if initialBootSHA(raw) != o.commit.rawSHA {
		return ErrUnknown
	}
	id, err := hostBackingFileIdentity(s, hostBackingCommitFile, raw)
	if err != nil || id != o.commit.identity {
		return fmt.Errorf("original Host Commit11 inode changed: %v", err)
	}
	return nil
}
func persistHostBackingCommitLocked(ctx context.Context, s *lockedState, o *hostBackingHostOriginSource) (bootprotocol.HostBackingOriginHostCommit, error) {
	var none bootprotocol.HostBackingOriginHostCommit
	if o == nil || o.ack == nil || s == nil || s.dir == nil || s.lock == nil {
		return none, ErrUnknown
	}
	if err := o.recheckOriginalLocked(ctx, s, true); err != nil {
		return none, err
	}
	// 仍在原出生minimum才产生首次11；运行期read绝不调用本写者。
	probe := &initialBaseQMP{source: o.source, q: o.owner.q, process: o.process}
	actual, err := probe.inspect(ctx)
	if err != nil {
		return none, err
	}
	if actual.RequestedBytes != o.source.Identity.MinimumBytes || actual.ActualBytes != o.source.Identity.MinimumBytes {
		return none, fmt.Errorf("Host Commit11 initial target changed")
	}
	for i := range initialBootStages {
		if err = ctx.Err(); err != nil {
			return none, err
		}
		raw, err := initialBootReadFile(s, initialBootFile(i))
		if err != nil || initialBootSHA(raw) != o.record.InitialWAL[i] {
			return none, ErrUnknown
		}
		if err = normalMemoryHostSyncExisting(s, initialBootFile(i), raw, o.record.InitialFiles[i]); err != nil {
			return none, err
		}
	}
	for i, n := range []string{hostBackingLaunchFile, hostBackingSourceFile, hostBackingReferenceFile, hostBackingAckFile} {
		var raw []byte
		switch i {
		case 0:
			raw = initialBootCanonical(*o.launch.launch)
		case 1:
			raw = initialBootCanonical(o.record)
		case 2:
			raw = initialBootCanonical(o.reference)
		case 3:
			raw = initialBootCanonical(*o.ack)
		}
		if err = hostBackingSyncExisting(s, n, raw, o.files[i]); err != nil {
			return none, err
		}
	}
	if err = s.dir.Sync(); err != nil {
		return none, err
	}
	if err = o.recheckOriginalLocked(ctx, s, true); err != nil {
		return none, err
	}
	commit, err := bootprotocol.NewHostBackingOriginHostCommit(o.reference, *o.ack)
	if err != nil {
		return none, err
	}
	record := hostBackingHostCommitRecord{1, "original-host-backing-durable-commit-v1", commit, o.rawSHA, o.record.InitialWAL, o.record.InitialFiles, o.record.Directory, o.files}
	raw := initialBootCanonical(record)
	if err = hostBackingWriteOnce(s, hostBackingCommitFile, raw); err != nil {
		return none, err
	}
	id, err := hostBackingFileIdentity(s, hostBackingCommitFile, raw)
	if err != nil {
		return none, err
	}
	o.commit = &hostBackingHostCommitEvidence{record, initialBootSHA(raw), id}
	if err = o.recheckOriginalLocked(ctx, s, true); err != nil {
		o.commit = nil
		return none, err
	}
	if err = o.recheckCommitLocked(s); err != nil {
		o.commit = nil
		return none, err
	}
	return commit, nil
}

// 同原channel单次5→9→10→Host完整Sync→11；无新ACK、无重连/重采源或QMP写。
func (c *initialBootChannel) completeWithHostBackingOrigin(ctx context.Context, s *lockedState, o *hostBackingHostOriginSource) (bootprotocol.HostBackingOriginGuestAck, error) {
	var none bootprotocol.HostBackingOriginGuestAck
	if c == nil || o == nil || o.owner == nil || o.process == nil {
		return none, ErrUnknown
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.process != o.process || !reflect.DeepEqual(c.source, o.source) || c.prepared != o.reference.Prepared || c.observed != o.reference.Movable {
		return none, c.failLocked(fmt.Errorf("Host channel changed original1..4"))
	}
	if err := o.recheckOriginalLocked(ctx, s, false); err != nil {
		return none, c.failLocked(err)
	}
	stop, err := c.beginLocked(ctx, 2)
	if err != nil {
		return none, err
	}
	defer stop()
	if err = bootprotocol.WriteInitialCompletion(c.conn, o.reference.Completion); err != nil {
		return none, c.failLocked(err)
	}
	if err = bootprotocol.WriteHostBackingOriginHostReference(c.conn, o.reference); err != nil {
		return none, c.failLocked(err)
	}
	ack, err := bootprotocol.ReadHostBackingOriginGuestAck(c.conn)
	if err != nil {
		return none, c.failLocked(err)
	}
	if err = ack.MatchReference(o.reference); err != nil {
		return none, c.failLocked(err)
	}
	if err = c.process.checkPeer(&qmpConnection{conn: c.conn}, c.source); err != nil {
		return none, c.failLocked(err)
	}
	if err = hostBackingWriteOnce(s, hostBackingAckFile, initialBootCanonical(ack)); err != nil {
		return none, c.failLocked(err)
	}
	o.files[3], err = hostBackingFileIdentity(s, hostBackingAckFile, initialBootCanonical(ack))
	if err != nil {
		return none, c.failLocked(err)
	}
	o.ack = &ack
	commit, err := persistHostBackingCommitLocked(ctx, s, o)
	if err != nil {
		return none, c.failLocked(err)
	}
	if err = bootprotocol.WriteHostBackingOriginHostCommit(c.conn, commit); err != nil {
		return none, c.failLocked(err)
	}
	c.phase = 3
	c.closeLocked()
	return ack, nil
}
