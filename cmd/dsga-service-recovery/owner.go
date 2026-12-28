package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"syscall"
	"time"

	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
	"github.com/neondatabase/autoscaling/pkg/dsga/journal"
	"github.com/neondatabase/autoscaling/pkg/dsga/localcontrol"
	"github.com/neondatabase/autoscaling/pkg/dsga/owner"
	"github.com/neondatabase/autoscaling/pkg/dsga/pgexec"
	"github.com/neondatabase/autoscaling/pkg/dsga/qualificationissuer"
)

// The read-only qualification client remains read-only. The private management
// channel is selected by the installer, never by the request or the tenant.
type session struct {
	path   string
	socket os.FileInfo
	root   *qualificationissuer.LocalRoot
}

func connect(path string) (*session, error) {
	info, err := os.Lstat(path)
	if err != nil || info.Mode()&os.ModeSocket == 0 || info.Mode().Perm() != 0600 {
		return nil, errBinding
	}
	// Also checks ownership, path traversal and replaceable ancestors.
	r, err := qualificationissuer.NewLocalRoot(path, 30*time.Second)
	if err != nil {
		return nil, errBinding
	}
	return &session{path: path, socket: info, root: r}, nil
}

func (s *session) unchanged() bool {
	now, err := os.Lstat(s.path)
	return err == nil && os.SameFile(s.socket, now) && now.Mode().Perm() == 0600
}

func (s *session) observe(ctx context.Context, b binding) (*journal.Model, error) {
	read, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	// Owner -> state -> actual Root resource -> state. Both journal reads and
	// the resource reply must match the same independently selected digest.
	snap, err := s.root.ReadOwnerSnapshot(read, b.target())
	if err != nil || snap.Sequence != b.Sequence || !snap.CgroupPopulated ||
		snap.InitialAggregateMatch != nil && !*snap.InitialAggregateMatch {
		return nil, errBinding
	}
	return s.command(read, b, "")
}

func (s *session) submit(ctx context.Context, b binding, selector string) (*journal.Model, error) {
	if !canonical(selector) {
		return nil, errBinding
	}
	// The server reserves 300 seconds for the multi-stage recovery, plus
	// response time. Keep the shorter read limit off the single write.
	change, cancel := context.WithTimeout(ctx, 315*time.Second)
	defer cancel()
	return s.command(change, b, selector)
}

func (s *session) dial(ctx context.Context, _, _ string) (net.Conn, error) {
	if !s.unchanged() {
		return nil, errBinding
	}
	conn, err := (&net.Dialer{}).DialContext(ctx, "unix", s.path)
	if err != nil {
		return nil, errBinding
	}
	if !s.unchanged() {
		conn.Close()
		return nil, errBinding
	}
	return conn, nil
}

func (s *session) command(ctx context.Context, b binding, selector string) (*journal.Model, error) {
	cmd := control.CoordinationCommand{ProtocolVersion: 1, Instance: b.target().Owner.Instance, ExpectedOwnerEpoch: b.Epoch, Action: control.CoordinationState}
	if selector != "" {
		cmd.Action = control.CoordinationRecoverServiceLifecycle
		cmd.Selector = selector
	}
	if cmd.Validate() != nil {
		return nil, errBinding
	}
	body, err := json.Marshal(cmd)
	if err != nil {
		return nil, errBinding
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://dsga-agent"+localcontrol.CommandPath, bytes.NewReader(body))
	if err != nil {
		return nil, errBinding
	}
	req.Header.Set("Content-Type", "application/json")
	// Use one fresh local connection, no redirects, proxies, or replayable body.
	req.GetBody = nil
	tr := &http.Transport{DialContext: s.dial, DisableKeepAlives: true, DisableCompression: true}
	defer tr.CloseIdleConnections()
	resp, err := tr.RoundTrip(req)
	if err != nil {
		return nil, errBinding
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK || resp.Header.Get("Cache-Control") != "no-store" ||
		resp.Header.Get("Content-Type") != "application/json" {
		return nil, errBinding
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, journal.MaxRawBytes+1))
	if err != nil || !s.unchanged() || ctx.Err() != nil {
		return nil, errBinding
	}
	return checkedResult(raw, b, selector != "")
}

func checkedResult(raw []byte, b binding, write bool) (*journal.Model, error) {
	var r owner.CoordinationResult
	if control.UnmarshalObjectBounded(raw, &r, journal.MaxRawBytes, 16384) != nil || r.ProtocolVersion != 1 ||
		r.Instance != b.target().Owner.Instance || r.OwnerEpoch != b.Epoch || r.ResourceState != nil ||
		r.State == nil || r.State.Validate() != nil {
		return nil, errBinding
	}
	if !write {
		if r.Progress != pgexec.Idle || !b.matches(r.State) {
			return nil, errBinding
		}
	} else if r.Progress != pgexec.Recorded || r.State.Sequence <= b.Sequence ||
		r.State.Owner.Epoch != b.Epoch || holderDigest(r.State.Owner.HolderID) != b.Holder ||
		r.State.PGInstance == nil || *r.State.PGInstance != control.Instance(r.Instance) {
		return nil, errBinding
	}
	return r.State, nil
}

func checkEvidenceDirectory(dir string) error {
	if !filepath.IsAbs(dir) || filepath.Clean(dir) != dir {
		return errBinding
	}
	real, err := filepath.EvalSymlinks(dir)
	if err != nil || real != dir {
		return errBinding
	}
	for path := dir; ; path = filepath.Dir(path) {
		info, err := os.Lstat(path)
		if err != nil || !info.IsDir() || info.Mode().Perm()&0022 != 0 {
			return errBinding
		}
		stat, ok := info.Sys().(*syscall.Stat_t)
		if !ok || stat.Uid != 0 && stat.Uid != uint32(os.Geteuid()) {
			return errBinding
		}
		if path == dir && (info.Mode().Perm() != 0700 || stat.Uid != uint32(os.Geteuid())) {
			return errBinding
		}
		if path == filepath.Dir(path) {
			break
		}
	}
	return nil
}

// claim is a write-ahead record in the deployment's existing private,
// durable operation directory. An incomplete file also blocks redispatch.
// Journals and credentials never enter the file. No cleanup on a failed call.
func claim(dir string, p intent) error {
	if err := checkEvidenceDirectory(dir); err != nil {
		return err
	}
	d, err := os.Open(dir)
	if err != nil {
		return errBinding
	}
	defer d.Close()
	// The selected closure, not a timestamp or an invocation ID, fixes the
	// name. An updated journal alone cannot turn an unknown call into a retry.
	f, err := os.OpenFile(filepath.Join(dir, "recovery-"+p.Selector+".intent"), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return errBinding
	}
	_, err = f.WriteString(p.fingerprint() + "\n")
	if err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err != nil || closeErr != nil || d.Sync() != nil {
		return errBinding
	}
	return nil
}
