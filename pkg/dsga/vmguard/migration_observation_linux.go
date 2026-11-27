//go:build linux

package vmguard

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"time"

	vmv1 "github.com/neondatabase/autoscaling/neonvm/apis/neonvm/v1"
	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
	"github.com/neondatabase/autoscaling/pkg/api/runnercpu"
	"golang.org/x/sys/unix"
)

// 此入口只打开既有锁；缺锁/换锁都保持unknown，绝不O_CREAT或fsync修复。
// 与原writer使用同一inode flock，原唯一Wait另由processGuard串行关闭句柄。
func lockOriginalMigrationObservation(ctx context.Context, path string) (*lockedState, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, fmt.Errorf("original absolute Runner journal required")
	}
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	s := &lockedState{dir: os.NewFile(uintptr(fd), path)}
	fail := func(err error) (*lockedState, error) { s.close(); return nil, err }
	if err = privateFile(fd, unix.S_IFDIR); err != nil {
		return fail(err)
	}
	lockfd, err := unix.Openat(fd, "lock", unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return fail(err)
	}
	s.lock = os.NewFile(uintptr(lockfd), "original-migration-observation-lock")
	if err = privateFile(lockfd, unix.S_IFREG); err != nil {
		return fail(err)
	}
	for {
		if err = ctx.Err(); err != nil {
			return fail(err)
		}
		err = unix.Flock(lockfd, unix.LOCK_EX|unix.LOCK_NB)
		if err == nil {
			break
		}
		if !errors.Is(err, unix.EWOULDBLOCK) && !errors.Is(err, unix.EINTR) {
			return fail(err)
		}
		select {
		case <-ctx.Done():
			return fail(ctx.Err())
		case <-time.After(10 * time.Millisecond):
		}
	}
	var opened, actual unix.Stat_t
	if err = unix.Fstat(lockfd, &opened); err != nil {
		return fail(err)
	}
	if err = unix.Fstatat(fd, "lock", &actual, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return fail(err)
	}
	if opened.Dev != actual.Dev || opened.Ino != actual.Ino || opened.Nlink != 1 || actual.Mode&unix.S_IFMT != unix.S_IFREG {
		return fail(fmt.Errorf("original Runner lock inode changed"))
	}
	return s, nil
}
func migrationObservationRecord(s *lockedState) (*record, []byte, error) {
	fd, err := unix.Openat(int(s.dir.Fd()), "state.json", unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, nil, err
	}
	f := os.NewFile(uintptr(fd), "original-migration-memory-record")
	defer f.Close()
	if err = privateFile(fd, unix.S_IFREG); err != nil {
		return nil, nil, err
	}
	raw, err := io.ReadAll(io.LimitReader(f, 64*1024+1))
	if err != nil || len(raw) == 0 || len(raw) > 64*1024 {
		return nil, nil, errors.Join(err, fmt.Errorf("original memory record exceeds bound"))
	}
	var rec record
	if err = control.UnmarshalObject(raw, &rec); err != nil {
		return nil, nil, err
	}
	if err = rec.validate(); err != nil {
		return nil, nil, err
	}
	canonical, err := json.Marshal(rec)
	if err != nil || !bytes.Equal(canonical, raw) {
		return nil, nil, fmt.Errorf("original memory record is not canonical")
	}
	return &rec, raw, nil
}
func migrationCommandArguments(raw []byte, source initialBootSource) (machine, cpu string, err error) {
	if len(raw) == 0 || len(raw) > 64*1024 || raw[len(raw)-1] != 0 {
		return "", "", fmt.Errorf("bounded original QEMU cmdline required")
	}
	args := strings.Split(string(raw[:len(raw)-1]), "\x00")
	encoded, e := json.Marshal([]any{source.QEMUPath, args})
	if e != nil || SourceDigest(encoded) != source.CommandSHA256 {
		return "", "", fmt.Errorf("actual QEMU command differs from pre-Start source")
	}
	for i := 1; i < len(args); i++ {
		if args[i] != "-machine" && args[i] != "-cpu" {
			continue
		}
		if i+1 >= len(args) {
			return "", "", fmt.Errorf("QEMU machine/CPU option lacks value")
		}
		if args[i] == "-machine" {
			if machine != "" {
				return "", "", fmt.Errorf("unsupported repeated machine option")
			}
			machine = args[i+1]
		} else {
			if cpu != "" {
				return "", "", fmt.Errorf("unsupported repeated CPU option")
			}
			cpu = args[i+1]
		}
		i++
	}
	if machine == "" || len(machine) > 512 || cpu == "" || len(cpu) > 128 {
		return "", "", fmt.Errorf("original configured machine/CPU absent")
	}
	for _, c := range cpu {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			return "", "", fmt.Errorf("only an explicit unmodified CPU model is supported by this observer")
		}
	}
	return machine, cpu, nil
}
func migrationModelDigest(raw []byte, model string) (string, error) {
	if control.ValidateJSON(raw, qmpFrameLimit, 4096) != nil {
		return "", fmt.Errorf("invalid actual CPU model expansion")
	}
	var result struct {
		Model struct {
			Name  string                     `json:"name"`
			Props map[string]json.RawMessage `json:"props"`
		} `json:"model"`
	}
	if control.UnmarshalObject(raw, &result) != nil || result.Model.Name != model || len(result.Model.Props) == 0 {
		return "", fmt.Errorf("actual CPU model expansion is incomplete or foreign")
	}
	// UseNumber保留完整整数，Marshal对map排序；不把QMP帧顺序/浮点舍入变成ABI。
	var decoded any
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	if err := decoder.Decode(&decoded); err != nil {
		return "", err
	}
	canonical, err := json.Marshal(decoded)
	if err != nil {
		return "", err
	}
	return SourceDigest(canonical), nil
}
func migrationQMPStatus(raw []byte) (string, bool, error) {
	if control.ValidateJSON(raw, qmpFrameLimit, 4096) != nil {
		return "", false, fmt.Errorf("invalid original QMP run status")
	}
	var status struct {
		Running    *bool  `json:"running"`
		Status     string `json:"status"`
		Singlestep *bool  `json:"singlestep"`
	}
	if control.UnmarshalObject(raw, &status) != nil || status.Running == nil || status.Singlestep == nil || *status.Singlestep {
		return "", false, fmt.Errorf("incomplete original QMP run status")
	}
	return status.Status, *status.Running, nil
}

// ObserveMigrationExecution不发QMP动作、不推进floor/日志，不提供Idle/Permit。
// 原QEMU退出后不能用numeric PID重建观察者；缺完整原初启链明确不支持。
// 该source版本只接受已实现normal backing，Runtime2需独立原Host backing链。
func (r *Runner) ObserveMigrationExecution(ctx context.Context, nonce string) (*MigrationExecutionReadback, error) {
	if runnercpu.ValidateObservationNonce(nonce) != nil {
		return nil, fmt.Errorf("canonical migration observation nonce required")
	}
	if r == nil || r.engine == nil || r.store == nil {
		return nil, fmt.Errorf("original Runner migration observer unavailable")
	}
	l, ok := r.initial.(*linuxInitialLifecycle)
	if !ok || l == nil {
		return nil, errInitialBootUnavailable
	}
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	l.processGuard.RLock()
	defer l.processGuard.RUnlock()
	src, p, err := l.sourceAndProcessLocked()
	if err != nil {
		return nil, err
	}
	s, err := lockOriginalMigrationObservation(ctx, r.engine.dir)
	if err != nil {
		return nil, err
	}
	defer s.close()
	if err = l.gateLocked(s); err != nil {
		return nil, err
	}
	rec, raw, err := migrationObservationRecord(s)
	if err != nil {
		return nil, err
	}
	if rec.Identity != r.birth.Identity || rec.BindingClaim != r.engine.binding || rec.Pending != nil {
		return nil, ErrUnknown
	}
	for _, name := range []string{"birth-abort.json", "process-exit.json"} {
		data, e := s.readProcessFile(name)
		if e != nil {
			return nil, e
		}
		if data != nil {
			return nil, ErrStopped
		}
	}
	first, err := r.store.Load(ctx)
	if err != nil {
		return nil, err
	}
	vm := first.VirtualMachine()
	if vm.DeletionTimestamp != nil || vm.Generation <= 0 || vm.Status.RestartCount != 0 || vm.Status.PodName != r.pod || vm.Status.Node != r.node || vm.Spec.DSGABootstrap == nil || vm.Spec.DSGABootstrap.RuntimeContractVersion != vmv1.RuntimeContractFixedCPU {
		return nil, fmt.Errorf("original normal Runner VM execution scope changed or is unsupported")
	}
	a, err := r.authorize(ctx)
	if err != nil {
		return nil, err
	}
	if a.Owner != rec.Floor || a.LeaseUID != rec.LeaseUID || a.Denied != nil || a.Command != nil {
		return nil, ErrUnknown
	}
	entries, err := initialBootRead(s)
	if err != nil {
		return nil, err
	}
	if len(entries) != len(initialBootStages) {
		return nil, ErrUnknown
	}
	fd, err := unix.Openat(int(p.proc.Fd()), "cmdline", unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), "original-qemu-migration-argv")
	cmdline, err := io.ReadAll(io.LimitReader(f, 64*1024+1))
	closeErr := f.Close()
	if err != nil || closeErr != nil {
		return nil, errors.Join(err, closeErr)
	}
	machine, cpu, err := migrationCommandArguments(cmdline, src)
	if err != nil {
		return nil, err
	}
	c, err := l.q.connect(ctx)
	if err != nil {
		return nil, err
	}
	defer c.close()
	if err = p.checkPeer(c, src); err != nil {
		return nil, err
	}
	in, err := initialBootGeometryReadContext(ctx, l.q, c)
	if err != nil {
		return nil, err
	}
	geometry, err := decodeOriginalMemoryGeometry(src.Identity, src.OriginalBase, in)
	if err != nil {
		return nil, err
	}
	modelRaw, err := initialQMPCommand(ctx, l.q, c, "query-cpu-model-expansion", map[string]any{"type": "full", "model": map[string]any{"name": cpu}})
	if err != nil {
		return nil, err
	}
	modelSHA, err := migrationModelDigest(modelRaw, cpu)
	if err != nil {
		return nil, err
	}
	statusRaw, err := initialQMPCommand(ctx, l.q, c, "query-status", nil)
	if err != nil {
		return nil, err
	}
	status, running, err := migrationQMPStatus(statusRaw)
	if err != nil {
		return nil, err
	}
	if err = p.checkPeer(c, src); err != nil {
		return nil, err
	}
	last, err := r.store.Load(ctx)
	if err != nil {
		return nil, err
	}
	current := last.VirtualMachine()
	if current.UID != vm.UID || current.Generation != vm.Generation || current.DeletionTimestamp != nil || !reflect.DeepEqual(current.Spec, vm.Spec) || last.State().Owner != a.Owner || current.Status.PodName != vm.Status.PodName || current.Status.Node != vm.Status.Node {
		return nil, ErrUnknown
	}
	after, err := r.authorize(ctx)
	if err != nil {
		return nil, err
	}
	if after.Owner != a.Owner || after.LeaseUID != a.LeaseUID || after.Denied != nil || after.Command != nil {
		return nil, ErrUnknown
	}
	var clock unix.Timespec
	if err = unix.ClockGettime(unix.CLOCK_BOOTTIME, &clock); err != nil || clock.Sec < 0 || clock.Nsec < 0 {
		return nil, errors.Join(err, fmt.Errorf("original Runner boot clock unavailable"))
	}
	configuration, err := json.Marshal([]any{uint32(1), src.QEMUSHA256, geometry.QEMUVersion, machine, cpu, modelSHA, src.SMPArgument, src.SMPMaximum, src.OriginalBase, src.Identity.MaximumBytes, src.Identity.BlockBytes})
	if err != nil {
		return nil, err
	}
	v := &MigrationExecutionReadback{ProtocolVersion: 1, Scope: MigrationExecutionScope, ObservationNonce: nonce, ObservedBootTimeNS: uint64(clock.Sec)*1e9 + uint64(clock.Nsec), Identity: r.birth.Identity, BirthClaim: r.engine.binding, StateClaim: r.birth.StateClaim, Owner: a.Owner, VMGeneration: vm.Generation, QEMUPID: uint32(p.pid), QEMUStartTicks: p.start, MemoryRecordSequence: rec.Sequence, MemoryRecordSHA256: SourceDigest(raw), InitialSourceSHA256: entries[0].SourceSHA256, InitialCompletionSHA256: initialBootSHA(initialBootCanonical(entries[len(entries)-1])), FrozenCommandSHA256: src.CommandSHA256, QEMUExecutableSHA256: src.QEMUSHA256, QEMUVersion: geometry.QEMUVersion, MachineArgument: machine, CPUArgument: cpu, CPUModelExpansionSHA256: modelSHA, ConfigurationSHA256: SourceDigest(configuration), MaximumVCPUs: src.SMPMaximum, BaseBytes: src.OriginalBase, Memory: Observation{geometry.RequestedBytes, geometry.ActualBytes}, Status: status, Running: running}
	if err = v.Validate(); err != nil {
		return nil, err
	}
	return v, nil
}
