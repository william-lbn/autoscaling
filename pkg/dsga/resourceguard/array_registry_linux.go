//go:build linux

package resourceguard

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
	"golang.org/x/sys/unix"
)

// 原pin只能从真实Birth driver原SO_PEERPIDFD复制。日志数字PID/starttime或
// 注册报文均没有构造此对象的入口；Root重启丢pin后必须保持Unknown。
type arrayRegistryOriginal struct {
	pidfd, procfd int
	pending       nativeBirthPending
	birthRef      NativeBirthRef
	reservation   nativeBirthRequest
	releasedSHA   string
	mu            sync.Mutex
	current       *arrayRegistryGeneration
	retained      []*arrayRegistryGeneration
	failed        bool
}
type arrayRegistryGeneration struct {
	request    arrayRegistryWireRequest
	nonce      [32]byte
	files      [4]*os.File
	identities [4]arrayPopulateFile
	retiring   bool
	startup    [4]bool
}

func (g *arrayRegistryGeneration) close() {
	if g == nil {
		return
	}
	for _, f := range g.files {
		if f != nil {
			_ = f.Close()
		}
	}
}
func (o *arrayRegistryOriginal) close() {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.failed = true
	for _, generation := range o.retained {
		generation.close()
	}
	o.retained = nil
	if o.current != nil {
		o.current.close()
		o.current = nil
	}
	if o.pidfd >= 0 {
		_ = unix.Close(o.pidfd)
		o.pidfd = -1
	}
	if o.procfd >= 0 {
		_ = unix.Close(o.procfd)
		o.procfd = -1
	}
}

// 同一次原Poll的私有事实。不是alive权限；完整保留int n/int16 revents/原errno，不截断编码。
type arrayRegistryPIDFDObservation struct {
	FDPresent     bool   `json:"fd_present"`
	PollCalled    bool   `json:"poll_called"`
	N             int    `json:"n"`
	Revents       int16  `json:"revents"`
	Errno         uint64 `json:"errno"`
	ErrnoKnown    bool   `json:"errno_known"`
	Attempts      int    `json:"attempts"`
	Interruptions int    `json:"interruptions"`
}

func arrayRegistryPIDFDAlive(fd int) error {
	_, e := arrayRegistryPIDFDAliveBounded(fd)
	return e
}
func arrayRegistryPIDFDAliveObservation(fd int) (arrayRegistryPIDFDObservation, error) {
	out := arrayRegistryPIDFDObservation{FDPresent: fd >= 0}
	if fd < 0 {
		return out, fmt.Errorf("original pidfd missing")
	}
	p := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
	out.PollCalled = true
	out.Attempts = 1
	n, err := unix.Poll(p, 0)
	out.N, out.Revents = n, p[0].Revents
	if err != nil {
		if err == unix.EINTR {
			out.Interruptions = 1
		}
		if errno, ok := err.(unix.Errno); ok {
			out.Errno, out.ErrnoKnown = uint64(errno), true
		}
		return out, err
	}
	if n != 0 || p[0].Revents != 0 {
		return out, fmt.Errorf("original pidfd exited or unknown")
	}
	return out, nil
}

// Retry only the read-only poll on the same pinned descriptor. An interrupted
// read is never evidence that the original task is alive.
func arrayRegistryPIDFDAliveBounded(fd int) (arrayRegistryPIDFDObservation, error) {
	var out arrayRegistryPIDFDObservation
	for {
		current, e := arrayRegistryPIDFDAliveObservation(fd)
		more := out.recordPoll(current, e)
		if !more {
			return out, e
		}
	}
}

// Preserve the last kernel result and the totals for this descriptor. Never
// restart on a reported event, an absent descriptor or an ambiguous failure.
func (o *arrayRegistryPIDFDObservation) recordPoll(current arrayRegistryPIDFDObservation, err error) bool {
	current.Attempts += o.Attempts
	current.Interruptions += o.Interruptions
	*o = current
	return err == unix.EINTR && o.FDPresent && o.PollCalled && o.N <= 0 &&
		o.Revents == 0 && o.Attempts < 4
}
func arrayRegistryDup(fd int) (int, error) {
	if fd < 0 {
		return -1, fmt.Errorf("original descriptor missing")
	}
	return unix.FcntlInt(uintptr(fd), unix.F_DUPFD_CLOEXEC, 0)
}

// 与旧Birth同一个worker/driver执行；原released四链fsync成功后才移交pin。
// 它仍不产生normal许可，也不让Root自身或Go launcher先进入PG任务域。
// caller必须持原resource flock，stage/state不允许在callback中重入withRecord。
func runArrayRegistryBirthTraceSession(ctx context.Context, conn *net.UnixConn, cfg nativeBirthTraceConfig, stage *nativeBirthStage, guard *Guard, splitInputs normalSplitInputs, launchPin *arrayLaunchPin, timing *nativeRPCTiming) (nativeBirthTraceTranscript, *arrayRegistryOriginal, error) {
	var original *arrayRegistryOriginal
	if ctx == nil {
		return nativeBirthTraceTranscript{}, nil, fmt.Errorf("array Birth requires bounded original context")
	}
	deadline, bounded := ctx.Deadline()
	if !bounded || !deadline.After(time.Now()) || deadline.After(time.Now().Add(30*time.Second)) || ctx.Err() != nil {
		return nativeBirthTraceTranscript{}, nil, fmt.Errorf("array Birth original deadline missing")
	}
	if guard == nil || stage == nil || conn == nil || stage.snapshot.Pending.Original != cfg.Original || stage.snapshot.Pending.Source.BinarySHA256 != fmt.Sprintf("%x", cfg.BinarySHA256) {
		return nativeBirthTraceTranscript{}, nil, fmt.Errorf("array registry requires original Birth writer/source")
	}
	expected, expectedErr := stage.snapshot.Pending.Source.expected(stage.snapshot.Pending.Nonce, stage.snapshot.Pending.Original.AddressSpaceMaxBytes)
	if expectedErr != nil || cfg.Expected != expected || cfg.PeerUID != stage.snapshot.Pending.PeerUID || cfg.PeerGID != stage.snapshot.Pending.PeerGID || cfg.PeerUID == 0 || cfg.PeerGID == 0 || cfg.AuditBinary == nil || cfg.BinarySHA256 == [32]byte{} {
		return nativeBirthTraceTranscript{}, nil, fmt.Errorf("array Birth exact original driver fields changed")
	}
	defer conn.Close()
	tr, err := nativeTraceRunLockedWorker(func(tid int) (nativeBirthTraceTranscript, error, bool) {
		driver, e := newNativeBirthTraceKernel(conn, cfg, tid)
		if e != nil {
			return nativeBirthTraceTranscript{}, e, false
		}
		defer driver.close()
		timing.driverMS = timing.elapsed()
		if launchPin == nil || launchPin.pending != stage.snapshot.Pending {
			return nativeBirthTraceTranscript{}, errors.Join(ErrUnknown, fmt.Errorf("native original pre-exec pin missing")), false
		}
		if e := arrayMatchPIDFD(launchPin.pidfd, driver.pidfd); e != nil {
			return nativeBirthTraceTranscript{}, errors.Join(ErrUnknown, fmt.Errorf("match native launch pidfds: %w", e)), false
		}

		// 固定生产hook：真正原生已被本线程ptrace停住且PMbase完整审计后，
		// 在ACK前先持久迁组意图→同原PID迁private→读回→完成前缀，再存Base。
		// 不是请求/配置可注入的callback，不让Go多线程helper提前进入private。
		cfg.Persist = func(call context.Context, phase nativeFilterPhase, tr nativeBirthTraceTranscript) error {
			if phase == nativeFilterPMBase {
				timing.moveStartMS = timing.elapsed()
				if err := moveArrayNativeBirthPrivateLocked(call, guard, stage, driver, splitInputs, tr); err != nil {
					return err
				}
				timing.moveDoneMS = timing.elapsed()
			}
			if phase == nativeFilterPMFinal {
				timing.finalMS = timing.elapsed()
				if err := launchPin.stderr.verifyNativeFinal(call, guard, stage.state, driver.pidfd); err != nil {
					return err
				}
			}
			return stage.persist(call, phase, tr)
		}
		transcript, e, retire := nativeBirthTraceFlow(ctx, cfg, driver, tid)
		if e != nil {
			return transcript, e, retire
		}
		if e = driver.alive(); e != nil {
			return transcript, e, retire
		}
		pidfd, e := arrayRegistryDup(driver.pidfd)
		if e != nil {
			return transcript, e, retire
		}
		procfd, e := arrayRegistryDup(driver.procfd)
		if e != nil {
			_ = unix.Close(pidfd)
			return transcript, e, retire
		}
		candidate := &arrayRegistryOriginal{pidfd: pidfd, procfd: procfd, pending: stage.snapshot.Pending, birthRef: stage.snapshot.Ref, reservation: transcript.Request}
		// PM可能已connect等待数组服务，但释放本原flock/发布对象前不得让它预触。
		if e = stage.released(ctx, transcript); e != nil {
			candidate.close()
			return transcript, e, retire
		}
		if e = launchPin.stderr.releasedOriginalFinal(); e != nil {
			candidate.close()
			return transcript, e, retire
		}
		candidate.releasedSHA = stage.previous
		original = candidate
		return transcript, nil, retire
	})
	if err != nil {
		if original != nil {
			original.close()
		}
		return tr, nil, errors.Join(ErrUnknown, err)
	}
	if original == nil {
		return tr, nil, errors.Join(ErrUnknown, fmt.Errorf("array original pin was not transferred"))
	}
	return tr, original, nil
}

func (o *arrayRegistryOriginal) verifyOriginal() error {
	if o == nil || o.failed || o.pending.validate() != nil || o.birthRef.validate() != nil || !physicalDigestValid(o.releasedSHA) {
		return fmt.Errorf("array original Birth pin unavailable")
	}
	if err := arrayRegistryPIDFDAlive(o.pidfd); err != nil {
		return err
	}
	raw, err := nativeTraceProcText(o.procfd, "stat")
	if err != nil {
		return err
	}
	ticks, err := postmasterTicks(raw, o.pending.Original.PostmasterPID)
	if err != nil || ticks != uint64(o.pending.Original.PostmasterStartTicks) {
		return fmt.Errorf("array original PM start changed")
	}
	status, err := nativeTraceProcText(o.procfd, "status")
	if err != nil {
		return err
	}
	if err = processUID(status, uint64(o.pending.PeerUID)); err != nil {
		return err
	}
	if err = nativeBirthCurrentConsumer(o.pending); err != nil {
		return err
	}
	return arrayRegistryPIDFDAlive(o.pidfd)
}

// readlink文本只供诊断，不用它重新open；精确range magic link才是原shmem对象。
// dirfd钉住已核proc，打开前后确认同原pidfd存活；不接受SCM_RIGHTS/租户路径。
func arrayRegistryOpenMappings(procfd int, pidfd int, request arrayRegistryWireRequest) ([4]*os.File, [4]arrayPopulateFile, error) {
	var files [4]*os.File
	var identities [4]arrayPopulateFile
	cleanup := func(err error) ([4]*os.File, [4]arrayPopulateFile, error) {
		for _, f := range files {
			if f != nil {
				_ = f.Close()
			}
		}
		return [4]*os.File{}, [4]arrayPopulateFile{}, err
	}
	if err := arrayRegistryPIDFDAlive(pidfd); err != nil {
		return cleanup(atArrayPoint(arrayPointPinBefore, err))
	}
	maps, err := nativeTraceProcText(procfd, "maps")
	if err != nil {
		return cleanup(err)
	}
	mapfd, err := unix.Openat(procfd, "map_files", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return cleanup(err)
	}
	defer unix.Close(mapfd)
	seen := map[[2]uint64]bool{}
	for i, r := range request.Ranges {
		name := strconv.FormatUint(r.Base, 16) + "-" + strconv.FormatUint(r.Base+r.Mapped, 16)
		var fields []string
		for _, line := range strings.Split(maps, "\n") {
			parts := strings.Fields(line)
			if len(parts) > 0 && parts[0] == name {
				if fields != nil {
					return cleanup(fmt.Errorf("array maps range duplicated"))
				}
				fields = parts
			}
		}
		if len(fields) < 5 || fields[1] != "rw-s" || fields[2] != "00000000" {
			return cleanup(fmt.Errorf("array exact RW shared VMA missing"))
		}
		inode, e := strconv.ParseUint(fields[4], 10, 64)
		if e != nil || inode == 0 {
			return cleanup(fmt.Errorf("array backing inode missing"))
		}
		dev := strings.Split(fields[3], ":")
		if len(dev) != 2 {
			return cleanup(fmt.Errorf("array mapping dev malformed"))
		}
		major, e1 := strconv.ParseUint(dev[0], 16, 32)
		minor, e2 := strconv.ParseUint(dev[1], 16, 32)
		if e1 != nil || e2 != nil {
			return cleanup(fmt.Errorf("array mapping dev malformed"))
		}
		// 此处有意不加O_NOFOLLOW：我们要打开内核map_files magic link本身的对象。
		fd, e := unix.Openat(mapfd, name, unix.O_RDWR|unix.O_CLOEXEC, 0)
		if e != nil {
			return cleanup(e)
		}
		files[i] = os.NewFile(uintptr(fd), "original-array-shmem")
		var st unix.Stat_t
		var fs unix.Statfs_t
		if unix.Fstat(fd, &st) != nil || unix.Fstatfs(fd, &fs) != nil || (request.wireVersion() == 1 && fs.Type != unix.TMPFS_MAGIC || request.wireVersion() == 2 && (fs.Type != unix.HUGETLBFS_MAGIC || uint64(fs.Bsize) != r.Page)) || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Ino != inode || uint64(unix.Major(st.Dev)) != major || uint64(unix.Minor(st.Dev)) != minor || st.Size != int64(r.Mapped) || seen[[2]uint64{st.Dev, st.Ino}] {
			return cleanup(fmt.Errorf("array original backing identity/span differs"))
		}
		if request.wireVersion() == 2 {
			seals, e := unix.FcntlInt(uintptr(fd), unix.F_GET_SEALS, 0)
			if e != nil || seals&(unix.F_SEAL_GROW|unix.F_SEAL_SHRINK) != (unix.F_SEAL_GROW|unix.F_SEAL_SHRINK) {
				return cleanup(fmt.Errorf("original huge backing seals differ"))
			}
			if e = arrayRegistryHugeSmaps(procfd, r); e != nil {
				return cleanup(e)
			}
		}
		seen[[2]uint64{st.Dev, st.Ino}] = true
		identities[i] = arrayPopulateFile{Device: control.Uint64(st.Dev), Inode: control.Uint64(st.Ino), FileBytes: control.Uint64(st.Size)}
	}
	if err := arrayRegistryPIDFDAlive(pidfd); err != nil {
		return cleanup(atArrayPoint(arrayPointPinAfter, err))
	}
	return files, identities, nil
}

// 精确原VMA的内核页型和NORESERVE，不能从PG报文或memfd名字推断。
func arrayRegistryHugeSmaps(procfd int, r arrayRegistryWireRange) error {
	fd, err := unix.Openat(procfd, "smaps", unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	f := os.NewFile(uintptr(fd), "original-array-smaps")
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, (8<<20)+1))
	if err != nil {
		return err
	}
	if len(raw) > 8<<20 {
		return fmt.Errorf("original smaps exceeds bound")
	}
	return arrayRegistryHugeSmapsText(string(raw), r)
}
func arrayRegistryHugeSmapsText(raw string, r arrayRegistryWireRange) error {
	name := strconv.FormatUint(r.Base, 16) + "-" + strconv.FormatUint(r.Base+r.Mapped, 16)
	active, found, page, flags := false, 0, false, false
	for _, line := range strings.Split(raw, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		if strings.Contains(fields[0], "-") && !strings.HasSuffix(fields[0], ":") {
			active = fields[0] == name
			if active {
				found++
			}
			continue
		}
		if !active {
			continue
		}
		if fields[0] == "KernelPageSize:" {
			if len(fields) != 3 || fields[2] != "kB" || page {
				return fmt.Errorf("original huge page size duplicated/malformed")
			}
			kb, err := strconv.ParseUint(fields[1], 10, 64)
			if err != nil || kb != r.Page/1024 {
				return fmt.Errorf("original huge page size differs")
			}
			page = true
		}
		if fields[0] == "VmFlags:" {
			if flags {
				return fmt.Errorf("original huge VMA flags duplicated")
			}
			ht, nr := false, false
			for _, flag := range fields[1:] {
				if flag == "ht" {
					ht = true
				}
				if flag == "nr" {
					nr = true
				}
			}
			if !ht || !nr {
				return fmt.Errorf("original huge VMA lacks actual HugeTLB/NORESERVE")
			}
			flags = true
		}
	}
	if found != 1 || !page || !flags {
		return fmt.Errorf("original huge VMA facts absent/ambiguous")
	}
	return nil
}
