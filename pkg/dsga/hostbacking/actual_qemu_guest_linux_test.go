//go:build linux

package hostbacking

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

type componentQMP struct {
	conn     *net.UnixConn
	decoder  *json.Decoder
	encoder  *json.Encoder
	sequence uint64
}

func (c *componentQMP) execute(name string, args any) (json.RawMessage, error) {
	c.sequence++
	id := c.sequence
	if err := c.encoder.Encode(map[string]any{"execute": name, "arguments": args, "id": id}); err != nil {
		return nil, err
	}
	for attempt := 0; attempt < 64; attempt++ {
		var value struct {
			ID     uint64          `json:"id"`
			Return json.RawMessage `json:"return"`
			Error  json.RawMessage `json:"error"`
			Event  string          `json:"event"`
		}
		if err := c.decoder.Decode(&value); err != nil {
			return nil, err
		}
		if value.Event != "" {
			continue
		}
		if value.ID != id || len(value.Error) > 0 {
			return nil, fmt.Errorf("actual QMP response differs for %s: %s", name, value.Error)
		}
		return value.Return, nil
	}
	return nil, fmt.Errorf("actual QMP event stream exceeds bound")
}
func componentStartTicks(procFD int, pid int) (uint64, error) {
	fd, err := unix.Openat(procFD, "stat", unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return 0, err
	}
	f := os.NewFile(uintptr(fd), "original-component-qemu-stat")
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, 8193))
	if err != nil || len(raw) > 8192 {
		return 0, fmt.Errorf("bounded original stat required")
	}
	text := string(raw)
	a, b := strings.IndexByte(text, '('), strings.LastIndexByte(text, ')')
	if a < 1 || b < a || strings.TrimSpace(text[:a]) != strconv.Itoa(pid) {
		return 0, fmt.Errorf("original child PID changed")
	}
	fields := strings.Fields(text[b+1:])
	if len(fields) < 20 {
		return 0, fmt.Errorf("original child start missing")
	}
	return strconv.ParseUint(fields[19], 10, 64)
}

// 只在独占Linux Guest内运行真实内层QEMU；这是实际FD/VMA/内核IO组件，
// 不具备原Kube/Node/Owner来源，不授118/228 Host、Runtime2或迁移资格。
func TestHostBackingActualQEMUWithinIsolatedGuest(t *testing.T) {
	if os.Getenv("DSGA_HOST_BACKING_GUEST_COMPONENT") != "1" {
		t.Skip("requires the dedicated isolated Guest component harness")
	}
	rawBoot, err := os.ReadFile("/proc/cmdline")
	require.NoError(t, err)
	require.Contains(t, string(rawBoot), "dsga_host_backing_component=1")
	expected := os.Getenv("DSGA_HOST_BACKING_QEMU_SHA256")
	require.Len(t, expected, 64)
	image, err := os.ReadFile("/usr/bin/qemu-system-x86_64")
	require.NoError(t, err)
	digest := sha256.Sum256(image)
	require.Equal(t, expected, hex.EncodeToString(digest[:]))
	groupFD, err := unix.Open("/sys/fs/cgroup/host-backing-component", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	require.NoError(t, err)
	defer unix.Close(groupFD)
	var group unix.Stat_t
	require.NoError(t, unix.Fstat(groupFD, &group))
	ctx, cancel := context.WithTimeout(context.Background(), 35*time.Second)
	defer cancel()
	dir := t.TempDir()
	require.NoError(t, os.Chmod(dir, 0700))
	socket := filepath.Join(dir, "qmp.sock")
	geometry := Geometry{PageSizeBytes: 2 << 20, BaseBytes: 8 << 20, MaximumBytes: 16 << 20, VirtioBlockBytes: 8 << 20}
	backing, err := Create(geometry)
	require.NoError(t, err)
	defer backing.Close()
	command := exec.CommandContext(ctx, "/usr/bin/qemu-system-x86_64", "-machine", "q35,accel=tcg", "-smp", "1", "-nodefaults", "-no-user-config", "-display", "none", "-serial", "none", "-monitor", "none", "-S", "-bios", "/bios.bin", "-runas", "qemu", "-m", "size=8M,slots=1,maxmem=16M", "-object", "memory-backend-ram,id=vmem0,size=8M", "-device", "virtio-mem-pci,id=vm0,memdev=vmem0,node=0,block-size=8M,requested-size=0", "-qmp", "unix:"+socket+",server=on,wait=off")
	logFile, err := os.Create(filepath.Join(dir, "qemu.log"))
	require.NoError(t, err)
	defer logFile.Close()
	command.Stderr = logFile
	attachment, err := backing.Attach(command)
	require.NoError(t, err)
	require.NoError(t, backing.VerifyAttachment(command, attachment))
	require.NoError(t, command.Start())
	waited := false
	defer func() {
		if !waited {
			_ = command.Process.Kill()
			_ = command.Wait()
		}
		_ = backing.Close()
		if t.Failed() {
			raw, _ := os.ReadFile(logFile.Name())
			if len(raw) > 65536 {
				raw = raw[:65536]
			}
			t.Logf("actual QEMU stderr: %s", raw)
		}
	}()
	pid := command.Process.Pid
	pidFD, err := unix.PidfdOpen(pid, 0)
	require.NoError(t, err)
	defer unix.Close(pidFD)
	procFD, err := unix.Open(fmt.Sprintf("/proc/%d", pid), unix.O_PATH|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	require.NoError(t, err)
	defer unix.Close(procFD)
	ticks, err := componentStartTicks(procFD, pid)
	require.NoError(t, err)
	require.NotZero(t, ticks)
	original := func(check func(int, uint64) error) error {
		if command.ProcessState != nil {
			return fmt.Errorf("original unique Wait already completed")
		}
		poll := []unix.PollFd{{Fd: int32(pidFD), Events: unix.POLLIN}}
		n, err := unix.Poll(poll, 0)
		if err != nil || n != 0 || poll[0].Revents != 0 {
			return fmt.Errorf("original child pidfd not alive")
		}
		start, err := componentStartTicks(procFD, pid)
		if err != nil || start != ticks {
			return fmt.Errorf("original process start changed")
		}
		if err = check(pid, ticks); err != nil {
			return err
		}
		start, err = componentStartTicks(procFD, pid)
		if err != nil || start != ticks {
			return fmt.Errorf("original child changed across observation")
		}
		return nil
	}
	var conn *net.UnixConn
	for ctx.Err() == nil {
		conn, err = net.DialUnix("unix", nil, &net.UnixAddr{Name: socket, Net: "unix"})
		if err == nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	require.NoError(t, err)
	require.NotNil(t, conn)
	defer conn.Close()
	require.NoError(t, conn.SetDeadline(time.Now().Add(20*time.Second)))
	syscall, err := conn.SyscallConn()
	require.NoError(t, err)
	var peer *unix.Ucred
	var peerErr error
	require.NoError(t, syscall.Control(func(fd uintptr) { peer, peerErr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED) }))
	require.NoError(t, peerErr)
	require.EqualValues(t, pid, peer.Pid)
	qmp := &componentQMP{conn: conn, decoder: json.NewDecoder(io.LimitReader(conn, 1<<20)), encoder: json.NewEncoder(conn)}
	var greeting map[string]json.RawMessage
	require.NoError(t, qmp.decoder.Decode(&greeting))
	require.NotEmpty(t, greeting["QMP"])
	_, err = qmp.execute("qmp_capabilities", map[string]any{})
	require.NoError(t, err)
	version, err := qmp.execute("query-version", map[string]any{})
	require.NoError(t, err)
	var qv struct {
		QEMU struct{ Major, Minor, Micro uint32 }
	}
	require.NoError(t, json.Unmarshal(version, &qv))
	require.Equal(t, [3]uint32{8, 1, 5}, [3]uint32{qv.QEMU.Major, qv.QEMU.Minor, qv.QEMU.Micro})
	blockRaw, err := qmp.execute("x-query-ramblock", map[string]any{})
	require.NoError(t, err)
	blocks, err := DecodeRAMBlocks(blockRaw)
	require.NoError(t, err)
	actual, err := backing.Observe(original, attachment.BaseFD-3)
	require.NoError(t, err)
	bindings, err := backing.MatchRAMBlocks(original, blocks)
	require.NoError(t, err)
	require.NotEqual(t, bindings.Base.RegionID, bindings.Virtio.RegionID)
	kernel, err := ObserveKernel(ctx, func(check func(int, uint64, uint64, uint32, uint64) error) error {
		return original(func(p int, s uint64) error {
			raw, e := readHostAt(groupFD, "cgroup.procs")
			if e != nil {
				return e
			}
			members := "\n" + strings.TrimSpace(string(raw)) + "\n"
			if !strings.Contains(members, "\n"+strconv.Itoa(os.Getpid())+"\n") || !strings.Contains(members, "\n"+strconv.Itoa(p)+"\n") {
				return fmt.Errorf("original Runner/QEMU members missing")
			}
			return check(groupFD, uint64(group.Dev), group.Ino, uint32(p), s)
		})
	})
	require.NoError(t, err)
	require.False(t, kernel.Qualified)
	require.EqualValues(t, 256<<20, kernel.MemoryMaximum.Bytes)
	require.False(t, kernel.MemoryMaximum.Unlimited)
	report := map[string]any{"phase": "actual-qemu-mapped", "scope": "isolated_Guest_as_Host_for_fixed_QEMU_component_only", "qemu_sha256": expected, "qemu_version": qv.QEMU, "attachment": attachment, "backing": actual, "ramblocks": bindings, "kernel": kernel, "product_qualification": false}
	evidence, err := json.Marshal(report)
	require.NoError(t, err)
	fmt.Printf("HOST_BACKING_COMPONENT_EVIDENCE %s\n", evidence)
	_, _ = qmp.execute("quit", map[string]any{})
	waitErr := command.Wait()
	waited = true
	require.NoError(t, waitErr)
	require.NotNil(t, command.ProcessState)
	require.True(t, command.ProcessState.Success())
	require.Equal(t, pid, command.ProcessState.Pid())
	_, err = backing.Observe(original, attachment.BaseFD-3)
	require.Error(t, err, "old process cannot authorize a read after its unique Wait")
	require.NoError(t, backing.Close())
	var pools []KernelHugePool
	var current, reserved uint64
	for deadline := time.Now().Add(3 * time.Second); time.Now().Before(deadline); {
		raw, e := readHostAt(groupFD, "hugetlb.2MB.current")
		require.NoError(t, e)
		current, e = hostUint(raw)
		require.NoError(t, e)
		raw, e = readHostAt(groupFD, "hugetlb.2MB.rsvd.current")
		require.NoError(t, e)
		reserved, e = hostUint(raw)
		require.NoError(t, e)
		pools, e = hostPools()
		require.NoError(t, e)
		if current == 0 && reserved == 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	require.Zero(t, current)
	require.Zero(t, reserved)
	var found bool
	for _, pool := range pools {
		if pool.PageSizeBytes == 2<<20 {
			found = true
			require.EqualValues(t, 16, pool.TotalPages)
			require.EqualValues(t, 16, pool.FreePages)
			require.Zero(t, pool.ReservedPages)
			require.Zero(t, pool.SurplusPages)
		}
	}
	require.True(t, found)
	evidence, err = json.Marshal(map[string]any{"phase": "original-wait-and-fd-close", "pid": pid, "exit_code": command.ProcessState.ExitCode(), "hugetlb_current": current, "hugetlb_reserved": reserved, "pools": pools, "node_budget_release": false, "product_qualification": false})
	require.NoError(t, err)
	fmt.Printf("HOST_BACKING_COMPONENT_EVIDENCE %s\n", evidence)
}
