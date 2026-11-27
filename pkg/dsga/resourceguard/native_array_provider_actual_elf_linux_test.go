//go:build linux

package resourceguard

import (
	"context"
	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
	"os"
	"strings"
	"testing"
	"time"
)

func providerMemfdProgram(flags uint32) []nativeFilterInstruction {
	return []nativeFilterInstruction{{Code: 0x20, K: 0}, {Code: 0x15, K: 319, JF: 5}, {Code: 0x20, K: 24}, {Code: 0x15, K: flags, JF: 3}, {Code: 0x20, K: 28}, {Code: 0x15, K: 0, JF: 1}, {Code: 0x06, K: 0x7fff0000}, {Code: 0x06, K: 0x50001}}
}
func TestNativeArrayProviderSymbolicFlagsProof(t *testing.T) {
	flags := uint32(7 | (21 << 26))
	p := providerMemfdProgram(flags)
	require.NoError(t, nativeArrayProviderReviewMemfd(p, 2<<20))
	for _, change := range []func([]nativeFilterInstruction){func(p []nativeFilterInstruction) { p[3].K ^= 3 }, func(p []nativeFilterInstruction) { p[5].Code = 0x35 }, func(p []nativeFilterInstruction) { p[4].K = 16 }, func(p []nativeFilterInstruction) { p[7].K = 0x7fff0000 }, func(p []nativeFilterInstruction) { p[3].JF = 0 }, func(p []nativeFilterInstruction) { p[6].K = 0x50001 }} {
		q := append([]nativeFilterInstruction(nil), p...)
		change(q)
		require.Error(t, nativeArrayProviderReviewMemfd(q, 2<<20))
	}
}

func TestNativeArrayProviderOriginalHugeFDActualKernel(t *testing.T) {
	fd, err := unix.MemfdCreate("dsga-provider-source-test", unix.MFD_CLOEXEC|unix.MFD_ALLOW_SEALING|unix.MFD_HUGETLB|(21<<26))
	if err == unix.EPERM || err == unix.ENOSYS || err == unix.EOPNOTSUPP {
		t.Skip("actual HugeTLB memfd capability unavailable")
	}
	require.NoError(t, err)
	f := os.NewFile(uintptr(fd), "original-hugetlb-test")
	defer f.Close()
	require.NoError(t, unix.Ftruncate(fd, 2<<20))
	_, err = unix.FcntlInt(f.Fd(), unix.F_ADD_SEALS, unix.F_SEAL_GROW|unix.F_SEAL_SHRINK)
	require.NoError(t, err)
	var st unix.Stat_t
	require.NoError(t, unix.Fstat(fd, &st))
	require.Zero(t, st.Blocks)
	spec := arrayPopulateFile{Device: control.Uint64(st.Dev), Inode: control.Uint64(st.Ino), FileBytes: 2 << 20}
	require.NoError(t, normalPGMemoryControlOriginalFileFor(f, spec, 2<<20))
	require.Error(t, normalPGMemoryControlOriginalFile(f, spec))
	require.Error(t, normalPGMemoryControlOriginalFileFor(f, spec, 4<<20))
	spec.Inode++
	require.Error(t, normalPGMemoryControlOriginalFileFor(f, spec, 2<<20))
}

func TestNativeArrayProviderActualPGELFAndHugeAudit(t *testing.T) {
	paths := os.Getenv("NEON_TEST_PROVIDER_ELFS")
	if paths == "" {
		t.Skip("requires explicitly locked built original/stripped PG17/18 artifacts")
	}
	for _, item := range strings.Split(paths, ";") {
		pieces := strings.Split(item, ",")
		require.Len(t, pieces, 3)
		major := 17
		if pieces[0] == "18" {
			major = 18
		} else {
			require.Equal(t, "17", pieces[0])
		}
		path, digest := pieces[1], pieces[2]
		f, err := os.Open(path)
		require.NoError(t, err)
		actual, err := nativeBirthFileHash(f)
		require.NoError(t, err)
		require.Equal(t, digest, actual)
		abi, err := nativeArrayProviderELFABI(f)
		require.NoError(t, err)
		require.Equal(t, uint32(1), abi)
		source, _, _, _ := nativeBirthVersionSourceFixture(t, uint32(major), digest)
		expected, err := source.binding.expected(strings.Repeat("21", 32), source.resource.Limits.AddressSpaceMaxBytes)
		require.NoError(t, err)
		expected.ProtocolVersion = 2
		expected.ArrayProvider = "hugetlb"
		expected.ArrayPageBytes = [4]uint64{2 << 20, 2 << 20, 2 << 20, 2 << 20}
		lengths, total, err := expected.geometry()
		require.NoError(t, err)
		request := nativeBirthRequest{Original: expected, TotalReservedBytes: total}
		base := uint64(1 << 30)
		for i, length := range lengths {
			request.Ranges[i] = nativeBirthRange{base, length, expected.ElementBytes[i]}
			base += length + (2 << 20)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		compiler := &nativeBirthTraceKernel{binary: f}
		bundle, err := compiler.compile(ctx, request)
		cancel()
		require.NoError(t, err)
		require.NoError(t, normalPGMemoryControlReviewBundle(bundle))
		t.Logf("PG%d originalELF=%s provider=1 hugeAudit=%x scopes=readonly_data_and_compiler_only", major, digest, bundle.EncodedSHA256)
		require.NoError(t, f.Close())
	}
}
