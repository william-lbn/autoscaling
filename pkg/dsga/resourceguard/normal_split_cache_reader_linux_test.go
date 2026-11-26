//go:build linux

package resourceguard

import (
	"context"
	"encoding/json"
	"github.com/stretchr/testify/require"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// kernel/完整Source仅为模型；真实受保护FD、flock、state与PAN WAL读链用于
// 回归运行态adapter。此测试不能授予生产Source或物理释放资格。
func TestPANRuntimeReaderOriginalWALWithoutNestedLockOrWrites(t *testing.T) {
	f := newHandoffFixture(t)
	q := f.q
	p := q.f.in.policy
	p.ProtocolVersion = 5
	p.MemoryOriginProtocolVersion = 2
	p.PhysicalProfileID = NormalSplitMetadataV1PhysicalKernelProfileID
	p.PrivateBaseFloorBytes = 64 << 20
	require.NoError(t, p.validate())
	intentPath := filepath.Join(q.f.dir, normalSplitIntentName)
	completePath := filepath.Join(q.f.dir, normalSplitCompleteName)
	raw, e := os.ReadFile(intentPath)
	require.NoError(t, e)
	var intent normalSplitIntent
	require.NoError(t, json.Unmarshal(raw, &intent))
	intent.Policy = p
	policyRaw, e := json.Marshal(p)
	require.NoError(t, e)
	intent.PolicySHA256 = physicalDigest(policyRaw)
	raw, e = json.Marshal(intent)
	require.NoError(t, e)
	require.NoError(t, os.WriteFile(intentPath, raw, 0600))
	q.auth.original.SplitIntentSHA256 = physicalDigest(raw)
	raw, e = os.ReadFile(completePath)
	require.NoError(t, e)
	var complete normalSplitCompletion
	require.NoError(t, json.Unmarshal(raw, &complete))
	complete.IntentSHA256 = q.auth.original.SplitIntentSHA256
	raw, e = json.Marshal(complete)
	require.NoError(t, e)
	require.NoError(t, os.WriteFile(completePath, raw, 0600))
	q.auth.original.SplitCompletionSHA256 = physicalDigest(raw)
	q.auth.original.CacheAllocation = &normalSplitCacheQuotaOriginal{ProtocolVersion: 3, Phase: "settle-exact", PrivateBaseFloorBytes: p.PrivateBaseFloorBytes, TargetPrivateBytes: 96 << 20, AllocationPlanSHA256: strings.Repeat("ab", 32)}
	q.f.g.kernel = &cacheQuotaFixtureKernel{q.k}
	current, e := q.run(context.Background(), q.auth, "apply", normalSplitQuotaDiskIO())
	require.NoError(t, e)
	s, e := lockState(context.Background(), q.f.dir)
	require.NoError(t, e)
	defer s.close()
	r, e := s.load()
	require.NoError(t, e)
	r.Version = 3
	r.Original = &q.auth.original.Command
	r.Held = &q.auth.original.Command
	r.Applied = true
	r.NormalSplitQuota, e = normalQuotaReference(q.auth.original)
	require.NoError(t, e)
	require.NoError(t, r.validate(current.Identity))
	require.NoError(t, s.save(r))
	// 外层锁在此实际持有；重复flock会阻塞，正确adapter仅打开同原文件读回。
	before, e := os.ReadFile(filepath.Join(q.f.dir, "state.json"))
	require.NoError(t, e)
	require.NoError(t, normalSplitRuntimePlacedFromOriginalFilesLocked(q.f.g.config, p, current))
	after, e := os.ReadFile(filepath.Join(q.f.dir, "state.json"))
	require.NoError(t, e)
	require.Equal(t, before, after)
	changed := cloneSplit(current)
	changed.Private.MemoryMaxBytes += 64 << 10
	require.Error(t, normalSplitRuntimePlacedFromOriginalFilesLocked(q.f.g.config, p, changed))
	wrong := p
	wrong.PrivateBaseFloorBytes = 32 << 20
	require.Error(t, normalSplitRuntimePlacedFromOriginalFilesLocked(q.f.g.config, wrong, current))
	require.NoError(t, os.Chmod(filepath.Join(q.f.dir, "state.json"), 0644))
	require.Error(t, normalSplitRuntimePlacedFromOriginalFilesLocked(q.f.g.config, p, current))
}
