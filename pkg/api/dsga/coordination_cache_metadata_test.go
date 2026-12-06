package dsga

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func cacheMetadataCoordinationFixture(t *testing.T) CoordinationCommand {
	t.Helper()
	old := coordinationFixture(t)
	key := old.Request.Key
	old.Action = CoordinationConfirmCacheCancelDurability
	old.Request = nil
	old.Key = &key
	old.Instance.PGBootID = 0
	require.NoError(t, old.Validate())
	return old
}

func TestCoordinationCacheMetadataPreservesOriginalKeyOnStartupBinding(t *testing.T) {
	c := cacheMetadataCoordinationFixture(t)
	c.ExpectedOwnerEpoch = c.Key.IssuerEpoch + 1
	require.NoError(t, c.Validate())
	raw, err := json.Marshal(c)
	require.NoError(t, err)
	var decoded CoordinationCommand
	require.NoError(t, json.Unmarshal(raw, &decoded))
	require.Equal(t, c, decoded)
	require.True(t, c.Action.ResourceOnly())
	require.NotZero(t, c.Key.Instance.PGBootID, "zero boot仅属于管理接收端，不替换原Key")
	legacy := c.Clone()
	legacy.Action = CoordinationConfirmNormalQuotaDurability
	require.False(t, legacy.Action.ResourceOnly())
	require.Error(t, legacy.Validate(), "旧confirm仍不接受启动绑定")
	legacy.Instance = CoordinationBinding(legacy.Key.Instance)
	require.NoError(t, legacy.Validate(), "旧非零PG端点合同保留")
}

func TestCoordinationCacheMetadataRejectsMixedAuthorityAndBindings(t *testing.T) {
	c := cacheMetadataCoordinationFixture(t)
	for name, mutate := range map[string]func(*CoordinationCommand){
		"no-key":             func(c *CoordinationCommand) { c.Key = nil },
		"zero-original-boot": func(c *CoordinationCommand) { c.Key.Instance.PGBootID = 0 },
		"pg-endpoint":        func(c *CoordinationCommand) { c.Instance.PGBootID = c.Key.Instance.PGBootID },
		"other-vm":           func(c *CoordinationCommand) { c.Key.Instance.VMUID += "-other" },
		"other-compute":      func(c *CoordinationCommand) { c.Key.Instance.ComputeInstanceID += "-other" },
		"future-issuer":      func(c *CoordinationCommand) { c.Key.IssuerEpoch = c.ExpectedOwnerEpoch + 1 },
		"request":            func(c *CoordinationCommand) { r := coordinationFixture(t).Request; c.Request = r },
		"selector":           func(c *CoordinationCommand) { c.Selector = strings.Repeat("ab", 32) },
	} {
		t.Run(name, func(t *testing.T) { bad := c.Clone(); mutate(&bad); require.Error(t, bad.Validate()) })
	}
	raw, err := json.Marshal(c)
	require.NoError(t, err)
	for _, extra := range []string{`,"memory_max_bytes":"1"}`, `,"source_sha256":"` + strings.Repeat("a", 64) + `"}`, `,"receipt":{}}`} {
		var bad CoordinationCommand
		require.Error(t, json.Unmarshal(append(append([]byte(nil), raw[:len(raw)-1]...), []byte(extra)...), &bad))
	}
}
