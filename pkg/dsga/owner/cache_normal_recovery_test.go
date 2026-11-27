package owner

import (
	"encoding/json"
	"github.com/neondatabase/autoscaling/pkg/dsga/journal"
	"github.com/stretchr/testify/require"
	"os"
	"path/filepath"
	"testing"
)

func TestCacheNormalRetainedRecoveryKeepsWholeOriginalWAL(t *testing.T) {
	for _, action := range []journal.Action{journal.ReserveCacheNormal, journal.SettleCacheNormal, journal.GuestReady} {
		t.Run(string(action), func(t *testing.T) {
			raw, e := os.ReadFile(filepath.Join("testdata", "cache-pan-normal-v3", string(action)+".json"))
			require.NoError(t, e)
			var m journal.Model
			require.NoError(t, json.Unmarshal(raw, &m))
			require.NoError(t, m.Validate())
			require.NotNil(t, m.ResourceIdentity)
			v, e := retainedCacheNormalEnvelope(m, *m.ResourceIdentity, m.Owner.Epoch)
			require.NoError(t, e)
			require.NotNil(t, v)
			require.NoError(t, v.Validate())
			original, e := retainedResourceCommand(m, *m.ResourceIdentity, m.Owner.Epoch)
			require.NoError(t, e)
			require.Equal(t, v.Command, *original)
			copy := *v
			copy.CacheQuota.LFCRequest.StepOrdinal++
			again, e := retainedCacheNormalEnvelope(m, *m.ResourceIdentity, m.Owner.Epoch)
			require.NoError(t, e)
			require.NotEqual(t, copy.CacheQuota.LFCRequest, again.CacheQuota.LFCRequest, "reader must not alias durable body")
			badID := *m.ResourceIdentity
			badID.CgroupInode++
			_, e = retainedCacheNormalEnvelope(m, badID, m.Owner.Epoch)
			require.Error(t, e)
			_, e = retainedCacheNormalEnvelope(m, *m.ResourceIdentity, m.Owner.Epoch-1)
			require.Error(t, e)
			altered := m.Clone()
			for i := range altered.Active.Steps {
				if altered.Active.Steps[i].Action == action {
					altered.Active.Steps[i].Command = []byte(`{"changed":true}`)
				}
			}
			_, e = retainedCacheNormalEnvelope(altered, *m.ResourceIdentity, m.Owner.Epoch)
			require.Error(t, e)
		})
	}
}
