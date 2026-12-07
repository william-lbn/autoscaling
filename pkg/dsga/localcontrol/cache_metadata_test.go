package localcontrol

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
	"github.com/neondatabase/autoscaling/pkg/dsga/owner"
	"github.com/stretchr/testify/require"
)

// 私有管理UDS及其目录权限由既有Listen验证；此处验证相同解码后的角色
// 分流，读取socket即使接到结构合法的恢复选择，也必须在Submit之前拒绝。
func TestLocalControlCacheMetadataRequiresManagementEndpoint(t *testing.T) {
	c := commandFixture()
	original := control.Instance(c.Instance)
	if original.PGBootID == 0 {
		original.PGBootID = 7
	}
	key := control.Key{Instance: original, IssuerEpoch: c.ExpectedOwnerEpoch, Revision: 1, OperationID: control.OperationID{High: 1, Low: 2}}
	c.Action = control.CoordinationConfirmCacheCancelDurability
	c.Instance.PGBootID = 0
	c.Key, c.Request, c.Selector = &key, nil, ""
	require.NoError(t, c.Validate())
	raw, err := json.Marshal(c)
	require.NoError(t, err)
	for _, readOnly := range []bool{false, true} {
		t.Run(map[bool]string{false: "management", true: "read-only"}[readOnly], func(t *testing.T) {
			registry := NewRegistry()
			calls := 0
			registry.entries[c.Instance.VMUID] = &transportEndpoint{done: make(chan struct{}), call: func(_ context.Context, got control.CoordinationCommand) (owner.CoordinationResult, error) {
				calls++
				require.Equal(t, c, got)
				return owner.CoordinationResult{ProtocolVersion: 1, Instance: got.Instance, OwnerEpoch: got.ExpectedOwnerEpoch}, nil
			}}
			r := httptest.NewRequest(http.MethodPost, CommandPath, bytes.NewReader(raw))
			r.Header.Set("Content-Type", "application/json")
			w := httptest.NewRecorder()
			newHandlerMode(registry, readOnly).ServeHTTP(w, r)
			if readOnly {
				require.Equal(t, http.StatusForbidden, w.Code)
				require.Zero(t, calls)
			} else {
				require.Equal(t, http.StatusOK, w.Code)
				require.Equal(t, 1, calls)
			}
		})
	}
}
