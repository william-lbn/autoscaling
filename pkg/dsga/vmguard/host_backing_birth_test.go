//go:build linux

package vmguard

import (
	"context"
	"github.com/stretchr/testify/require"
	"testing"
)

// 使用真实原生产reader和fake Kube+真实私有WAL，不能据此授物理资格。
func TestHostBackingBirthDoesNotUpgradeHistoricalOriginOrWrite(t *testing.T) {
	f, _, _ := initialBootSourceFixture(t)
	before := len(f.core.Actions())
	_, err := f.runner.InspectHostBackingBirth(context.Background())
	require.Error(t, err)
	for _, a := range f.core.Actions()[before:] {
		require.NotEqual(t, "create", a.GetVerb())
		require.NotEqual(t, "update", a.GetVerb())
		require.NotEqual(t, "patch", a.GetVerb())
		require.NotEqual(t, "delete", a.GetVerb())
	}
}
