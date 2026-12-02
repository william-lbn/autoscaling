package policy

import (
	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
	"github.com/stretchr/testify/require"
	"testing"
	"time"
)

func TestSingleQualifiedTargetRequiresBothFixedBounds(t *testing.T) {
	c := testConfig()
	sample := testSample(c)
	current := sample.Current
	c.Targets = []Target{current}
	require.Error(t, c.Validate())
	c.MinimumVMMemoryBytes = current.VMMemoryBytes
	require.Error(t, c.Validate())
	c.MaximumVMMemoryBytes = current.VMMemoryBytes + 1
	require.Error(t, c.Validate())
	c.MaximumVMMemoryBytes = current.VMMemoryBytes
	e, err := New(c)
	require.NoError(t, err)
	sample.Eligible = []bool{true}
	for _, used := range []control.Uint64{100, 1000, 100, 1000} {
		sample.At = sample.At.Add(time.Second)
		sample.NormalCurrent = used
		_, chosen, err := e.Evaluate(sample.At, sample)
		require.NoError(t, err)
		require.False(t, chosen)
	}
	c.Targets = nil
	require.Error(t, c.Validate())
}
