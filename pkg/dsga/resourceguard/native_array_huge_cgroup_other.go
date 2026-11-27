//go:build !linux

package resourceguard

import (
	"context"
	"fmt"
)

func (g *Guard) RecoverHugeArrayCgroup(context.Context) (*HugeArrayPoolsEvidence, error) {
	return nil, fmt.Errorf("HugeTLB cgroup recovery requires supported Linux Guest")
}
