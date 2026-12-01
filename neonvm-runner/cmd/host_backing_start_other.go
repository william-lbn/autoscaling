//go:build !linux

package main

import (
	"context"
	"fmt"
	vmv1 "github.com/neondatabase/autoscaling/neonvm/apis/neonvm/v1"
	"github.com/neondatabase/autoscaling/pkg/dsga/vmguard"
	"os/exec"
)

func prepareOriginalHostBacking(ctx context.Context, spec *vmv1.VirtualMachineSpec, runner *vmguard.Runner, managed *managedCPU, cmd *exec.Cmd) (func(), error) {
	if spec != nil && spec.DSGABootstrap != nil && spec.DSGABootstrap.RuntimeContractVersion == vmv1.RuntimeContractHostHuge {
		return nil, fmt.Errorf("Host backing Runtime2 requires Linux")
	}
	return func() {}, nil
}
