//go:build !linux

package main

import (
	"context"
	"fmt"
	"github.com/neondatabase/autoscaling/pkg/dsga/hostbacking"
)

func (s *managedCPU) observeHostKernel(context.Context) (*hostbacking.KernelFacts, error) {
	return nil, fmt.Errorf("original Host kernel observation requires Linux")
}
