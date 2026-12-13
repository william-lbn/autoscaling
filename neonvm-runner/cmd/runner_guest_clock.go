//go:build linux

package main

import (
	"context"
	"time"

	"github.com/neondatabase/autoscaling/pkg/neonvm/guestclock"
	"go.uber.org/zap"
)

// 服务只绑定本 VM 原桥。桥尚未就绪或迁移时消失，重建后恢复原绑定。
// Host 无可信时钟样本时只报告 unsynchronized；该通道从不改节点时间。
func serveManagedGuestClock(ctx context.Context, logger *zap.Logger) {
	local, peer, _, err := calcIPs(defaultNetworkCIDR)
	if err != nil {
		logger.Error("invalid Guest clock bridge", zap.Error(err))
		return
	}
	for ctx.Err() == nil {
		err = guestclock.Serve(ctx, defaultNetworkBridgeName, local, peer)
		if ctx.Err() != nil {
			return
		}
		logger.Warn("private Guest clock source unavailable", zap.Error(err))
		select {
		case <-ctx.Done():
			return
		case <-time.After(5 * time.Second):
		}
	}
}
