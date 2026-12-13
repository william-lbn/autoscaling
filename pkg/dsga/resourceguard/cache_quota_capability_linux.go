//go:build linux

package resourceguard

import "context"

// 只声明当前真实Root拥有显式policy5执行器；Source工厂的资格仍独立核验。
// 无新policy的旧normal/无可信源不回填成3，旧Reader也会拒未知新版本。
func (g *Guard) normalCacheQuotaProtocol(ctx context.Context) uint32 {
	if g == nil || ctx == nil || ctx.Err() != nil || g.config.ExecutionModel != TrustedControllerExecutionModel {
		return 0
	}
	in, e := g.normalSplitRuntimeInputs(ctx)
	if e != nil {
		return 0
	}
	return cacheProtocolForInputs(in)
}

func cacheProtocolForInputs(in normalSplitInputs) uint32 {
	if in.policy.ProtocolVersion != 5 || in.policy.validate() != nil {
		return 0
	}
	return 3
}
