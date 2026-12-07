package resourceguard

// 只表示当前 Root 二进制实现原 before-PG 取消阶段。它不是预算、Source
// 资格或物理释放许可；仍必须逐次核原 peak WAL、P0、LFC 退出与实际约束。
const CacheCancellationProtocolVersion = 1

type cacheCancellationCapability interface{ cacheCancellationProtocol() uint32 }

func (*Guard) cacheCancellationProtocol() uint32 { return CacheCancellationProtocolVersion }
