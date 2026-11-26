# 原 Owner 缓存向量与普通页 P/A/N 交易

本协议沿同一 Operation、Owner、Root WAL、预算来源与 Host/Outside 生命周期执行。只接受原不可变 AllocationQualification3 中的 ID；RPC 不提供 P/A/N 数字，不从 RSS、GUC、文件描述符退出或缓存逻辑缩小推断物理释放。

## 当前生产接线

- AllocationPlan1 保留完整父预算、旧 wire 与摘要；新 cache3 profile 拒绝借该 scope 绕过独立叶域证明。
- AllocationPlan2 使用 `exact_normal_partition`，冻结完整原 RootBefore、birth/revision、PG fence、LFC 与 Provider 基线。首 profile 仅原 normal zero-pool 物理来源，非零 Huge 池继续要求独立完整事实。
- Grow 顺序：Prepare → 原 Host → PAN 峰值 → 原 VM → 旧 LFC 退出 → PG → 新 LFC → PAN 精确结算 → GuestReady 只读确认同一 Root 原命令 → Finalize → 原准入。
- Shrink 顺序：Prepare → 原 Quiesce → PAN 峰值 → 旧 LFC 退出 → PG/实际尾部释放 → 新 LFC → PAN 精确结算 → GuestReady → 原 VM/读回 → Finalize → 原准入。
- 峰值按 N→P→A，精确结算按 P→A→N，使用原五阶段 WAL。普通 unknown 只观察原请求；显式恢复保持原字节、epoch、ordinal、预算与 Source。
- Prepared 单独冻结峰值投影，Limits 为最终目标。GuestReady 不再产生第三笔 Root cap 写，沿已完成 settle 的原信封只读确认。永久 FinalizationCommand2 保存同一 Plan，历史淘汰不丢当前来源。
- 重启从同原 PAN/GuestReady WAL 恢复完整 SDK pending。可信协调器可在明确原 Key 的管理选择中调用 `Session.RecoverCacheNormalDurabilityBeforeDiscovery`，只恢复原 metadata 耐久性，不重放内核、不 fence、不落外层预算。

## 逐项计费

P0 来自可信 policy5，包含固定 main、PG 私有基线与已付静态 PG 预热 reserve。P_target 至少为 64KiB 对齐的 P0+LFC 数据目标。A 为四数组的普通页上界加原 helper reserve；Provider 的 normal-main-and-arrays 总量不能整体当 A。N 至少覆盖 P+A+F+counter。固定 main、预热 reserve 不重复相加；ComputeCtl 的静态暂存属于原 Outside/System。WholePool、Host 与实际 VM 容量保留各自原含义，不由本交易退款。

## 实证与未授资格范围

118 Linux 已通过新 Plan/Model/codec 的未知屏障、严格来源、接管与永久生命周期；五个受影响完整包 1590 PASS、5 个既有现场 artifact 条件 SKIP，0 FAIL；原 PG 在途预算正反回归及恢复单元通过。另有生产 Go→HTTPS→Rust→SQL→C 的 LFC/Provider 双 PG17/18 组件往返证据。

以上不等于 Root 物理或 228 集群资格。当前仍需：可信协调器把发现前显式恢复入口接到管理生产调用；部分效果取消时对实际 LFC0/高 P/A/N 责任进行同原生命周期结算；SB 不变的缓存单域交易；二维自动策略；实际 Root 全 Source 工厂与资格发布/预算读回；新 Huge 物理闭合；最新 Helm 的 228 全链验收。未完成项保留 unknown/完整峰值，不将本代码里程碑记为 NOT_GRANTED 已解除。

旧保留父预算 Plan1 的部分效果取消已由原 ReconciledAbortCommand2 保留 Plan、同 VM 与完整 Root 父责任；CapacityHeld/codec/历史退休沿原 Plan 正确验证 ordinal。原生产取消器已接，未确认 LFC 仍阻断。新精确 Plan2 的部分取消须另按实际向量结算，不能借此旧 family 清峰值。
