# 普通页缓存的原来源与资格采集

本入口沿同一个 Root、Owner、NativeBirth 和原 immutable Base；不创建第二份预算。所有值需要由受保护的 Runtime/profile 配置选出，业务命令不携带 P/A/N 或 Outside 数字。

生产读链为：原 Root resource flock → 已准备 normal memory2 来源双读 → policy5 及 NativeBirth2/cache3 → 同原 PG pin、四个 map_files/inode、注册原文与 authority/RPC 耐久见证 → `GuestQualificationArtifact` 协议 2 的 `cache_source`。当前只支持原 normal zero-pool 族；Host 新来源、Guest Huge 页池不投影为旧普通页释放资格。

`GuestQualificationArtifact.CacheNormalBudget(buffers, lfc)` 复用原 `normalInflightPlanCPUFixed`。P 是已经包含固定 main/私有基线/静态预热 reserve 的 P0 加 LFC 数据；A 是四数组普通页 prefix 上界加原 helper reserve；F/counter 各计一次；System/Outside 保留原完整上界。几何、公式、文件长度或 RSS 都不是物理释放回执。

受保护 `CollectorConfig` 协议 2 沿原 CLI `Collect` 入口，新增三个字段：`cache_allocation_base`（原 UID/SHA 引用）、`cache_targets`（只含 id/vm_memory_bytes/buffers/lfc_limit_bytes）、`cache_transitions`（只含 from/to）。原 `targets` 仍指定 VM 规格，新协议禁止其中的 normal 预算输入。每个 VM 必须包括 N0/LFC0 冷启动候选；该候选保留完整父 N，首次峰值同时支付当前实际 P/A，不能把候选较小分项当作已生效硬限。

SDK 入口为 `BuildNormalAllocationQualification`、`MatchNormalAllocationQualification` 和 `Collector.CollectNormalAllocation`。后者重新读取原 Base 的 UID/原文，通过既有 Report3 与 `Issuer.PublishAllocation` 发布受保护、不可变来源；发布前后完整 capture 重新核原 Owner/Lease/PG boot/Guest/Runner/Host，并逐项重算完整候选，不能仅比较 artifact SHA 后手填预算。旧 Artifact1/CollectorConfig1/normal1/q2 字节与行为保留，旧协议拒绝新增字段（包括 null）。

真正执行仍由原 Owner 的 AllocationPlan2、Root P/A/N 五阶段 WAL、native LFC/PG 旧代退出及实际读回结算。可见 complete 不继承本 Root 耐久见证；普通查询不 fsync、不清 unknown。显式恢复沿原 Key 和完整原命令进行。取消未完成 PAN、SB 不变的 cache-only 和自动二维策略仍需后续实现。

本轮已经在 118 Linux 完成来源/旧 authority WAL、完整 qualificationissuer、原 CLI 测试，以及 Owner/resourceexec/budgetexec 编译与 agent/qualifier 两个正式 Go 包构建。跨包 JSON 夹具明确是纯单元模型，不是现场资格。真实 Root Artifact2 正向、原 q3 发布、物理 P/A/N 与 228 业务验收尚未完成，产品资格仍为 NOT_GRANTED。
