# 缓存分配与原 Root P/A/N v3

本增量保留原 Owner、Root 文件锁、账本和预算生命周期。旧 normal v1/v2 及
policy1..4 原字节和原固定 P 语义不变。新 policy5 明确声明可信 P0，沿原
Kernel2/memory2/initial8 启动，并额外要求完整 NativeBirth2/cache3 同一
Runtime/Source 及静态预热来源；缺少来源时拒绝新增授权。

新 Root normal 信封 protocol3 固定完整 PG 请求和 fence、LFC 原请求与观察、
ProviderCost 同 Snapshot。先 cache-reserve-peak，后 cache-settle-exact。
数字由 Root 原可信工厂推导，调用者不能提交 P/A 数字：P 不低于 P0+LFC 数据
目标，A 含原 helper 正常页 reserve 和真实 normal 四数组成本；固定 main 与
静态 PG 预热 reserve 只在 P0 覆盖一次。F/counter 沿原实际工厂独立计入 N。
Huge 数组不得投影为 normal 0 成本；完整池来源必须另外真实验证。

同一原 WAL 依 reserve(N→P→A) / settle(P→A→N) 顺序记录与执行，读回原
cgroup/inode、硬限和预算后才完成。未知写入保持原预算；只恢复同一个原请求，
可见 complete 不替代 fsync。此 Root 生产接线尚不授予精确分配产品资格：
完整 Source 工厂、Owner 全峰值预付/执行后结算及 228 实际端到端仍须整体接通。
旧 retained_parent_normal 分配路径继续持有全部父预算，不声称降低 N 或释放 VM。

实际验证：118 Linux r18 生产 Go 编译及 PAN/缓存/quota 相关单元通过；r19 原
metadata boot/严格 Native2 门及 PAN/NormalSplitQuota 单元通过。此前 r13 已
覆盖原 WAL 各阶段未知、原身份和实际 kernel writer 的有界单元。上述结果均为
单元/编译，不能替代合格 Root Source、物理释放或集群业务验收。
