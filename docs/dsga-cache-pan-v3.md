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


资格3与动态P读链：QualifiedAllocation.normal_partition 显式保存 protocol3、
P0/private cap/F/counter及原 memory Source、split intent/complete SHA。
旧资格2不接受该体（含null），旧legacy三项不与新分项重复计账。P为向上对齐的
P0+LFC数据，N覆盖P+A+F+counter，可保留已承诺余量。外域及WholePool仍为同一
Base全向量，不作为可返还额度。selector/source hash明确分域v3；复制与原序列化
不共享可变分项指针。Report3/原immutable GET保护继续核完整原文与Base。

QualifiedAllocation.MatchNormalQuota 接收SDK已认证的原normal信封/实际回执，
复用完整native/Root校验，再逐项核PG/SB/LFC、完整Limits、P/A/F/counter及原
Source/Split SHA。结构或当前LFC状态不能单独结算。旧AllocationPlan1明确拒绝
资格3；后续Owner全峰值事务完成前不可用新来源绕过P/A/N执行。

动态P后原array kernel reader经无写、无新flock的原保护FD读取完整原state/WAL，
复用同一PAN3代次/限额/inode验证；初始complete仍校验出生固定P，pending/fsync
Unknown门保持。r25在118实际通过预算/来源/签发三个完整Go包和新增原WAL读链
定向单元；包含完整Root/native协议模型正向和字段缺失/原来源变化的拒绝回归。
模型不代表Linux物理资格，完整Owner结算和228真实业务验收仍待完成。
