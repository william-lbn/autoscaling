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


原保父预算路径的最终结算：增加两条LFC步骤后，Finalize的ordinal必须由原
Operation.actions导出，不能再用旧plan(kind)。FinalizationCommand显式v2
保留同冻结AllocationPlan，原budgetexec在最终落账前重读immutable分配来源
UID/全原文与Base；旧v1字节不变且拒绝新增字段（含null）。父N/Outside/WholePool
和Host仍完整持有，未把较低候选解释为物理释放。

永久Held、RetainedBudgetSource及服务cleanup恢复从同一原command恢复Plan和
正确ordinal，历史退休、codec和Owner接管不遗忘它。无新Model预算轴。只有完整
已校验v2结算可以使用32KiB命令上限；普通命令保持8KiB，Observation/账本整体
界限不变。r28/r29已编译budget/journal/budgetexec/Owner生产路径及原相关回归；
新夹具的完整零hstate清单与非nil空history按原保护规则修正。r30实际通过完整
Model步骤→双LFC→Finalize→Finish→history退休→codec→takeover→RetainedSource
两种SB方向及legacy新增null拒绝。外部事实仍是模型，完整合格Root/Owner物理
结算、部分效果取消恢复及228端到端均须继续验证，不能把本结果标作整个B2完成。


原v2结算重放还必须比较同一显式ProtocolVersion与完整AllocationPlan，不能继续
用saved.ProtocolVersion==1作为常量门。原旧v1无Plan与新v2含Plan互不收养；旧
无Plan但有缓存Active的未知记录不会被自动重写成新命令。r31生产budgetexec
编译及相关Owner最终结算/恢复回归实际通过（Owner包约269秒），未重跑此前
无改动的Native/双PG矩阵。完整Owner+真实Root+SQL联调仍需后续集成验收。
