# DSGA 4.0.3 Host、CPU 与迁移当前实现

本文记录当前源码的合同和剩余生产缺口。单元、协议模型、实际内核组件、固定发行和现场端到端资格分别判断；其中任一通过不能替代其余条件。

| 资源域 | 已接源码 | 当前不具备的资格或能力 |
|---|---|---|
| CPU Runtime 1 | 创建时冻结 marker；原 Runner/QEMU/控制/I/O 同 cgroup 的有限 cpu.max 实写实读、原 PID 成员、耐久 pending、整数 Guest 在线数与 fresh nonce 读者；原 Node v11/v12 固定最大 CPU 承诺 | quota 是上限；weight 是相对份额；Node 原行存在不独立证明所有外部 bind/resize/force-delete 在途进程均已覆盖。平台全入口资格及小规格业务现场验收仍需完成 |
| Host Runtime 2 | 显式独立 normal/hugetlb API；HostReservation 3；原 Node v12 单 CAS 核 normal、全 hstate、CPU；原 Scheduler/Publisher/Reader 的三轴来源与保守持有；密封 hugetlb FD、QEMU 参数、实际完整 VMA 组件 | 尚未完成真实 Runner 初启/Root 原生来源的 hugetlb 模式接线、实际 charge/pool 资格与正向 QEMU/Guest 验收。CPU/执行快照部分入口仍准确拒绝 Runtime 2，不能按新 API 创建即宣称可用 |
| 迁移 | 原 VM journal/Store 的 MigrationOperation、RuntimeBinding 和互斥；target intent 与实际 Pod/HostHold 先于 paused Birth；durable source no-resume；源唯一 Wait 封存先于 target mayRun；Controller/Runner/fresh CPU 原门消费；实际执行只读快照、原 Owner source preflight 和旧 UID 查询 | 新 begin 仍因独立 portable profile/两 Node 资格缺失而不接受；双端 Scheduler 计划、原生 QMP 动作、目标初启/受控重绑定、单 Ready 路由及真实 SQL/WAL/连接验收尚未完成 |

RuntimeContractVersion 0 保留历史冻结及真实 Guest 整数 CPU 的原健康语义，不授 B7 分数 CPU 权益。1 是固定 CPU 合同；2 在显式新 profile 中增加独立 Host backing。不能因为运行新镜像就升级旧实例，也不能通过减小 Pod limit 偷改 VM 已冻结最大合法权益。本发行的 CPU/初启拓扑边界来自既有 ABI/资格模型，未来规格须显式扩展并验证，不能把一个固定现场配置当作产品统一上限。

Guest VM actual、Guest normal/hugetlb、PostgreSQL 四数组/固定共享段、Host QEMU normal/hugetlb 各自读实际事实。Guest PG 归池不授权 VM shrink；Guest VM shrink 不证明 Host 普通 RAM 或 Node 承诺已返还。Host normal 与完整 huge 最大包分别记账；Pod.Mem/VM memory 不能在两种视图间反投影。

首个 Host huge 模式采用平台预置独立池和固定最大包：Node/Pod 的最大承诺持有到原真实退出。hugetlb current、rsvd.current、inode st_blocks、VMA 驻留、全 hstate 的 free/reserved 和静态承诺是不同事实，尤其不能把 current 与 rsvd.current 简单相加。Kubernetes memory allocatable 已排除其 huge pool 时不得再次减整池；全部 hstate 的同 Node/RV 来源必须完整。若实际 hugetlb 又计入 normal memcg，首模式拒绝，不能靠把 normal 填成 normal+huge 重复扣池。

固定最大承诺模式不是完整动态 Host 额度归还。当前没有尝试用 Pod huge 资源原位 resize、FD 长度、RSS 或配置变化结算原 Node 持有。后续真正动态返还须在受保护平台资源域中实现原 Scheduler/native 逐步转移和耐久未知恢复，并验证固定 Kubernetes 版本与 kubelet 是否可能恢复旧限额。平台条件未具备时保持固定最大持有，不暗放另一条 allocator。

迁移的管理入口只接受实际 CRD 的 name/UID：CoordinationBeginMigration（begin_migration）与 CoordinationObserveMigrationSource（observe_migration_source），不能自报 Source、目标 Node、回执、PID、预算或 URL。原 ControlEndpoint 在同 Session/Owner 串行执行；已有准确 UID 的 begin 先查询原 WAL，不要求已退出源再次变 live，不因 CRD 读取未知重新制造动作。新 source preflight 依次读取原预算/资格、Root 完整耐久 idle、PG/LFC 状态、同原 CPU/Node/Birth 与实际 Runner 执行快照，并在返回前复核原 VM/CRD 和稳定来源。读回 Qualified=false 与缺失项；preflight 不返回 Accepted/Replayed，不授迁移许可。

Root 的 idle 是原锁内完整 normal/quota/array/helper/Guest pool 来源与实际约束的只读观察，不是本地 nil 或 generic Applied。旧 generic 无耐久引用、缺原锁、缺生产 pin、Guest 阶段或任一未知均不支持/unknown；不补写、不抬 floor、不清 pending。PG/LFC 与整数 Guest CPU、原 QEMU 和 Node 最大持有仍由各自读者独立核验。

Runner.ObserveMigrationExecution(ctx, nonce) 通过原锁、完整初启/内存 WAL、原 pidfd/procdir、实际 ELF/argv 与 Unix QMP peer 读取实际内存、run status 和 CPU model expansion；只打开既有锁，不创建或 fsync 修复。固定 GET /migration_source 不接动作。cpureader.Reader.ObserveMigrationExecution(ctx, binding, compute) 将其与本次 cpu.max/Guest 在线数、原 Birth/Pod/Node 来源组合，前后身份/原持有与进程必须相同。QEMU model expansion 仅是配置观察，不能单独证明 Guest CPUID 或跨 Host 可移植资格；当前原 -cpu max 不自动变成 portable profile。

后续迁移生产链须显式冻结独立执行定义并保留两 Node 各自实测来源，不能把旧 Node 的完整 qualification SHA 改贴到目标。首模式仅 precopy，完整 rootdisk/设备复制或另有真实已资格存储模型；传输须绑定原双方身份。source no-resume 在任何不可逆动作前持久化并关闭业务 Ready；实际 completed/postmigrate 后，由原唯一 QMP quit/Wait 证明退出，再允许已持久 target mayRun 的原目标 cont。quit 不是 PG 正常停机。target 可能执行后永不回源，重启 Controller/Runner 或失联不能重建可执行源。

目标须保留原 VM/Compute、Guest boot、PG boot、Service/Config/凭据 UID，使用独立 target Birth 与 immutable handoff 受控重绑定 Host origin、原生资源与 CPU 读者。source 与 target 不能同时是业务 Ready 端点；原 Source Hold 只在 whole Pod/native 真实退出后退回。WAL Completed 和只读 SDK 的 ReadyForSQLAcceptance 仅进入验收阶段，最终必须在同一公开 SQL 入口验证数据、WAL 与连接恢复。

当前验证包含相关 API/严格 codec/原 CAS、Node 三轴和 Scheduler、原持有来源、hugetlb FD/VMA 组件、CPU 原 cgroup 组件、原迁移 WAL/NoResume 消费者、只读 nonce 与 Owner 接线。无 huge 供给时实际分配得到 ENOSPC，这证明拒绝路径，不证明正向 physical backing。全部业务构建与测试在 Linux 构建环境完成；没有用隔离组件或 Windows 产物冒充真实 Kubernetes 端到端资格。最终固定候选、最新 Helm/CI/镜像与现场公开 SQL/生命周期/一键部署由顶层集成验收记录关联。


Host kernel事实读回已接原Runner执行观察协议2（协议1历史输入保持原格式）：原CPUGroup固定FD与原QEMU pidfd/成员窗口关联，读取normal max/high/current/swap/stat、全部hstate的hugetlb max/current/rsvd，以及真实sysfs total/free/resv/surplus/overcommit、实际kernel release和同superblock mount option。每个虚拟内核文件须与原目录保持同FS/device/mount ID，不跟随symlink或另一个bind文件；normal/huge硬限和池计数前后漂移均保unknown。sysfs nr已经含surplus，不再相加；max保留为unlimited，不补0，current与rsvd分开报告。组合reader另核回执同一cgroup、原进程和观察窗口，Qualified始终false。118实际全hstate sysfs读取已通过；这不是原Runner/真实QEMU正向、独立计费、平台未来写者或Node额度返还资格，Runtime2完整初启与Root origin接线继续未完成。


Host backing现有新命令绑定接口为 `Geometry.ReplaceNormalArguments`、`Backing.Attach` 与 `Backing.VerifyAttachment`：只接原低base/完整max/唯一virtio设备的原Runner命令，保留原machine类型及加速器，在同一machine中增加base backing；不追加第二套machine，不接受memory别名、额外NUMA、未知后端或global override。Attach逐一核原sealed hugetlb FD/原inode与base真实分配后，固定原ExtraFiles编号与完整argv SHA，失败不改cmd。Verify在原Start前再核同一未启动cmd及真实两个FD。本接口尚须由原Runtime2启动/内存WAL和独立Host origin选择器接入；本轮没有把normal origin2放宽，也没有启动QEMU或授予物理资格。118新命令转换与真实普通FS拒绝测试通过，原未改矩阵未重复。


迁移源封存的新生产路径已接原Runner长驻循环与唯一RunQEMU Wait：只处理原VM WAL已接受的同原迁移，核NoResumeIntent、目标持有/paused Birth、源路由关闭、同冻结VM spec/generation、原VM Lease、Birth/Pod/Node完整CPU与normal/huge持有；原Pod Ready须明确False。完整初启WAL、原内存Pending已结清和原pidfd/QMP peer前后复核后，实际query-migrate=completed且query-status=postmigrate/running=false才fsync固定quit意图，再仅发原QMP quit。断线/EOF不算退出，不调用第二个Wait、不发cont。

原唯一Wait完成后先发布既有ProcessExit，再发布绑定同launch/原内存WAL/完整QMP完成材料的不可变MigrationSourceSeal；`ReadMigrationSourceSeal`复核原Exit真实UID，`JournalEvidence(originalOperation)`严格匹配原已接受WAL后才给原Owner输入。SourceSeal不退wholePod/native或Node预算、不证明正常PG停机，也不启动目标。普通无迁移退出保持原语义。缺原锁不创建，回复丢失只恢复同原文；非法/缺失保unknown。

实际验证：118相关生产包编译及受影响34 PASS事件、无skip；包含真实文件锁/写一次WAL/不可变来源传输与UID替换拒绝，QMP和Wait内容在此组件测试中明确为模型。尚未执行真实双Host QEMU迁移，原Owner消费/目标创建/传输/重绑定/单Ready/public SQL/WAL仍继续；新begin仍关闭。迁移failed/cancelled时QEMU内部可能恢复source，强NoResume失败状态的原生暂停/隔离与受控恢复还须接入，不能以当前完成分支宣称覆盖失败矩阵。此阶段未授新迁移资格。


原Owner消费source seal已接生产Agent：`Session.AdvanceMigrationSourceClosure`与`RunMigrationSourceClosure`仅依据原Session的Lease/完整VM WAL/Lease与固定Kube客户端，在原初启/CPU/凭据/PG/Root在线检查之前恢复已NoResume的同原源。先核原Birth UID、原immutable seal与原Exit UID/完整内容，再以同Owner Store CAS `SealMigrationSourceExit`；CAS丢回复保持UnconfirmedWrite，后继只读原结果，不发第二次写。失源/失租/同名换UID都保留原NoResume、原迁移和双端持有；没有新Begin/目标启动/回源或额度释放。SourceExit已写后等待目标专属handoff，当前恢复loop尚不实现双端目标动作，不能当迁移完成。

只关闭原已NoResume源的Runner分支允许同原Lease UID且更高真实Owner消费原关闭选择，保留原memory/CPU floor，不让自报代次提高floor；旧Owner或同代异Owner仍拒绝，原pending必须结清。普通资源/CPU动作并未获得新权限。

118相关生产编译PASS；r28a原source/Agent20通过事件，r28b其余Owner6通过事件，r28c仅重跑实际原Store CAS正向与丢回复未知/原读回两项通过。首轮夹具裸Model缺原zlib-v1 envelope，以及错误期待丢回复直接成功均保留原日志；修夹具/断言，没有放宽原业务门。真实Runner+Agent Linux ELF构建随后完成。没有真实迁移/Target执行/228验收，NoResume failed/cancelled原生停止围栏、目标预算/初启/重绑定/单Ready/SQL仍未完成。


迁移失败/cancelled源端分支已接原Runner实际执行链：原NoResume/RouteClosed与完整原WAL/Lease/Node/进程认证后，实际query-migrate只对failed/cancelled选择停止；run-state字符串与running布尔必须一致。原flock内fsync完整stop intent（原migration/source SHA/NoResume序列/RouteClosed/floor/LeaseUID/内存WAL/初启尾/argv/launch/container/PID/start），旧绑定不匹配一律不覆盖。确认仍为同原authority与peer后才stop，已paused只观察不重发。真正读回paused/runningfalse且原peer仍在才返回独立Stopped状态。

该暂停不是IO完全结清、不是Wait/SourceExit、不是目标许可，也不释放任何Host/Guest持有；completed仍沿原quit+唯一Wait封存链。QEMU内部恢复与异步时序可能影响持续停止，当前未在真实QEMU失败/cancel现场验收，不能把一次paused观察写成未来绝不运行；两端业务恢复与目标专属handoff仍未完成。118本地实际fsync/重开原锁/同字节恢复、不同PID/start/floor/source/NoResume/route/migration/container不覆盖、symlink拒绝及严格状态19通过事件无skip；QMP/进程事实在这批单元中明确是模型。


独立Host来源codec SDK：`HostBackingOriginHostReference`、`HostBackingOriginGuestAck`、`HostBackingOriginHostCommit`均协议1，frame9/10/11与各自scope；旧normal6/7/8、codec1/2不变。纯函数`DecodeHostBackingGuestGeometry(ref)`返回Guest Base/Backend/Maximum/DeviceAddress/Requested/Actual与QEMUVersion，不包装旧NormalReference。两类来源仅共用内部纯QMP几何计算，旧入口仍固定原pc.ram/vmem0；新入口按独立Host backend ID交叉核。

新Backing包含原Host source/policy/Node claim/Birth/kernel/cgroup摘要，base/virtio各自BackendID与独立RegionID，以及Guest logical bytes、Host页型/fileSpan/offset/mapping/dev/inode/seals。Host file/mapping span不能反投影为Guest Mmax，Metadata18c/Guest kernel2并不因Host页型升级。codec只有语法/绑定能力，JSON/SHA不能自证物理供给、独立计费或持续控制写者。

新wire只存一次完整Movable（内含Prepared），Completion共享同一Challenge；Go API保完整原1..5语义，写入先匹配，读取严格重建并逐项认证；没有放大原frame长度或增加压缩。初版超帧失败日志保留；修复后两项3通过事件，原36通过事件保留。Host/Guest新opaque生产消费、selector3/topology6与站点资格尚未激活，交由原Runner/Root全链继续接线，不能发布Runtime2假通过。


Host原启动FD接线：显式Runtime2由原Runner `InspectHostBackingBirth` 只读原VM/Owner/Lease与Node12同原Placement完整最大包，分别回显Guest逻辑最大、Host普通内存上界与hstate。返回值是预算观察，不是物理资格或Start许可。原启动入口准备真实sealed huge base/virtio FDs、绑定原cmd后再核同原VM全spec、Owner/Lease/Host binding/origin/Placement，其他Pod推进台账不改变该原持有。FD仅在原 `RunQEMU` 唯一Start/Wait实际返回后关闭；失败无普通页fallback，不写Host全局pool、不提前退Node/Pod预算。

118生产vmguard/Runner编译与10个受影响测试事件通过，覆盖全spec漂移、Guest target/资源/服务账户/页型变化、历史Runtime不升级和缺原Runner前置拒绝。r31a脚本只在文本定位检查失败，业务源码未修改、测试未开始；r31b仅新增相关单元而未重新应用业务改动。真实供给/独立Host计费、完整初启Source3/原FD+VMA与Host确认WAL尚需接通，Runtime2目前仍在原Source2准确拒绝，不能依据这些模型或预算读回声称实物资格。
