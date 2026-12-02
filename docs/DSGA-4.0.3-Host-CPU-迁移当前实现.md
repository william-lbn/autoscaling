# DSGA 4.0.3 Host、CPU 与迁移当前实现

本文件只描述当前代码、真实验证和下一步验收，不把预备组件当产品资格。普通页历史实例保持原冻结合同；新的 CPU、Host backing 和迁移选择必须在创建时明确冻结，不能靠运行新镜像隐式升级。

## 资源与原身份

CPU target cap、相对weight、Pod固定调度承诺和Guest在线整数vCPU分别读回。Runtime 0保留历史实际Guest健康语义；Runtime 1明确整个Runner/QEMU/控制/I/O的固定最大CPU request/limit；Runtime 2继承该CPU轴，另选独立Host普通内存与HugeTLB包。原同cgroup真实FD、Runner/QEMU成员和内核cpu.max参与新鲜nonce读取，pending/floor沿原WAL恢复；不能以lastValue、旧Condition True或weight代替本次额度事实。全集群所有入口的CPU资格仍需平台证据，不凭Node账单独宣称取得。

原Node Model 12在一个CAS中核CPU、normal和全部hstate。Guest逻辑容量不由Host normal cap替代；Kubernetes memory allocatable已扣Huge池时不再减整池。SDK锁定1.31只表示源码依赖，目标平台语义为实际已冻结版本；原API JSON出现未建模Pod-level resources等字段时拒绝新资格，不能将typed SDK丢字段视为0。

首个Host huge模式按完整Guest最大值持有独立池，同时保留整个Runner normal上界，直至原wholePod/native对象真实退出。Guest缩容、PG归池、稀疏文件或单次FD关闭都不授权退Node持有，也不是动态Host普通RAM返还。

## 原Runner启动与Host Source 3

`InspectHostBackingBirth`沿原VM、Owner/Lease和Node12原Placement核完整最大包；该返回值只是只读预算，不能单独授予Start或物理资格。`BindOriginalHostBacking`将真实sealed base/virtio文件、原unstarted cmd和原CPUGroup实际FD固定到同一原lifecycle。Start前再核完整冻结spec、原Owner/Lease/Host binding/origin/同Pod持有，FD留到原`RunQEMU`唯一Start/Wait真实返回后关闭；无普通页fallback，不改Host全局池。

新`initialBootSource.ProtocolVersion=3`显式绑定`host_backing_launch_sha256`和原Host launch WAL。旧Source 2不带该字段，原字节、normal codec和普通页几何入口保持；新源按真实原backend选择几何，不能封装成旧Normal来源。原initial8仍是非授权完成链，Guest kernel2/metadata18c和Guest页池轴不因Host页型升级。

`HostBackingOriginHostReference`、GuestAck、HostCommit均协议1、frame9/10/11；旧normal6/7/8、codec1/2保持。pre-Start launch摘要L先进入Initial Source3，后者摘要S进入原Prepared；完整Host capture/WAL摘要H应绑定L/S、initial8、Node/预算、QMP、原FD/VMA和kernel事实，Ref9只携H等摘要。H与S不是同一值，不能猜它们相等或制造哈希环。

当前已落原Source3冻结、实际对象持有及完整Host producer。原全资产Derive选择Source3，真实QMP六份与RAMBlock/原FD/VMA/全hstate两读形成完整独立capture H；原ACK10核对后，对initial8与launch/source/ref/ack四个新文件逐原inode同步，再同步固定Commit11并重核来源后发送。Ready、Read和Set沿同私有来源核原文件与实际Host包；运行期允许合法Guest Use、CPU target、TargetRevision前进，不把pre-PG pristine当永久健康条件。未知/换inode/缺文件不能补造许可；current与rsvd不相加。完整Guest FS3生产消息与228平台资格仍须集成验收，不能以代码或组件通过发布Runtime2产品资格。

## 实际QEMU与物理观察

`DecodeRAMBlocks`严格读取固定QEMU 8.1.5的`x-query-ramblock`。RegionID取实际RAMBlock idstr，BackendID属于QOM对象；通过HVA与原inode完整smaps交叉核，不能用pc.ram或相似名字推定。实际组件观察到base为`dsga-host-base`，virtio为`0000:00:01.0/vmem0`；该字符串只是该次拓扑事实，不是产品常量。

118已在独占Linux Guest预置小池，使用固定18c9内核和真实QEMU 8.1.5，实际`-runas qemu`、两sealed FD、原QMP、RAMBlock/HVA、原FD/VMA、同cgroup全hstate与唯一Wait均通过。原QEMU二进制SHA为8d8d8ee83471749d0b882ce34344638e0ac0fa2390cd822b98d9b6314e2f9cb5，已与c3d74候选精确config只读字节比对相同；归档runner和候选runner仍各保真实镜像digest。

运行中Huge current为8MiB、rsvd.current为16MiB，二者不能相加；sysfs nr已经含surplus。测试退出并关闭FD后，Guest池恢复16/free16/rsv0/surplus0。这是实际QEMU/内核组件，未改118 Host池、未部署118集群，未证明228 Host/Node/Owner完整资格。最初非原argv与漏TCG模块失败保留，后续仅修测试材料，生产拒绝规则不放宽。

## 迁移与恢复

原journal/Owner统一串行memory、cache、CPU与迁移；旧准确ID优先恢复，unknown持有不清空。新迁移须先结清原pending、核同VM与PG/Root boot、两端独立Host承诺和原CRD UID绑定。现有preflight不将只读idle或最大几何当迁移许可。

Source NoResume先在原VM/Owner状态及原Runner WAL持久化，再关闭Ready。Controller和Runner保留原源禁止重起/恢复约束。真实completed/postmigrate后，先原quit intent落盘，再唯一QMP quit与本次唯一Wait，形成不可变SourceSeal；原Owner从原Lease/VM/Lease、原Birth/Seal/ExitUID恢复并CAS到SourceExit，PG/Root下线不阻塞该关闭链。failed/cancelled只通过原durable stop intent停止同一进程；paused不是IO结清、不是SourceExit，不授Target执行或释放预算。

创建时已可冻结独立MigrationProfile引用Ref1（同VM namespace的ConfigMap名称、真实UID、原内容摘要），API/CRD/deepcopy均禁止后加、删除或改引；nil保留历史业务，不自动授予迁移。引用对应的Definition1与原Store/immutableCM/Store读取已实现，固定命名CPU、版本化机器/二进制/Guest内核及明确accelerator；Source在初始化脚本前读取私有Snapshot并核原spec dump，生成显式CPU/machine/accelerator，KVM不可用不fallback。pre-Start独立M出生WAL绑定原Birth/VM/Node/Owner/Lease、定义原字节、命令/二进制及原VM UUID种子；initialSource正交marker1与Ready原inode门已接，旧omitempty字节保留。该来源仅证明出生选择；有效CPU/完整机器ABI、Target独立原生启动与资格、原Guest/Root/CPU受控重绑定和公开SQL/WAL/连接恢复仍须完成。源可能已sealed或Target可能执行后禁止回源；wholePod/native真实退出前不退原Host持有。不能只打开迁移门或读Completed状态就算完成。

## 验证和交付

本次受影响Source/WAL与旧普通页路径6项、RAMBlock/schema/address13个测试事件通过；真实独占Guest中的QEMU组件通过，Node预算释放与产品资格标志始终为false。严格umask下原只读锁测试7个事件通过，生产validator不变。已通过且未改的矩阵不重复。

Root统一合并最新维护源码、相关CI、118固定构建与Harbor、最新Helm和228真实页面/控制面/SQL/WAL/生命周期/干净一键安装验收。单元、实际组件、CI和228产品验收分别记录，全部满足本轮目标前不宣布完成。

命名CPU模板展开与已realize CPU须分开。固定QEMU8.1.5实际探针读过全部456个CPU属性，模板phys-bits=0而真实QOM为40；二者不能互相替代。Target必须保留原VM/Guest UUID和设备拓扑，另有独立RunnerBootID/Pod/Node/原进程身份，不能用新随机RunnerBootID替换Guest UUID。当前Source命令严格拒绝incoming或paused Target角色，后者必须经原双端迁移WAL单独授权。该探针未运行Guest SQL或KVM迁移，不授Node/迁移资格。
