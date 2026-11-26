该目录是显式接入前的固定数组预触者，默认不安装、不改现有镜像。

只能由原Root持同资源OFD与append-only pending，使用4个已验证shmem FD，通过Go的原子CLONE_INTO_CGROUP/PIDFD入口调用。
helper没有libc/heap/线程/网络；进入GO前锁全部PT_LOAD与64K固定栈，后续仅4准确MADV_POPULATE_WRITE范围及固定控制FD。
完整源与真实369组件证据见 [验证档案](../../docs/validation/native-array-populate-20261031/README.txt)。

构建：GNU12.2、Linux amd64，`make`。原发行镜像必须后继精确绑定ELF/source SHA；不能单独执行即视为Root资格。
本批没有完整Source/normal/VM许可；普通System图与所有cap写者pending门禁尚未完成。

## 显式镜像构建合同2

静态helper ELF包含实际只读 `.neon_dsga_array_helper_abi` 数据，值2；strip后必须保留。其实现支持普通页 wire1 和 HugeTLB wire2，原受信 NativeBirthPolicy2 决定调用哪一种。该数据只表示代码能力，不授予页池、预算或内核资格。

`vm-builder` 默认 `--normal-native-array-helper-contract=0`，保持旧collector和模板行为。新镜像必须明确传 `--normal-native-array-helper-contract=2 --normal-native-array-helper-sha256=<独立固定的实际helper ELF摘要>`，并沿原 `--normal-native-birth-version=1` collector。最终Guest root必须已经装入新的静态helper；flag不替换磁盘代码。collector同时核实际PG provider readonly ABI1和helper readonly ABI2，保留原canonical路径、root所有权、完整ELF闭包、System3原字节及原子发布检查。

`--normal-readback` 对新镜像必须提供相同独立helper参数；它沿同一collector重读最终root并与原manifest逐字节匹配，旧入口拒绝接收新合同。制造读回不证明实际PG出生、受管Root操作、内核临时页界或VM/Host释放；这些仍须从原控制面创建并分别验收。
