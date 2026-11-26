# 独立 Guest cgroup 组件输入

guest_cgroup_init.c 是必要组件验收的 PID1 输入，不是产品启动程序。它只适用于
调用方明确提供的独占隔离 Guest：实际验证共享映射预约、NORESERVE、fallocate、
hugetlb current/rsvd.current各自下限与打洞/关闭后的整池归还。不得在共享Host或
现行业务Guest上使用，不在普通CI设置机器全局页池。实际kernel/物料摘要与输出
随组件验收单独记录，不能据此授予完整Root/VM/Host或Kubernetes资格。

产品helper由上层Linux构建入口调用原Makefile生成，生成二进制不进入源码仓库。
