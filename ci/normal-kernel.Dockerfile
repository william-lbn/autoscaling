# 同仓 versions.env 的 amd64 Alpine。运行层只携带 init-kernel 的 cp 和 musl。
FROM alpine:3.19.7@sha256:06793e3dc83d9a0733c70010283ed1735ff75fc0d40e3eac330aaef41a2f5049 AS init-tools
FROM scratch
# BusyBox 根据 argv[0] 选择 cp。控制器只传 Args，没有覆盖镜像入口。
COPY --from=init-tools --chmod=0555 /bin/busybox /bin/cp
COPY --from=init-tools --chmod=0555 /lib/ld-musl-x86_64.so.1 /lib/ld-musl-x86_64.so.1
ENV PATH=/bin
USER 36:34
COPY --chmod=0444 vmlinuz /vmlinuz
COPY kernel.config kernel-notes.bin kernel.release actual-source-SHA256SUMS memory.max cpu.max compiler.txt linker.txt toolchain-packages.txt /kernel-receipt/
