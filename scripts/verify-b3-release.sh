#!/usr/bin/env bash
# Linux amd64 发行源码核验。检查指定入口与行为，不能代替镜像及运行态验收。
set -euo pipefail
cd "$(dirname "$0")/.."
check_blob() {
    local actual
    actual=$(git hash-object "$2")
    if [[ "$actual" != "$1" ]]; then
        echo "发行基线变动，需复核 $2" >&2
        exit 1
    fi
}
# 5adbb3e 两条大页引导入口都只在 PG 父层开启控制器。授时资产来自 1aafee5b。
check_blob 0bf43bcbe18c2002a7a6217f58421f877e6c3310 pkg/dsga/resourceguard/guest_page_pool_bootstrap_linux.go
check_blob 379615da39ceb84abe838a6d91a9f9a3ba15068a pkg/dsga/resourceguard/native_array_huge_cgroup_linux.go
check_blob b8aa11750fc3b456075212f7aa87cb381f740360 vm-builder/files/normal-split/chrony.conf
# go test 对空匹配也可成功，按包逐项验明每个必测用例确实通过。
verify_package() {
    local pkg=$1
    shift
    local pattern result name
    pattern=$(IFS='|'; echo "$*")
    result=$(go test -mod=readonly -p 4 -count=1 -timeout=90s -v -run "^($pattern)$" "./$pkg") || {
        printf '%s\n' "$result" >&2
        exit 1
    }
    printf '%s\n' "$result"
    for name in "$@"; do
        if ! grep -q "^--- PASS: $name (" <<<"$result"; then
            echo "缺失或跳过 $pkg/$name" >&2
            exit 1
        fi
    done
}
verify_package pkg/dsga/resourceguard TestRootReadSharedOnlyWithinOneObservation TestRootReadFailureKeepsSeparateRetry TestRootReadCancellationAndLockAccounting TestGuestHugeSourceCeilingDoesNotChangeBoot TestHugeArrayKernelMigrationProofUsesAtomicPoolCounters TestGuestQualificationArtifactHTTPAndTLSClientOriginalEnvelope TestGuestQualificationArtifactHTTPUnavailableAndUnauthorized
verify_package pkg/dsga/vmguard TestMigrationObservationRecordFromRunnerWriter TestMigrationObservationRecordRejectsCorruptionWithoutRepair
verify_package pkg/agent TestDSGATenantSiteBindsOriginalRunner TestDSGATickDiagnosticReportsInitialClosureOnce
verify_package pkg/dsga/owner TestProductionInitialUnknownSourceFailureClosesWithoutReopening
verify_package pkg/neonvm/guestclock TestPrivateNTPSource
verify_package neonvm-runner/cmd TestGuestClockMeasurementBoundsAndExpiry TestGuestClockOldDaemonTransport TestGuestClockReleaseMatchesManagedBridge
verify_package vm-builder TestOrdinaryV2FixedAssetsKeepLegacyAndMarkerContract TestNormalProductionConfigurationsPreserveActualResolverAndLegacy
