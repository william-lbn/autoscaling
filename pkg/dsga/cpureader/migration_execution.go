package cpureader

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"reflect"
	"strconv"
	"time"

	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
	"github.com/neondatabase/autoscaling/pkg/api/runnercpu"
	"github.com/neondatabase/autoscaling/pkg/dsga/journal"
	"github.com/neondatabase/autoscaling/pkg/dsga/vmguard"
)

// MigrationSourceObservation只组合本次同原Runner的Kernel/Guest CPU与QMP/WAL
// 事实。不包含Root/PG空闲、跨Node平台资格或迁移许可；仅原Owner可继续接受。
type MigrationSourceObservation struct {
	CPU       runnercpu.Observation              `json:"cpu"`
	Execution vmguard.MigrationExecutionReadback `json:"execution"`
}

// ObserveMigrationExecution沿原VM/Birth/Pod/Node派生固定Runner端点，不接URL。
// 新Nonce只要求本次读取，不能作为Owner、floor或预算。接受迁移后的精确恢复
// 必须先读原WAL；此新source观察不用于绕过已持久NoResume或另选出生。
func (r *Reader) ObserveMigrationExecution(ctx context.Context, binding journal.Binding, compute string) (*MigrationSourceObservation, error) {
	if r == nil || r.source == nil || compute == "" {
		return nil, fmt.Errorf("original Runner source reader required")
	}
	ctx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	before, err := r.frame(ctx, binding, compute)
	if err != nil {
		return nil, err
	}
	if before.birth.ProtocolVersion != 2 || before.birth.InitialMode == nil {
		return nil, fmt.Errorf("original complete initial lifecycle required for native migration observation")
	}
	original, err := journal.Inspect(before.vm, binding)
	if err != nil {
		return nil, err
	}
	originalOwner := original.State().Owner
	cpu, err := r.Observe(ctx, binding, compute)
	if err != nil {
		return nil, err
	}
	nonceRaw := make([]byte, 16)
	if _, err = rand.Read(nonceRaw); err != nil {
		return nil, err
	}
	nonce := hex.EncodeToString(nonceRaw)
	endpoint := url.URL{Scheme: "http", Host: net.JoinHostPort(before.pod.Status.PodIP, strconv.Itoa(int(before.vm.Spec.RunnerPort))), Path: "/migration_source"}
	query := url.Values{}
	query.Set("observation_nonce", nonce)
	endpoint.RawQuery = query.Encode()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint.String(), nil)
	if err != nil {
		return nil, err
	}
	response, err := r.http.Do(request)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("original migration execution readback status %d", response.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(response.Body, 16385))
	if err != nil || len(raw) > 16384 {
		return nil, fmt.Errorf("original execution readback unavailable or exceeds bound")
	}
	var execution vmguard.MigrationExecutionReadback
	if err = control.UnmarshalObject(raw, &execution); err != nil {
		return nil, err
	}
	if err = execution.Validate(); err != nil {
		return nil, err
	}
	after, err := r.frame(ctx, binding, compute)
	if err != nil {
		return nil, err
	}
	latest, err := journal.Inspect(after.vm, binding)
	if err != nil {
		return nil, err
	}
	if before.vm.UID != after.vm.UID || before.vm.Generation != after.vm.Generation || !reflect.DeepEqual(before.vm.Spec, after.vm.Spec) ||
		before.birthRef != after.birthRef || !reflect.DeepEqual(before.birth, after.birth) || before.identity != after.identity ||
		before.pod.Name != after.pod.Name || before.pod.Status.PodIP != after.pod.Status.PodIP || before.containerID != after.containerID || !reflect.DeepEqual(before.pod.Spec, after.pod.Spec) ||
		before.nodeCPU.LedgerOrigin != after.nodeCPU.LedgerOrigin || before.nodeCPU.CommittedMillicores != after.nodeCPU.CommittedMillicores || after.nodeCPU.LedgerSequence < before.nodeCPU.LedgerSequence ||
		latest.State().Owner != originalOwner || execution.Owner != originalOwner ||
		execution.ObservationNonce != nonce || execution.Identity != after.birth.Identity || execution.BirthClaim != after.birthRef || execution.StateClaim != after.birth.StateClaim ||
		execution.VMGeneration != after.vm.Generation || execution.QEMUPID != cpu.QEMUPID || execution.QEMUStartTicks != cpu.QEMUStartTicks || execution.ObservedBootTimeNS < cpu.ObservedBootTimeNS ||
		cpu.Identity != after.identity || cpu.Generation != after.vm.Generation || cpu.NodeCommitment.LedgerOrigin != after.nodeCPU.LedgerOrigin ||
		cpu.NodeCommitment.CommittedMillicores != after.nodeCPU.CommittedMillicores || cpu.NodeCommitment.LedgerSequence < before.nodeCPU.LedgerSequence || cpu.NodeCommitment.LedgerSequence > after.nodeCPU.LedgerSequence {
		return nil, ErrPending
	}
	if execution.HostKernel != nil && (execution.HostKernel.CgroupDevice != cpu.CgroupDevice || execution.HostKernel.CgroupInode != cpu.CgroupInode) {
		return nil, ErrPending
	}
	if k := execution.HostKernel; k != nil {
		if k.CgroupDevice != cpu.CgroupDevice || k.CgroupInode != cpu.CgroupInode || k.QEMUPID != cpu.QEMUPID || k.QEMUStartTicks != cpu.QEMUStartTicks {
			return nil, ErrPending
		}
	}
	return &MigrationSourceObservation{CPU: *cpu, Execution: execution}, nil
}
