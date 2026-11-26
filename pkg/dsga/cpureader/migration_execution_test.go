package cpureader

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/neondatabase/autoscaling/pkg/dsga/budget"
	"github.com/neondatabase/autoscaling/pkg/dsga/journal"
	"github.com/neondatabase/autoscaling/pkg/dsga/vmguard"
	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func TestMigrationExecutionReaderCombinesOnlyCurrentSameOriginalProcess(t *testing.T) {
	for _, mode := range []string{"valid", "foreign-nonce", "foreign-process", "source-changed", "historical-lifecycle"} {
		t.Run(mode, func(t *testing.T) {
			var f *fixture
			var execution vmguard.MigrationExecutionReadback
			cpuCalls, executionCalls := 0, 0
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				require.Equal(t, http.MethodGet, r.Method)
				require.Empty(t, r.Header.Get("Authorization"))
				if r.URL.Path == "/cpu_current" {
					cpuCalls++
					require.NoError(t, json.NewEncoder(w).Encode(f.observed(r)))
					return
				}
				require.Equal(t, "/migration_source", r.URL.Path)
				executionCalls++
				value := execution
				value.ObservationNonce = r.URL.Query().Get("observation_nonce")
				switch mode {
				case "foreign-nonce":
					value.ObservationNonce = strings.Repeat("f", 32)
				case "foreign-process":
					value.QEMUPID++
				case "source-changed":
					v := f.vm.DeepCopy()
					v.Generation++
					_, err := f.vms.NeonvmV1().VirtualMachines(v.Namespace).Update(r.Context(), v, metav1.UpdateOptions{})
					require.NoError(t, err)
				}
				require.NoError(t, json.NewEncoder(w).Encode(value))
			}))
			defer server.Close()
			f = readerFixture(t, server.Listener.Addr().String())
			var birth vmguard.Birth
			require.NoError(t, json.Unmarshal([]byte(f.birth.Data[vmguard.ClaimKey]), &birth))
			if mode != "historical-lifecycle" {
				birth.ProtocolVersion = 2
				birth.InitialMode = &vmguard.InitialBootstrapMode{ProtocolVersion: 2, Scope: "neon-initial-base-mode-v2", OriginalBaseBytes: 512 << 20, RuntimeSHA256: strings.Repeat("a", 64), ResourceSHA256: strings.Repeat("b", 64), ConfigSecretUID: "config-one", KernelBuildSHA256: strings.Repeat("c", 64)}
				raw, err := json.Marshal(birth)
				require.NoError(t, err)
				cm := f.birth.DeepCopy()
				cm.Data[vmguard.ClaimKey] = string(raw)
				_, err = f.core.CoreV1().ConfigMaps(cm.Namespace).Update(context.Background(), cm, metav1.UpdateOptions{})
				require.NoError(t, err)
			}
			snap, err := journal.Inspect(f.vm, f.binding)
			require.NoError(t, err)
			execution = vmguard.MigrationExecutionReadback{ProtocolVersion: 1, Scope: "original-runner-migration-execution-readback-v1", ObservationNonce: strings.Repeat("e", 32), ObservedBootTimeNS: 20, Identity: birth.Identity, BirthClaim: budget.ObjectRef{Name: f.birth.Name, UID: string(f.birth.UID)}, StateClaim: birth.StateClaim, Owner: snap.State().Owner, VMGeneration: f.vm.Generation, MemoryRecordSequence: 1, MemoryRecordSHA256: strings.Repeat("a", 64), InitialSourceSHA256: strings.Repeat("b", 64), InitialCompletionSHA256: strings.Repeat("c", 64), FrozenCommandSHA256: strings.Repeat("d", 64), QEMUExecutableSHA256: strings.Repeat("e", 64), CPUModelExpansionSHA256: strings.Repeat("f", 64), ConfigurationSHA256: strings.Repeat("1", 64), QEMUPID: 42, QEMUStartTicks: 7, QEMUVersion: [3]uint32{8, 1, 5}, MachineArgument: "q35", CPUArgument: "max", MaximumVCPUs: 2, BaseBytes: 512 << 20, Memory: vmguard.Observation{RequestedBytes: 1 << 30, ActualBytes: 1 << 30}, Status: "running", Running: true}
			observed, err := f.reader.ObserveMigrationExecution(context.Background(), f.binding, f.id.ComputeInstanceID)
			if mode == "valid" {
				require.NoError(t, err)
				require.NotNil(t, observed)
				require.Equal(t, execution.QEMUPID, observed.CPU.QEMUPID)
				require.Equal(t, observed.Execution.QEMUPID, observed.CPU.QEMUPID)
			} else {
				require.Error(t, err)
				require.Nil(t, observed)
			}
			if mode == "historical-lifecycle" {
				require.Zero(t, cpuCalls)
				require.Zero(t, executionCalls)
			} else {
				require.Equal(t, 1, cpuCalls)
				require.Equal(t, 1, executionCalls)
			}
			for _, a := range f.vms.Actions() {
				require.True(t, a.GetVerb() == "get" || mode == "source-changed" && a.GetVerb() == "update")
			}
		})
	}
}
