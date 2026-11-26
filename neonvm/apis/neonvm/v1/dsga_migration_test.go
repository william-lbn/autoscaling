package v1

import (
	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"strings"
	"testing"
)

func migrationProductRequest() DSGAMigrationRequest {
	return DSGAMigrationRequest{ProtocolVersion: 1, OperationUUID: "d2eb0b18-5501-4f9d-83bd-33f666a9700d", RequestID: "original-migration-request",
		VMUID: "vm-one", Incarnation: strings.Repeat("1", 32), ComputeInstanceID: "compute-one", ObservedVMGeneration: 7,
		ExpectedPGBootID: "18446744073709551615", ExpectedGuestBootID: "guest-boot-one",
		SourceBirth: DSGAObjectReference{Name: "dsga-original-birth", UID: "birth-one"}, SourceHostOrigin: strings.Repeat("a", 32)}
}

func TestDSGAMigrationProductIdentityIsCanonicalAndNotAnAuthority(t *testing.T) {
	request := migrationProductRequest()
	require.NoError(t, request.Validate())
	first, err := request.MigrationName()
	require.NoError(t, err)
	require.Len(t, first, 63)
	request.ObservedVMGeneration++
	second, err := request.MigrationName()
	require.NoError(t, err)
	require.Equal(t, first, second, "observation-anchor advance must not create duplicate migration after unknown CREATE")
	for _, mode := range []string{"unknown", "false-uid", "zero-uuid", "upper-uuid", "future-boot-overflow", "boot-leading-zero", "zero-boot", "zero-generation", "zero-origin", "invalid-source"} {
		t.Run(mode, func(t *testing.T) {
			r := migrationProductRequest()
			switch mode {
			case "unknown":
				r.ProtocolVersion = 2
			case "false-uid":
				r.OperationUUID = "fake-kube-uid"
			case "zero-uuid":
				r.OperationUUID = "00000000-0000-0000-0000-000000000000"
			case "upper-uuid":
				r.OperationUUID = strings.ToUpper(r.OperationUUID)
			case "future-boot-overflow":
				r.ExpectedPGBootID = "18446744073709551616"
			case "boot-leading-zero":
				r.ExpectedPGBootID = "01"
			case "zero-boot":
				r.ExpectedPGBootID = "0"
			case "zero-generation":
				r.ObservedVMGeneration = 0
			case "zero-origin":
				r.SourceHostOrigin = strings.Repeat("0", 32)
			case "invalid-source":
				r.SourceBirth.Name = "../../new-source"
			}
			require.Error(t, r.Validate())
		})
	}
}

func TestDSGAMigrationSpecRemainsFrozenAndPrecopyOnly(t *testing.T) {
	request := migrationProductRequest()
	original := &VirtualMachineMigration{ObjectMeta: metav1.ObjectMeta{Name: "migration", Namespace: "ns"}, Spec: VirtualMachineMigrationSpec{VmName: "vm", DSGA: &request}}
	_, err := original.ValidateCreate()
	require.NoError(t, err)
	next := original.DeepCopy()
	next.Spec.AllowPostCopy = true
	_, err = next.ValidateCreate()
	require.Error(t, err)
	next = original.DeepCopy()
	next.Spec.DSGA.ObservedVMGeneration++
	_, err = next.ValidateUpdate(original)
	require.Error(t, err)
	require.NotEqual(t, next.Spec.DSGA.ObservedVMGeneration, original.Spec.DSGA.ObservedVMGeneration, "typed DeepCopy must not alias product request")
	original.Status.DSGA = &DSGAMigrationStatus{ProtocolVersion: 1, Stage: DSGAMigrationTargetPaused, TargetBirth: &DSGAObjectReference{Name: "target-birth", UID: "target-one"}}
	next = original.DeepCopy()
	next.Status.DSGA.TargetBirth.UID = "replacement"
	require.Equal(t, "target-one", original.Status.DSGA.TargetBirth.UID)
	legacy := &VirtualMachineMigration{Spec: VirtualMachineMigrationSpec{VmName: "legacy", AllowPostCopy: true}}
	_, err = legacy.ValidateCreate()
	require.NoError(t, err, "legacy semantics remain explicit")
}
