package v1

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"github.com/google/uuid"
	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
	kubevalidation "k8s.io/apimachinery/pkg/util/validation"
	"strconv"
)

type DSGAObjectReference struct {
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=253
	Name string `json:"name"`
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=128
	UID string `json:"uid"`
}

func (r DSGAObjectReference) Validate() error {
	if len(kubevalidation.IsDNS1123Subdomain(r.Name)) != 0 || control.ValidateID(r.UID, "original object UID") != nil {
		return fmt.Errorf("invalid original object name/UID reference")
	}
	return nil
}

// DSGAMigrationRequest来自CP已供应endpoint和实时原来源；本结构不认证调用者。
// ObservedVMGeneration只作观测锚。原Owner先结清旧memory/cache/CPU后，在相同
// VM/profile/Birth/HostOrigin和Guest/PG boots仍成立时冻结真实AcceptedSource。
type DSGAMigrationRequest struct {
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:validation:Maximum=1
	ProtocolVersion uint32 `json:"protocolVersion"`
	// 父元数据库Operation的真实UUID；不是Kube UID。
	// +kubebuilder:validation:MinLength=36
	// +kubebuilder:validation:MaxLength=36
	OperationUUID string `json:"operationUUID"`
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=128
	RequestID string `json:"requestID"`
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=128
	VMUID string `json:"vmUID"`
	// +kubebuilder:validation:MinLength=32
	// +kubebuilder:validation:MaxLength=32
	// +kubebuilder:validation:Pattern=`^[0-9a-f]{32}$`
	Incarnation string `json:"incarnation"`
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=128
	ComputeInstanceID string `json:"computeInstanceID"`
	// +kubebuilder:validation:Minimum=1
	ObservedVMGeneration int64 `json:"observedVMGeneration"`
	// 完整无符号64位PG boot的规范十进制，避免CRD int64截断。
	// +kubebuilder:validation:Pattern=`^[1-9][0-9]{0,19}$`
	ExpectedPGBootID string `json:"expectedPGBootID"`
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=128
	ExpectedGuestBootID string              `json:"expectedGuestBootID"`
	SourceBirth         DSGAObjectReference `json:"sourceBirth"`
	// +kubebuilder:validation:MinLength=32
	// +kubebuilder:validation:MaxLength=32
	// +kubebuilder:validation:Pattern=`^[0-9a-f]{32}$`
	SourceHostOrigin string `json:"sourceHostOrigin"`
}

func (r DSGAMigrationRequest) Validate() error {
	operation, err := uuid.Parse(r.OperationUUID)
	pg, pgErr := strconv.ParseUint(r.ExpectedPGBootID, 10, 64)
	if r.ProtocolVersion != 1 || err != nil || operation == uuid.Nil || operation.String() != r.OperationUUID ||
		control.ValidateID(r.RequestID, "migration request") != nil || control.ValidateID(r.VMUID, "VM") != nil ||
		control.ValidateIncarnation(r.Incarnation) != nil || control.ValidateID(r.ComputeInstanceID, "Compute") != nil ||
		r.ObservedVMGeneration <= 0 || pgErr != nil || pg == 0 || strconv.FormatUint(pg, 10) != r.ExpectedPGBootID ||
		control.ValidateID(r.ExpectedGuestBootID, "Guest boot") != nil || r.SourceBirth.Validate() != nil ||
		control.ValidateIncarnation(r.SourceHostOrigin) != nil {
		return fmt.Errorf("incomplete or noncanonical original DSGA migration product request")
	}
	return nil
}

// MigrationName只依赖原幂等产品身份，不随generation观测锚或后来选定的目标改变。
// CREATE未知后必须GET此名并逐字核原spec与实际UID，不能重生成请求覆盖原intent。
func (r DSGAMigrationRequest) MigrationName() (string, error) {
	if err := r.Validate(); err != nil {
		return "", err
	}
	raw, err := json.Marshal([]string{r.VMUID, r.Incarnation, r.OperationUUID, r.RequestID})
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return "dsga-m-" + hex.EncodeToString(sum[:])[:56], nil
}

type DSGAMigrationStage string

const (
	DSGAMigrationAwaitingOwner      DSGAMigrationStage = "AwaitingOwner"
	DSGAMigrationPreparing          DSGAMigrationStage = "Preparing"
	DSGAMigrationTargetReserved     DSGAMigrationStage = "TargetReserved"
	DSGAMigrationTargetPaused       DSGAMigrationStage = "TargetPaused"
	DSGAMigrationSourceStopped      DSGAMigrationStage = "SourceStopped"
	DSGAMigrationTargetAuthorized   DSGAMigrationStage = "TargetAuthorized"
	DSGAMigrationRebinding          DSGAMigrationStage = "Rebinding"
	DSGAMigrationAwaitingSourceExit DSGAMigrationStage = "AwaitingSourceExit"
	DSGAMigrationCompleted          DSGAMigrationStage = "Completed"
	DSGAMigrationRecoveringUnknown  DSGAMigrationStage = "RecoveringUnknown"
	DSGAMigrationRejectedNoEffect   DSGAMigrationStage = "RejectedNoEffect"
)

// Status中的布尔/阶段只是审计展示，不是原执行、预算、no-resume或路由授权。
// Completed仍需CP同一公开SQL入口的数据/WAL与连接恢复验收，才能完结父Operation。
type DSGAMigrationStatus struct {
	ProtocolVersion       uint32               `json:"protocolVersion"`
	OperationUUID         string               `json:"operationUUID"`
	RequestID             string               `json:"requestID"`
	MigrationUID          string               `json:"migrationUID"`
	Stage                 DSGAMigrationStage   `json:"stage"`
	Reason                string               `json:"reason,omitempty"`
	AcceptedVMGeneration  int64                `json:"acceptedVMGeneration,omitempty"`
	SourceBirth           DSGAObjectReference  `json:"sourceBirth"`
	TargetBirth           *DSGAObjectReference `json:"targetBirth,omitempty"`
	SourceNoResume        bool                 `json:"sourceNoResume"`
	TargetMayHaveRun      bool                 `json:"targetMayHaveRun"`
	ReadyForSQLAcceptance bool                 `json:"readyForSQLAcceptance"`
}
