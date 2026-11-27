package v1

import (
	"encoding/hex"
	"fmt"
	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
	"k8s.io/apimachinery/pkg/util/validation"
	"strings"
)

// DSGAMigrationProfileReference只冻结同VM namespace中的原immutable ConfigMap。
// Definition与源/目标独立资格由原Owner另行读取；此引用/语法通过不授迁移。
// nil保持历史业务，不按当前镜像自动选择/升级迁移profile。
type DSGAMigrationProfileReference struct {
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:validation:Maximum=1
	ProtocolVersion uint32 `json:"protocolVersion"`
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=253
	Name string `json:"name"`
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=128
	// +kubebuilder:validation:Pattern=`^[!-~]+$`
	UID string `json:"uid"`
	// +kubebuilder:validation:MinLength=64
	// +kubebuilder:validation:MaxLength=64
	// +kubebuilder:validation:Pattern=`^[0-9a-f]{64}$`
	SHA256 string `json:"sha256"`
}

func (r DSGAMigrationProfileReference) Validate() error {
	digest, err := hex.DecodeString(r.SHA256)
	if r.ProtocolVersion != 1 || len(validation.IsDNS1123Subdomain(r.Name)) != 0 || control.ValidateID(r.UID, "original migration profile ConfigMap UID") != nil || err != nil || len(digest) != 32 || r.SHA256 != strings.ToLower(r.SHA256) {
		return fmt.Errorf("original immutable same-namespace migration profile reference is incomplete")
	}
	return nil
}
func (r *DSGAMigrationProfileReference) UnmarshalJSON(raw []byte) error {
	type plain DSGAMigrationProfileReference
	var next plain
	if err := control.UnmarshalObjectBounded(raw, &next, 4096, 32); err != nil {
		return err
	}
	value := DSGAMigrationProfileReference(next)
	if err := value.Validate(); err != nil {
		return err
	}
	*r = value
	return nil
}
