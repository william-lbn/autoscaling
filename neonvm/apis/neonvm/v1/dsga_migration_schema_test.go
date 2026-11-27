package v1

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
	"sigs.k8s.io/yaml"

	extensions "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions"
	extensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	extensionsvalidation "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/validation"
	"k8s.io/apiextensions-apiserver/pkg/apiserver/schema"
	schemacel "k8s.io/apiextensions-apiserver/pkg/apiserver/schema/cel"
	kubejson "k8s.io/apimachinery/pkg/util/json"
	"k8s.io/apimachinery/pkg/util/validation/field"
	celconfig "k8s.io/apiserver/pkg/apis/cel"
)

// 直接载入发布CRD并使用锁定Kubernetes原生CEL引擎执行规则，不手抄表达式。
// 这是118 Linux源码schema语义验证，不是apiserver/etcd/Webhook部署认证；schema
// 缺规则或编译失败也必须让正/反用例失败，不能只检查yaml里有某段文字。
func TestDSGAMigrationPublishedCRDFreezesOriginalRequest(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "config", "crd", "bases", "vm.neon.tech_virtualmachinemigrations.yaml"))
	require.NoError(t, err)
	var crd extensionsv1.CustomResourceDefinition
	require.NoError(t, yaml.Unmarshal(raw, &crd))
	require.NotEmpty(t, crd.Spec.Versions)
	var definition extensions.CustomResourceDefinition
	require.NoError(t, extensionsv1.Convert_v1_CustomResourceDefinition_To_apiextensions_CustomResourceDefinition(&crd, &definition, nil))
	definition.Status.StoredVersions = []string{crd.Spec.Versions[0].Name}
	require.Empty(t, extensionsvalidation.ValidateCustomResourceDefinition(context.Background(), &definition), "published definition must pass native schema/CEL admission compilation and cost checks")
	var internal extensions.JSONSchemaProps
	require.NoError(t, extensionsv1.Convert_v1_JSONSchemaProps_To_apiextensions_JSONSchemaProps(crd.Spec.Versions[0].Schema.OpenAPIV3Schema, &internal, nil))
	structural, err := schema.NewStructural(&internal)
	require.NoError(t, err)
	validator := schemacel.NewValidator(structural, true, celconfig.PerCallLimit)
	require.NotNil(t, validator, "removing every CEL rule must not pass")
	object := func(vm *VirtualMachineMigration) map[string]any {
		// 走实际apiserver JSON解码语义（保留int64），不用直接Go对象转换器
		// 把uint32变成CEL不接受的uint64，也不经float64损失控制协议整数。
		raw, err := json.Marshal(vm)
		require.NoError(t, err)
		var result map[string]any
		err = kubejson.Unmarshal(raw, &result)
		require.NoError(t, err)
		return result
	}
	validate := func(next, old *VirtualMachineMigration) bool {
		var previous any
		if old != nil {
			previous = object(old)
		}
		errors, _ := validator.Validate(context.Background(), field.NewPath("root"), structural, object(next), previous, celconfig.RuntimeCELCostBudget)
		if len(errors) != 0 {
			t.Logf("actual CRD CEL result: %v", errors)
		}
		return len(errors) == 0
	}

	request := migrationProductRequest()
	original := &VirtualMachineMigration{Spec: VirtualMachineMigrationSpec{VmName: "vm", DSGA: &request}}
	require.True(t, validate(original, nil))
	for _, mode := range []string{"remove", "parent", "anchor", "selector", "postcopy", "add"} {
		t.Run(mode, func(t *testing.T) {
			old, next := original.DeepCopy(), original.DeepCopy()
			switch mode {
			case "remove":
				next.Spec.DSGA = nil
			case "parent":
				next.Spec.DSGA.OperationUUID = "a414e025-b44b-44ef-bcae-c879067e658a"
			case "anchor":
				next.Spec.DSGA.ObservedVMGeneration++
			case "selector":
				next.Spec.NodeSelector = map[string]string{"role": "different"}
			case "postcopy":
				next.Spec.AllowPostCopy = true
			case "add":
				old.Spec.DSGA = nil
			}
			require.False(t, validate(next, old), "published CEL freezes original request/target constraints")
		})
	}
}
