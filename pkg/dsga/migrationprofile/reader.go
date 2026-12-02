package migrationprofile

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	vmv1 "github.com/neondatabase/autoscaling/neonvm/apis/neonvm/v1"
	"github.com/neondatabase/autoscaling/pkg/dsga/journal"
	core "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	coreclient "k8s.io/client-go/kubernetes/typed/core/v1"
	"reflect"
	"time"
)

var ErrNotSelected = errors.New("original VM did not select a migration profile at creation")
var ErrUnknown = errors.New("original migration profile source is unconfirmed")

type Reader struct{ core coreclient.CoreV1Interface }

func New(core coreclient.CoreV1Interface) (*Reader, error) {
	if core == nil {
		return nil, fmt.Errorf("original Core API required")
	}
	return &Reader{core}, nil
}

// Snapshot只能由本次原Store Load/CM/Load构造，公开getter只给值副本。
// 它证明原定义来源，不是Node物理资格、Owner租约或目标执行能力。
type Snapshot struct {
	definition    Definition
	reference     vmv1.DSGAMigrationProfileReference
	binding       journal.Binding
	computeID     string
	generation    int64
	specSHA       string
	configVersion string
	raw           []byte
}

func (s *Snapshot) Definition() Definition {
	if s == nil {
		return Definition{}
	}
	return s.definition
}
func (s *Snapshot) Reference() vmv1.DSGAMigrationProfileReference {
	if s == nil {
		return vmv1.DSGAMigrationProfileReference{}
	}
	return s.reference
}
func (s *Snapshot) ContentSHA256() string {
	if s == nil {
		return ""
	}
	return s.reference.SHA256
}
func (s *Snapshot) ConfigMapResourceVersion() string {
	if s == nil {
		return ""
	}
	return s.configVersion
}
func (s *Snapshot) Raw() []byte {
	if s == nil {
		return nil
	}
	return bytes.Clone(s.raw)
}
func (s *Snapshot) ValidateForOriginalVM(vm *vmv1.VirtualMachine) error {
	if s == nil || vm == nil || vm.Spec.DSGABootstrap == nil || vm.DeletionTimestamp != nil || s.definition.Validate() != nil || s.reference.Validate() != nil || vm.UID != s.binding.VMUID || vm.Name != s.binding.Name || vm.Namespace != s.binding.Namespace || vm.Generation != s.generation || vm.Spec.DSGABootstrap.Incarnation != s.binding.Incarnation || vm.Spec.DSGABootstrap.ComputeInstanceID != s.computeID || vm.Spec.DSGABootstrap.MigrationProfile == nil || *vm.Spec.DSGABootstrap.MigrationProfile != s.reference || vm.Spec.DSGABootstrap.RuntimeContractVersion != s.definition.RuntimeContractVersion || ContentSHA256(s.raw) != s.reference.SHA256 {
		return ErrUnknown
	}
	raw, err := jsonSpec(vm)
	if err != nil || ContentSHA256(raw) != s.specSHA {
		return ErrUnknown
	}
	return nil
}

// ValidateVMSpec拒绝旧dump或丢掉新字段的Controller载体，不以原CM替换调用者spec。
func (s *Snapshot) ValidateVMSpec(spec *vmv1.VirtualMachineSpec) error {
	if s == nil || spec == nil {
		return ErrUnknown
	}
	raw, err := json.Marshal(spec)
	if err != nil || ContentSHA256(raw) != s.specSHA {
		return ErrUnknown
	}
	return nil
}
func jsonSpec(vm *vmv1.VirtualMachine) ([]byte, error) { return json.Marshal(vm.Spec) }

// decodeConfigMap只检查本次原CM语法/UID/摘要，不把immutable字样当平台资格。
func decodeConfigMap(cm *core.ConfigMap, namespace string, ref vmv1.DSGAMigrationProfileReference) (Definition, []byte, error) {
	var none Definition
	if cm == nil || ref.Validate() != nil || cm.Namespace != namespace || cm.Name != ref.Name || string(cm.UID) != ref.UID || cm.ResourceVersion == "" || cm.DeletionTimestamp != nil || cm.Immutable == nil || !*cm.Immutable || len(cm.Data) != 1 || len(cm.BinaryData) != 0 {
		return none, nil, ErrUnknown
	}
	raw := []byte(cm.Data[ConfigMapKey])
	if len(raw) == 0 || len(raw) > MaxDefinitionBytes || ContentSHA256(raw) != ref.SHA256 {
		return none, nil, ErrUnknown
	}
	if err := none.UnmarshalJSON(raw); err != nil {
		return Definition{}, nil, fmt.Errorf("%w: %v", ErrUnknown, err)
	}
	return none, bytes.Clone(raw), nil
}
func (r *Reader) Observe(ctx context.Context, store *journal.Store) (*Snapshot, error) {
	if ctx == nil || r == nil || r.core == nil || store == nil {
		return nil, ErrUnknown
	}
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	first, err := store.Load(ctx)
	if err != nil {
		return nil, err
	}
	vm := first.VirtualMachine()
	if vm.Spec.DSGABootstrap == nil || vm.Spec.DSGABootstrap.MigrationProfile == nil {
		return nil, ErrNotSelected
	}
	if vm.Generation <= 0 || vm.DeletionTimestamp != nil {
		return nil, ErrUnknown
	}
	ref := *vm.Spec.DSGABootstrap.MigrationProfile
	if err = ref.Validate(); err != nil {
		return nil, err
	}
	cm, err := r.core.ConfigMaps(vm.Namespace).Get(ctx, ref.Name, metav1.GetOptions{})
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrUnknown, err)
	}
	definition, raw, err := decodeConfigMap(cm, vm.Namespace, ref)
	if err != nil {
		return nil, err
	}
	if definition.RuntimeContractVersion != vm.Spec.DSGABootstrap.RuntimeContractVersion {
		return nil, fmt.Errorf("%w: portable profile changed frozen Runtime", ErrUnknown)
	}
	last, err := store.Load(ctx)
	if err != nil {
		return nil, err
	}
	current := last.VirtualMachine()
	if current.UID != vm.UID || current.Generation != vm.Generation || !reflect.DeepEqual(current.Spec, vm.Spec) || current.DeletionTimestamp != nil {
		return nil, ErrUnknown
	}
	spec, err := jsonSpec(vm)
	if err != nil {
		return nil, err
	}
	if err = ctx.Err(); err != nil {
		return nil, err
	}
	out := &Snapshot{definition, ref, store.Binding(), vm.Spec.DSGABootstrap.ComputeInstanceID, vm.Generation, ContentSHA256(spec), cm.ResourceVersion, raw}
	if err = out.ValidateForOriginalVM(current); err != nil {
		return nil, err
	}
	return out, nil
}
