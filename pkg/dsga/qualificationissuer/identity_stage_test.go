package qualificationissuer

import (
	"context"
	"reflect"
	"testing"

	vmv1 "github.com/neondatabase/autoscaling/neonvm/apis/neonvm/v1"
	vmfake "github.com/neondatabase/autoscaling/neonvm/client/clientset/versioned/fake"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func TestCollectorReportsReplacedVMWithoutDisclosingIdentity(t *testing.T) {
	cfg := collectorConfigUnit(t)
	replacement := &vmv1.VirtualMachine{ObjectMeta: metav1.ObjectMeta{
		Name: cfg.Binding.Name, Namespace: cfg.Binding.Namespace, UID: "replacement",
	}}
	client := vmfake.NewSimpleClientset(replacement)
	collector := Collector{config: cfg, vm: client}
	result, err := collector.Collect(context.Background())
	if err == nil || CollectionStage(err) != "gather_vm_identity" || !reflect.DeepEqual(result, Collection{}) {
		t.Fatalf("unexpected replacement result, stage %q", CollectionStage(err))
	}
	if len(client.Actions()) != 1 {
		t.Fatal("continued reading after VM identity mismatch")
	}
}
