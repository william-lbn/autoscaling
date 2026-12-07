package controllers

import (
	"context"
	"encoding/json"
	"errors"
	"testing"

	"github.com/stretchr/testify/require"
	core "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	vmv1 "github.com/neondatabase/autoscaling/neonvm/apis/neonvm/v1"
	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
	"github.com/neondatabase/autoscaling/pkg/dsga/hostguard"
	"github.com/neondatabase/autoscaling/pkg/dsga/journal"
)

func TestPreJournalOriginalVMFinalizer(t *testing.T) {
	for _, cause := range []string{"held-before-bind", "unrelated-owners", "foreign-config", "owned-config",
		"owned-pod", "owned-source", "node-placement", "damaged-node", "list-denied", "config-read-denied",
		"mode-only", "journal-only", "empty-mode", "empty-journal", "damaged-journal", "empty-retirement",
		"replay", "protocol-finalizer", "released", "bound-vm", "bound-config", "dispatch", "restart", "status-history"} {
		t.Run(cause, func(t *testing.T) {
			p, prior, node, sources := controllerRetirementFixture(t)
			vm := prior.DeepCopy()
			// Same persisted lifecycle as a held create rejected before binding
			// when an older CRD pruned runtimeContractVersion.
			vm.Status = vmv1.VirtualMachineStatus{}
			b := vm.Spec.DSGABootstrap
			b.RuntimeContractVersion, b.Ready, b.VMUID, b.ConfigSecretUID = 0, false, "", ""
			vm.Annotations = map[string]string{"autoscaling.neon.tech/bounds": "fixture"}
			vm.Spec.ExtraNetwork = &vmv1.ExtraNetwork{}
			credential := &core.Secret{ObjectMeta: metav1.ObjectMeta{Name: vm.Name + "-credentials", Namespace: vm.Namespace, UID: "original-project-credential"}}
			objects := []client.Object{vm, node, credential}
			ref := metav1.OwnerReference{APIVersion: vmv1.SchemeGroupVersion.String(), Kind: "VirtualMachine", Name: vm.Name, UID: vm.UID}
			obj := metav1.ObjectMeta{Name: "owned", Namespace: vm.Namespace, UID: "object-uid", OwnerReferences: []metav1.OwnerReference{ref}}
			switch cause {
			case "unrelated-owners":
				obj.OwnerReferences[0].UID = "other-vm"
				objects = append(objects, &core.ConfigMap{ObjectMeta: obj}, &core.Pod{ObjectMeta: obj})
			case "foreign-config", "owned-config":
				obj.Name = vm.Name + "-config"
				if cause == "foreign-config" {
					obj.OwnerReferences = nil
				}
				objects = append(objects, &core.Secret{ObjectMeta: obj})
			case "owned-pod":
				objects = append(objects, &core.Pod{ObjectMeta: obj})
			case "owned-source":
				objects = append(objects, sources[0])
			case "node-placement":
				var closed hostguard.Retirement
				var m hostguard.Model
				require.NoError(t, json.Unmarshal([]byte(prior.Annotations[hostguard.VMRetirementAnnotation]), &closed))
				require.NoError(t, json.Unmarshal([]byte(node.Annotations[hostguard.LedgerAnnotation]), &m))
				*m.Placements = append(*m.Placements, closed.Placement)
				raw, err := json.Marshal(m)
				require.NoError(t, err)
				node.Annotations[hostguard.LedgerAnnotation] = string(raw)
			case "damaged-node":
				delete(node.Annotations, hostguard.LedgerAnnotation)
			case "mode-only", "empty-mode", "damaged-journal":
				vm.Annotations[control.ModeAnnotation] = "1:" + b.Incarnation
				if cause == "empty-mode" {
					vm.Annotations[control.ModeAnnotation] = ""
				}
				if cause == "damaged-journal" {
					vm.Annotations[control.JournalAnnotation] = "invalid"
				}
			case "journal-only", "empty-journal":
				vm.Annotations[control.JournalAnnotation] = ""
				if cause == "journal-only" {
					vm.Annotations[control.JournalAnnotation] = "invalid"
				}
			case "empty-retirement":
				vm.Annotations[hostguard.VMRetirementAnnotation] = ""
			case "replay":
				vm.Annotations[journal.VMReplayAnnotation] = "{}"
			case "protocol-finalizer":
				vm.Finalizers = append(vm.Finalizers, hostguard.ProtectionFinalizer)
			case "released":
				b.Ready, b.VMUID, b.ConfigSecretUID = true, string(vm.UID), "original-config"
			case "bound-vm":
				b.VMUID = string(vm.UID)
			case "bound-config":
				b.ConfigSecretUID = "original-config"
			case "dispatch":
				vm.Status.PodName = "original-runner"
			case "restart":
				vm.Status.RestartCount = 1
			case "status-history":
				vm.Status.Conditions = []metav1.Condition{{Type: "Available", Status: metav1.ConditionTrue}}
			}
			c := fake.NewClientBuilder().WithScheme(p.r.Scheme).WithObjects(objects...).WithInterceptorFuncs(interceptor.Funcs{
				Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
					if cause == "config-read-denied" && key.Name == vm.Name+"-config" {
						return errors.New("fixture config metadata unavailable")
					}
					return c.Get(ctx, key, obj, opts...)
				},
				List: func(ctx context.Context, c client.WithWatch, list client.ObjectList, opts ...client.ListOption) error {
					if cause == "list-denied" {
						return errors.New("fixture list denied")
					}
					return c.List(ctx, list, opts...)
				},
			}).Build()
			p.r.Client, p.r.APIReader = c, c
			ctx := context.Background()
			key := client.ObjectKeyFromObject(vm)
			_, err := p.r.Reconcile(ctx, reconcile.Request{NamespacedName: key})
			var current vmv1.VirtualMachine
			if cause == "held-before-bind" || cause == "unrelated-owners" {
				require.NoError(t, err)
				require.True(t, apierrors.IsNotFound(c.Get(ctx, key, &current)))
				// A lost finalizer update response can reconcile the original now-absent object.
				_, err = p.r.Reconcile(ctx, reconcile.Request{NamespacedName: key})
				require.NoError(t, err)
			} else {
				require.Error(t, err)
				require.NoError(t, c.Get(ctx, key, &current))
				require.Contains(t, current.Finalizers, virtualmachineFinalizer)
				if cause == "owned-source" {
					require.NoError(t, c.Get(ctx, client.ObjectKeyFromObject(sources[0]), new(core.ConfigMap)))
				}
				if cause == "owned-pod" {
					require.NoError(t, c.Get(ctx, client.ObjectKey{Name: obj.Name, Namespace: obj.Namespace}, new(core.Pod)))
				}
			}
			var kept core.Secret
			require.NoError(t, c.Get(ctx, client.ObjectKeyFromObject(credential), &kept))
			require.Equal(t, credential.UID, kept.UID)
		})
	}
}
