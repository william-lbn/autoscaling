package controllers

import (
	"context"
	"fmt"
	"slices"
	"strings"

	core "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	vmv1 "github.com/neondatabase/autoscaling/neonvm/apis/neonvm/v1"
)

// Called only for a deleting VM with neither journal marker. The creator binds
// the VM, initializes its journal, then creates the config Secret and access
// objects. Services need a released VM. Neither this path nor the owner may
// initialize a journal while deletion is in progress.
func (r *VMReconciler) inspectPreJournalCancellation(ctx context.Context, vm *vmv1.VirtualMachine) error {
	held, err := vm.DSGABootstrapHeld()
	if err != nil || !held || !vm.DSGAUndispatched() || vm.Spec.DSGABootstrap.Ready ||
		vm.Spec.DSGABootstrap.VMUID != "" || vm.Spec.DSGABootstrap.ConfigSecretUID != "" ||
		vm.UID == "" || vm.ResourceVersion == "" || vm.Namespace == "" || vm.Name == "" ||
		len(vm.Status.Conditions) != 0 || !slices.Contains(vm.Finalizers, virtualmachineFinalizer) {
		return fmt.Errorf("pre-journal VM is not an original undispatched bootstrap hold")
	}
	// Empty values also represent a previously persisted protocol field. A
	// replay, retirement record or unknown future internal marker needs its
	// own recovery protocol, never the pre-journal cancellation.
	for key := range vm.Annotations {
		if strings.HasPrefix(key, "internal.autoscaling.neon.tech/dsga-") {
			return fmt.Errorf("pre-journal VM retains an internal protocol marker")
		}
	}
	for _, f := range vm.Finalizers {
		if strings.HasPrefix(f, "autoscaling.neon.tech/dsga-") {
			return fmt.Errorf("pre-journal VM retains a protocol protection finalizer")
		}
	}
	// Read only the matching runtime config metadata. The project's separate
	// credential is expected to exist before VM creation and belongs to it.
	config := &metav1.PartialObjectMetadata{}
	config.SetGroupVersionKind(core.SchemeGroupVersion.WithKind("Secret"))
	err = r.APIReader.Get(ctx, client.ObjectKey{Namespace: vm.Namespace, Name: vm.Name + "-config"}, config)
	if err == nil {
		return fmt.Errorf("pre-journal VM still has a named runtime config")
	}
	if !apierrors.IsNotFound(err) {
		return err
	}
	for _, kind := range []string{"Pod", "ConfigMap"} {
		var token string
		for {
			items := &metav1.PartialObjectMetadataList{}
			items.SetGroupVersionKind(core.SchemeGroupVersion.WithKind(kind + "List"))
			if err := r.APIReader.List(ctx, items, client.InNamespace(vm.Namespace), client.Limit(64), client.Continue(token)); err != nil {
				return err
			}
			for _, obj := range items.Items {
				for _, owner := range obj.OwnerReferences {
					if owner.UID == vm.UID {
						return fmt.Errorf("pre-journal VM retains an owned %s", kind)
					}
				}
			}
			token = items.Continue
			if token == "" {
				break
			}
		}
	}
	return r.inspectAllNodesUnheld(ctx, vm)
}
