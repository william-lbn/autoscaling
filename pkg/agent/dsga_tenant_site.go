package agent

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"time"

	vmv1 "github.com/neondatabase/autoscaling/neonvm/apis/neonvm/v1"
	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
	core "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/validation"
	typedcore "k8s.io/client-go/kubernetes/typed/core/v1"
)

// DSGATenantSite comes only from trusted Agent configuration. A tenant
// cannot choose trust roots, a destination for the projected Agent token,
// or the signing key through a VM, its labels, or its mailbox.
type DSGATenantSite struct {
	NamespaceUID              types.UID `json:"namespaceUID"`
	GatewayService            string    `json:"gatewayService"`
	ManagementCAFile          string    `json:"managementCAFile"`
	PrewarmOwnerPublicKey     string    `json:"prewarmOwnerPublicKey"`
	RuntimeSelectionNamespace string    `json:"runtimeSelectionNamespace"`
}

var errTenantSite = errors.New("original DSGA tenant site identity unavailable")

func (c *DSGAConfig) validateTenantSites() error {
	if len(c.TenantSites) == 0 {
		if c.LegacySiteNamespace != "" {
			return errTenantSite
		}
		return nil
	}
	if c.LegacySiteNamespace != "" && len(validation.IsDNS1123Label(c.LegacySiteNamespace)) != 0 {
		return errTenantSite
	}
	signers := map[string]bool{c.PrewarmOwnerPublicKey: true}
	selections := map[string]bool{c.RuntimeSelectionNamespace: true}
	for namespace, site := range c.TenantSites {
		if namespace == c.LegacySiteNamespace || len(validation.IsDNS1123Label(namespace)) != 0 ||
			site.NamespaceUID == "" ||
			len(validation.IsDNS1035Label(site.GatewayService)) != 0 || !filepath.IsAbs(site.ManagementCAFile) ||
			!strings.HasPrefix(site.RuntimeSelectionNamespace, "neon-control-") || site.RuntimeSelectionNamespace == namespace ||
			len(validation.IsDNS1123Label(site.RuntimeSelectionNamespace)) != 0 || c.ResourceReadSocketPath == "" ||
			signers[site.PrewarmOwnerPublicKey] || selections[site.RuntimeSelectionNamespace] {
			return errTenantSite
		}
		if _, err := decodePrewarmOwnerPublicKey(site.PrewarmOwnerPublicKey); err != nil {
			return errTenantSite
		}
		signers[site.PrewarmOwnerPublicKey] = true
		selections[site.RuntimeSelectionNamespace] = true
	}
	return nil
}

func (c *DSGAConfig) configForRunner(ctx context.Context, client typedcore.CoreV1Interface, vm *vmv1.VirtualMachine, pod *core.Pod) (*DSGAConfig, error) {
	if vm == nil || pod == nil || pod.Namespace == "" || vm.Namespace != pod.Namespace || vm.UID == "" || pod.DeletionTimestamp != nil {
		return nil, errTenantSite
	}
	if pod.Namespace == c.LegacySiteNamespace {
		return c, nil
	}
	site, ok := c.TenantSites[pod.Namespace]
	account := vm.Spec.ServiceAccountName
	base := vm.Name + "-runner"
	inc, valid := strings.CutPrefix(vm.Annotations[control.ModeAnnotation], "1:")
	if !ok || !valid || inc == "" || pod.Spec.ServiceAccountName != account || (account != base && account != base+"-"+inc) {
		return nil, errTenantSite
	}
	read, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	ns, err := client.Namespaces().Get(read, pod.Namespace, metav1.GetOptions{})
	if err != nil || ns == nil || ns.Name != pod.Namespace || ns.UID != site.NamespaceUID || ns.DeletionTimestamp != nil {
		return nil, errTenantSite
	}
	sa, err := client.ServiceAccounts(pod.Namespace).Get(read, account, metav1.GetOptions{})
	if err != nil || sa == nil || sa.Name != account || sa.Namespace != pod.Namespace || sa.UID == "" || sa.DeletionTimestamp != nil {
		return nil, errTenantSite
	}
	owner := metav1.GetControllerOf(sa)
	if owner == nil || owner.APIVersion != vmv1.SchemeGroupVersion.String() || owner.Kind != "VirtualMachine" || owner.Name != vm.Name || owner.UID != vm.UID {
		return nil, errTenantSite
	}
	selected := *c
	selected.GatewayURL = "https://" + site.GatewayService + "." + pod.Namespace + ".svc:8444"
	selected.ManagementCAFile = site.ManagementCAFile
	selected.PrewarmOwnerPublicKey = site.PrewarmOwnerPublicKey
	selected.RuntimeSelectionNamespace = site.RuntimeSelectionNamespace
	return &selected, nil
}
