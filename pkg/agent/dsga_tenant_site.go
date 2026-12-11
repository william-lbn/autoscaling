package agent

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"time"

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
	RunnerServiceAccount      string    `json:"runnerServiceAccount"`
	RunnerServiceAccountUID   types.UID `json:"runnerServiceAccountUID"`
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
			len(validation.IsDNS1123Subdomain(site.RunnerServiceAccount)) != 0 || site.RunnerServiceAccountUID == "" ||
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

func (c *DSGAConfig) configForRunner(ctx context.Context, client typedcore.CoreV1Interface, pod *core.Pod) (*DSGAConfig, error) {
	if pod == nil || pod.Namespace == "" || pod.DeletionTimestamp != nil {
		return nil, errTenantSite
	}
	if pod.Namespace == c.LegacySiteNamespace {
		return c, nil
	}
	site, ok := c.TenantSites[pod.Namespace]
	if !ok || pod.Spec.ServiceAccountName != site.RunnerServiceAccount {
		return nil, errTenantSite
	}
	read, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	sa, err := client.ServiceAccounts(pod.Namespace).Get(read, site.RunnerServiceAccount, metav1.GetOptions{})
	if err != nil || sa == nil || sa.Name != site.RunnerServiceAccount || sa.Namespace != pod.Namespace ||
		sa.UID != site.RunnerServiceAccountUID || sa.DeletionTimestamp != nil {
		return nil, errTenantSite
	}
	selected := *c
	selected.GatewayURL = "https://" + site.GatewayService + "." + pod.Namespace + ".svc:8444"
	selected.ManagementCAFile = site.ManagementCAFile
	selected.PrewarmOwnerPublicKey = site.PrewarmOwnerPublicKey
	selected.RuntimeSelectionNamespace = site.RuntimeSelectionNamespace
	return &selected, nil
}
