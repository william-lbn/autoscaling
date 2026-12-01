package qualificationissuer

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	vmv1 "github.com/neondatabase/autoscaling/neonvm/apis/neonvm/v1"
	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
	"github.com/neondatabase/autoscaling/pkg/dsga/budget"
	"github.com/neondatabase/autoscaling/pkg/dsga/hostguard"
	"github.com/neondatabase/autoscaling/pkg/dsga/journal"
	"github.com/neondatabase/autoscaling/pkg/dsga/resourceguard"
	"github.com/neondatabase/autoscaling/pkg/dsga/vmguard"
	"io"
	core "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	coreclient "k8s.io/client-go/kubernetes/typed/core/v1"
	"net"
	"net/http"
	"net/url"
	"reflect"
	"strconv"
	"time"
)

const guestHugeReportScope = "original-guest-hugetlb-ordinary-host-report-v4"

type guestHugeHostSource struct {
	Reader              vmguard.GuestHugeHostObservation `json:"original_runner_observation"`
	NodePlacementSHA256 string                           `json:"original_node_placement_sha256"`
	HostPhysicalRelease string                           `json:"host_physical_release"`
}

func (h guestHugeHostSource) stableSHA() (string, error) {
	if h.Reader.Validate() != nil || !validSHA(h.NodePlacementSHA256) || h.HostPhysicalRelease != "unknown" {
		return "", ErrGuestHugeHostSourceRequired
	}
	// Nonces and monotonic sampling times are checked on each collection. THP
	// occupancy can vary without changing the proved ordinary backend class.
	h.Reader.Challenge = ""
	h.Reader.ObservedBootTimeNS = 0
	h.Reader.Backing.Base.TransparentHugeBytes = nil
	h.Reader.Backing.Virtio.TransparentHugeBytes = nil
	b, err := json.Marshal(h)
	if err != nil {
		return "", err
	}
	return SHA256(b), nil
}

func originalHugeRunnerPod(vm *vmv1.VirtualMachine, p *core.Pod, b vmguard.Birth) (string, error) {
	if p == nil || vm == nil || p.ResourceVersion == "" || vm.DeletionTimestamp != nil || p.DeletionTimestamp != nil || p.Name != vm.Status.PodName ||
		p.Namespace != vm.Namespace || string(p.UID) != b.Identity.RunnerPodUID || p.Status.Phase != core.PodRunning || p.Spec.NodeName != vm.Status.Node ||
		p.Status.PodIP != vm.Status.PodIP || net.ParseIP(p.Status.PodIP) == nil || vm.Spec.RunnerPort < 1 || vm.Spec.RunnerPort > 65535 || vm.Status.RestartCount != 0 {
		return "", ErrGuestHugeHostSourceRequired
	}
	owner := metav1.GetControllerOf(p)
	if owner == nil || owner.UID != vm.UID || owner.Name != vm.Name || owner.Kind != "VirtualMachine" || owner.APIVersion != vmv1.SchemeGroupVersion.String() {
		return "", ErrGuestHugeHostSourceRequired
	}
	id := ""
	for _, s := range p.Status.ContainerStatuses {
		if s.Name == "neonvm-runner" {
			if id != "" || s.State.Running == nil || s.RestartCount != 0 || s.ContainerID == "" {
				return "", ErrGuestHugeHostSourceRequired
			}
			id = s.ContainerID
		}
	}
	if id == "" {
		return "", ErrGuestHugeHostSourceRequired
	}
	return id, nil
}

func readGuestHugeHost(ctx context.Context, kube coreclient.CoreV1Interface, vm *vmv1.VirtualMachine, binding journal.Binding,
	birth vmguard.Birth, ref budget.ObjectRef, pub vmguard.Publication, owner journal.Owner, leaseUID string,
	a resourceguard.GuestQualificationArtifact, node *core.Node, ledger hostguard.Model) (*guestHugeHostSource, error) {
	if vm == nil || node == nil || vm.UID != binding.VMUID || string(node.UID) != birth.Identity.NodeUID || vm.Status.Node != node.Name || a.GuestHugeRoot == nil ||
		birth.InitialMode == nil || pub.Actual == nil || pub.State == nil || pub.State.Pending != nil || ledger.Binding.NodeUID != node.UID ||
		hostguard.InspectInitialVM(node, binding, vm.Status.PodName, birth.Identity.RunnerPodUID, pub.Actual.ActualBytes) != nil {
		return nil, ErrGuestHugeHostSourceRequired
	}
	row, err := ledger.Placement(birth.Identity.RunnerPodUID)
	if err != nil || row.HostMemory != nil && (row.HostMemory.Validate() != nil || row.HostMemory.Kind != hostguard.HostMemoryNormal || len(row.HostMemory.HugePools) != 0) {
		return nil, ErrGuestHugeHostSourceRequired
	}
	before, err := kube.Pods(vm.Namespace).Get(ctx, vm.Status.PodName, metav1.GetOptions{})
	if err != nil {
		return nil, err
	}
	container, err := originalHugeRunnerPod(vm, before, birth)
	if err != nil {
		return nil, err
	}
	var nonceRaw [16]byte
	if _, err = rand.Read(nonceRaw[:]); err != nil {
		return nil, err
	}
	nonce := hex.EncodeToString(nonceRaw[:])
	target := url.URL{Scheme: "http", Host: net.JoinHostPort(before.Status.PodIP, strconv.Itoa(int(vm.Spec.RunnerPort))), Path: "/guest_huge_host_source", RawQuery: url.Values{"observation_nonce": {nonce}}.Encode()}
	bounded, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	request, err := http.NewRequestWithContext(bounded, http.MethodGet, target.String(), nil)
	if err != nil {
		return nil, err
	}
	transport := &http.Transport{DisableKeepAlives: true}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	response, err := client.Do(request)
	if err != nil {
		return nil, errors.Join(ErrGuestHugeHostSourceRequired, err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, ErrGuestHugeHostSourceRequired
	}
	raw, err := io.ReadAll(io.LimitReader(response.Body, 16385))
	var actual vmguard.GuestHugeHostObservation
	if err != nil || len(raw) > 16384 || control.UnmarshalObjectBounded(raw, &actual, 16384, 1024) != nil || actual.Validate() != nil ||
		actual.Challenge != nonce || actual.Identity != birth.Identity || actual.BirthClaim != ref || actual.StateClaim != birth.StateClaim ||
		actual.Owner != owner || actual.OwnerLeaseUID != leaseUID || actual.RuntimeSHA256 != a.RuntimeDocumentSHA256 || actual.ResourceSHA256 != a.ResourceSourceSHA256 ||
		actual.ConfigSecretUID != a.ConfigSecretUID || actual.GuestBootID != a.Identity.GuestBootID || actual.OriginalHostReferenceSHA256 != a.GuestHugeRoot.OriginalHostReferenceSHA256 ||
		actual.OriginalQEMU.PID <= 1 || actual.Memory != *pub.Actual || actual.HostOrigin != ledger.Origin || actual.HostBinding != ledger.Binding ||
		actual.Backing.Base.SpanBytes != uint64(birth.InitialMode.OriginalBaseBytes) {
		return nil, ErrGuestHugeHostSourceRequired
	}
	after, err := kube.Pods(vm.Namespace).Get(ctx, vm.Status.PodName, metav1.GetOptions{})
	if err != nil {
		return nil, err
	}
	now, err := originalHugeRunnerPod(vm, after, birth)
	if err != nil || now != container || !reflect.DeepEqual(before.Spec, after.Spec) {
		return nil, ErrGuestHugeHostSourceRequired
	}
	rowRaw, err := json.Marshal(row)
	if err != nil {
		return nil, err
	}
	return &guestHugeHostSource{Reader: actual, NodePlacementSHA256: SHA256(rowRaw), HostPhysicalRelease: "unknown"}, nil
}

// Limits are deliberately fetched from the original qualification again at
// publication, including for externally supplied, root-protected bundles.
func guestHugeQualifiedLimits(a resourceguard.GuestQualificationArtifact, raw []byte, targets []budget.QualifiedTarget) error {
	dimensions := make([]resourceguard.Limits, len(targets))
	for i, t := range targets {
		dimensions[i] = t.Limits
	}
	if err := a.ValidateGuestHugeQualificationTargets(raw, dimensions); err != nil {
		return err
	}
	return guestHugeTransitionPeaks(targets)
}

func guestHugeTransitionPeaks(targets []budget.QualifiedTarget) error {
	for i, first := range targets {
		for _, last := range targets[i+1:] {
			peak := first.Limits
			if len(peak.HugePools) != len(last.Limits.HugePools) || last.VMMemoryBytes <= first.VMMemoryBytes {
				return fmt.Errorf("inconsistent original HugeTLB transition geometry")
			}
			peak.HugePools = append([]resourceguard.HugePool(nil), peak.HugePools...)
			peak.MemoryMaxBytes = max(peak.MemoryMaxBytes, last.Limits.MemoryMaxBytes)
			for i := range peak.HugePools {
				if peak.HugePools[i].PageSizeKB != last.Limits.HugePools[i].PageSizeKB {
					return fmt.Errorf("HugeTLB transition hstate differs")
				}
				peak.HugePools[i].Pages = max(peak.HugePools[i].Pages, last.Limits.HugePools[i].Pages)
			}
			n, err := peak.TotalUpperBytes()
			if err != nil || n > uint64(last.GuestUsableMemoryBytes) {
				return fmt.Errorf("independent normal and hstate transition peak exceeds larger VM usable floor")
			}
		}
	}
	return nil
}
