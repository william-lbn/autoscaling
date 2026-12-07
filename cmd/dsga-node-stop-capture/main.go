// dsga-node-stop-capture reads the original Node and its Kubernetes objects.
// It writes one private receipt. Installing policy or publishing an immutable
// receipt requires a separately authorized operator.
package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"time"

	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
	"github.com/neondatabase/autoscaling/pkg/dsga/hostguard"
	core "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/tools/clientcmd"
)

//go:embed probe.py
var observer string

var nodeReadCode = regexp.MustCompile(`^(kubelet_identity|cri_peer|cli_identity|runtime_inventory|kernel_inventory|capture):(cri_version_not_bound|source_disappeared|source_access_denied|source_timeout|source_contract_failed)$`)

const retryableNodeReadCode = "kernel_inventory:source_disappeared"

func nativeReadFailure(err error) string {
	var failure *exec.ExitError
	if errors.As(err, &failure) && len(failure.Stderr) <= 80 {
		code := string(bytes.TrimSpace(failure.Stderr))
		if nodeReadCode.MatchString(code) {
			return code
		}
	}
	return "capture:source_unavailable"
}

type tool struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
}
type namedPod struct {
	Namespace string `json:"namespace"`
	Name      string `json:"name"`
	UID       string `json:"uid"`
}
type contract struct {
	Binding    hostguard.Binding               `json:"binding"`
	Policy     hostguard.NodeStopRuntimePolicy `json:"policy"`
	Target     namedPod                        `json:"target"`
	Control    namedPod                        `json:"control"`
	KubeletPID uint32                          `json:"kubeletPID"`
	Crictl     tool                            `json:"crictl"`
	Ctr        tool                            `json:"ctr"`
}
type observed struct {
	node      *core.Node
	pod       *core.Pod
	control   *core.Pod
	placement hostguard.Placement
	origin    string
	facts     hostguard.OrdinaryStopPodFacts
	endpoint  string
}

func decode(data []byte, dst any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	if dec.Decode(new(any)) != io.EOF {
		return errors.New("unexpected trailing input")
	}
	return nil
}

func snapshot(ctx context.Context, k kubernetes.Interface, c contract) (observed, error) {
	var s observed
	store, err := hostguard.NewStoreWithStopRuntime(k.CoreV1(), k.CoordinationV1(), c.Binding, "read-only-node-stop-capture", &c.Policy)
	if err != nil {
		return s, err
	}
	n, err := store.Load(ctx)
	if err != nil {
		return s, err
	}
	s.node = n.Node()
	model := n.State()
	lease, err := k.CoordinationV1().Leases(c.Binding.Namespace).Get(ctx, c.Binding.LeaseName, metav1.GetOptions{})
	if err != nil {
		return s, err
	}
	o := metav1.GetControllerOf(lease)
	if lease.UID != c.Binding.LeaseUID || lease.DeletionTimestamp != nil || o == nil || o.APIVersion != "v1" || o.Kind != "Node" || o.Name != c.Binding.NodeName || o.UID != c.Binding.NodeUID || s.node.DeletionTimestamp != nil {
		return s, errors.New("original Node/Lease ownership changed")
	}
	s.placement, err = model.Placement(c.Target.UID)
	if err != nil {
		return s, err
	}
	s.origin = model.Origin
	s.pod, err = k.CoreV1().Pods(c.Target.Namespace).Get(ctx, c.Target.Name, metav1.GetOptions{})
	if err != nil {
		return s, err
	}
	if string(s.pod.UID) != c.Target.UID || s.pod.Spec.NodeName != c.Binding.NodeName || !hostguard.FirstInitStartError(s.pod, s.placement) {
		return s, errors.New("original Pod no longer has the first-init terminal state")
	}
	s.control, err = k.CoreV1().Pods(c.Control.Namespace).Get(ctx, c.Control.Name, metav1.GetOptions{})
	if err != nil {
		return s, err
	}
	if string(s.control.UID) != c.Control.UID || s.control.UID == s.pod.UID || s.control.Spec.NodeName != s.pod.Spec.NodeName || s.control.DeletionTimestamp != nil || s.control.Status.Phase != core.PodRunning {
		return s, errors.New("original live reference Pod unavailable")
	}
	spec, err := hostguard.OrdinaryPodSpecSHA(s.pod)
	if err != nil {
		return s, err
	}
	status, err := hostguard.OrdinaryPodStatusSHA(s.pod)
	if err != nil {
		return s, err
	}
	s.facts = hostguard.OrdinaryStopPodFacts{Namespace: s.pod.Namespace, Name: s.pod.Name, UID: string(s.pod.UID), NodeName: s.pod.Spec.NodeName, Phase: s.pod.Status.Phase, SpecSHA256: spec, StatusSHA256: status}
	raw, err := k.CoreV1().RESTClient().Get().Resource("nodes").Name(c.Binding.NodeName).SubResource("proxy").Suffix("configz").Do(ctx).Raw()
	if err != nil {
		return s, fmt.Errorf("effective kubelet config unavailable: %w", err)
	}
	var cfg struct {
		Kubelet struct {
			Endpoint string `json:"containerRuntimeEndpoint"`
		} `json:"kubeletconfig"`
	}
	if err = json.Unmarshal(raw, &cfg); err != nil {
		return s, err
	}
	s.endpoint = cfg.Kubelet.Endpoint
	if s.endpoint != c.Policy.CRIEndpoint {
		return s, errors.New("effective kubelet CRI endpoint differs from approved policy")
	}
	ni := s.node.Status.NodeInfo
	if ni.BootID == "" || ni.KubeletVersion != c.Policy.NodeKubeletVersion || ni.ContainerRuntimeVersion != "containerd://"+c.Policy.RuntimeVersion {
		return s, errors.New("registered Node boot or runtime differs from approved policy")
	}
	return s, nil
}

func readNode(ctx context.Context, c contract, first observed) ([]byte, error) {
	req := map[string]any{"policy": c.Policy, "kubeletPID": c.KubeletPID, "crictl": c.Crictl, "ctr": c.Ctr, "targetPodUID": c.Target.UID, "livePodUID": c.Control.UID, "bootID": first.node.Status.NodeInfo.BootID, "effectiveEndpoint": first.endpoint}
	data, err := json.Marshal(req)
	if err != nil {
		return nil, err
	}
	const maxAttempts = 3
	var raw []byte
	for attempt := 1; attempt <= maxAttempts; attempt++ {
		cmd := exec.CommandContext(ctx, "/usr/bin/python3", "-I", "-B", "-c", observer)
		cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C", "LANG=C"}
		cmd.Stdin = bytes.NewReader(data)
		raw, err = cmd.Output()
		if err == nil {
			break
		}
		code := nativeReadFailure(err)
		if code != retryableNodeReadCode || attempt == maxAttempts || ctx.Err() != nil {
			return nil, fmt.Errorf("native node capture incomplete (attempt %d, %s): %w", attempt, code, err)
		}
	}
	if len(raw) > 1<<20 {
		return nil, errors.New("native capture exceeds its bound")
	}
	return raw, nil
}

func appendAPIFields(data map[string]json.RawMessage, api map[string]any) error {
	if data == nil {
		return errors.New("native capture requires an object")
	}
	for name, value := range api {
		if _, found := data[name]; found {
			return fmt.Errorf("native capture supplied API field %s", name)
		}
		raw, err := json.Marshal(value)
		if err != nil {
			return err
		}
		data[name] = raw
	}
	return nil
}

func completeNativeProbe(raw []byte, a, b *core.Node) (hostguard.OrdinaryStopProbe, error) {
	var probe hostguard.OrdinaryStopProbe
	if err := control.ValidateJSON(raw, 1<<20, 65536); err != nil {
		return probe, err
	}
	var native, runtime map[string]json.RawMessage
	if err := decode(raw, &native); err != nil {
		return probe, err
	}
	if err := decode(native["runtime_identity"], &runtime); err != nil {
		return probe, fmt.Errorf("missing or invalid native runtime identity: %w", err)
	}
	fact := func(n *core.Node) hostguard.OrdinaryStopNodeFacts {
		return hostguard.OrdinaryStopNodeFacts{Name: n.Name, UID: string(n.UID), BootID: n.Status.NodeInfo.BootID}
	}
	if err := appendAPIFields(native, map[string]any{"node_name": a.Name, "node_uid": string(a.UID),
		"api_node_before": fact(a), "api_node_after": fact(b)}); err != nil {
		return probe, err
	}
	if err := appendAPIFields(runtime, map[string]any{"node_kubelet_before": a.Status.NodeInfo.KubeletVersion,
		"node_kubelet_after": b.Status.NodeInfo.KubeletVersion, "node_runtime_before": a.Status.NodeInfo.ContainerRuntimeVersion,
		"node_runtime_after": b.Status.NodeInfo.ContainerRuntimeVersion}); err != nil {
		return probe, err
	}
	packed, err := json.Marshal(runtime)
	if err != nil {
		return probe, err
	}
	native["runtime_identity"] = packed
	packed, err = json.Marshal(native)
	if err != nil {
		return probe, err
	}
	if err := decode(packed, &probe); err != nil {
		return probe, err
	}
	return probe, nil
}

func join(c contract, a, b observed, raw []byte) (hostguard.OrdinaryStopSource, error) {
	var source hostguard.OrdinaryStopSource
	if a.facts != b.facts || a.placement != b.placement || a.origin != b.origin || a.endpoint != b.endpoint || a.node.UID != b.node.UID || a.control.UID != b.control.UID || a.node.Status.NodeInfo.BootID != b.node.Status.NodeInfo.BootID {
		return source, errors.New("node, runtime or original Pod changed during capture")
	}
	p, err := completeNativeProbe(raw, a.node, b.node)
	if err != nil {
		return source, err
	}
	if p.RuntimeIdentity == nil || p.RuntimeIdentity.Policy != c.Policy {
		return source, errors.New("native runtime identity differs from approved policy")
	}
	canonical := "containerd://" + p.Live.ContainerID
	for _, live := range []*core.Pod{a.control, b.control} {
		if !slices.ContainsFunc(live.Status.ContainerStatuses, func(s core.ContainerStatus) bool { return s.ContainerID == canonical && s.State.Running != nil }) {
			return source, errors.New("running positive control disagrees with CRI")
		}
	}
	names := []string{}
	for _, init := range a.pod.Spec.InitContainers {
		names = append(names, "init/"+init.Name)
	}
	for _, app := range a.pod.Spec.Containers {
		names = append(names, "app/"+app.Name)
	}
	source = hostguard.OrdinaryStopSource{ProtocolVersion: 2, Scope: hostguard.ManagedPreBirthStopScope, Binding: c.Binding, Origin: a.origin, Placement: a.placement, Before: a.facts, After: b.facts, ContainerNames: names, Probe: p}
	if err := source.Validate(); err != nil {
		return source, err
	}
	id := a.pod.Status.InitContainerStatuses[0].ContainerID
	if slices.Contains(p.RuntimeIdentity.TaskIDs, id[len("containerd://"):]) {
		return source, errors.New("first init task remains on the original node")
	}
	for _, ctr := range p.Runtime.Containers {
		if ctr.PodUID == c.Target.UID && "containerd://"+ctr.ID != id {
			return source, errors.New("additional target container contradicts first init failure")
		}
	}
	return source, nil
}

func persist(path string, v any) (string, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return "", err
	}
	if len(raw) > 950000 {
		return "", errors.New("complete capture exceeds immutable ConfigMap size")
	}
	file, err := os.CreateTemp(filepath.Dir(path), ".node-stop-")
	if err != nil {
		return "", err
	}
	defer os.Remove(file.Name())
	defer file.Close()
	if _, err = file.Write(raw); err != nil {
		return "", err
	}
	if err = file.Sync(); err != nil {
		return "", err
	}
	if err = file.Close(); err != nil {
		return "", err
	}
	if err = os.Link(file.Name(), path); err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

func run() error {
	conf := flag.String("contract", "", "operator-approved runtime, tools and original Node/Pod identity")
	kubeconfig := flag.String("kubeconfig", "", "original site kubeconfig with read-only access")
	out := flag.String("out", "", "new private receipt file")
	flag.Parse()
	if *conf == "" || *kubeconfig == "" || *out == "" || flag.NArg() != 0 {
		return errors.New("contract, kubeconfig and output are required")
	}
	raw, err := os.ReadFile(*conf)
	if err != nil {
		return err
	}
	var c contract
	if err = decode(raw, &c); err != nil {
		return err
	}
	config, err := clientcmd.BuildConfigFromFlags("", *kubeconfig)
	if err != nil {
		return err
	}
	config.Timeout = 20 * time.Second
	k, err := kubernetes.NewForConfig(config)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	before, err := snapshot(ctx, k, c)
	if err != nil {
		return err
	}
	probe, err := readNode(ctx, c, before)
	if err != nil {
		return err
	}
	after, err := snapshot(ctx, k, c)
	if err != nil {
		return err
	}
	source, err := join(c, before, after, probe)
	if err != nil {
		return err
	}
	sha, err := persist(*out, source)
	if err == nil {
		fmt.Println(sha)
	}
	return err
}
func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
