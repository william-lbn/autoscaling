# Collect an original first-init stop receipt

Run `dsga-node-stop-capture` on the original Linux node through the site's existing approved node-operator access. The command reads kubelet, containerd, CRI, the unified cgroup hierarchy, process cgroups, and the original Kubernetes objects. It takes three arguments.

```sh
dsga-node-stop-capture -contract node-contract.json -kubeconfig /path/to/read-only.kubeconfig -out stop.private.json
```

The contract contains `binding` from the original Host ledger, the reviewed per-domain `policy` matching the Scheduler's `stop_runtime`, and the original `target` and running `control` Pods. Each Pod is identified by namespace, name and UID. The control Pod must be distinct and running on the same Node. Supply the actual `kubeletPID` and a root-owned executable path and SHA256 for each of `crictl` and `ctr`. Source the approved binary identities from the site's installed RKE2 release. The operator's Kubernetes reader needs the two named Pods, original Node, original Host Lease and the kubelet's authenticated effective config. Execute in the original host PID, mount and cgroup namespaces.

An incomplete inventory, positive control mismatch, remaining target cgroup or runtime task leaves the allocation held. Process churn can make a scan incomplete. Repeat a fresh capture to a new path after the kernel inventory settles. Review the digest of the private receipt and the original UID before publishing it through the site's restricted source operator. The Scheduler rereads the immutable receipt, original journal and Host state before the original Pod's retirement can complete. The capture command only reads the cluster.
