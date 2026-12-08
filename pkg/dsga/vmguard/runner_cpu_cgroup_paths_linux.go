//go:build linux

package vmguard

import (
	"encoding/hex"
	"fmt"
	"strings"
)

// OriginalRunnerCPUHostLeaves derives the bounded systemd and cgroupfs leaf
// paths for the verified Runner Pod and container under a host cgroup mount.
func OriginalRunnerCPUHostLeaves(uid, container, qos string) ([]string, error) {
	if len(uid) != 36 || uid[8] != '-' || uid[13] != '-' || uid[18] != '-' || uid[23] != '-' {
		return nil, fmt.Errorf("original CPU Pod UID is not canonical")
	}
	compact := strings.ReplaceAll(uid, "-", "")
	decoded, err := hex.DecodeString(compact)
	if err != nil || len(decoded) != 16 || compact != strings.ToLower(compact) {
		return nil, fmt.Errorf("original CPU Pod UID is invalid")
	}
	const prefix = "containerd://"
	if !strings.HasPrefix(container, prefix) {
		return nil, fmt.Errorf("CPU HostPath profile supports original containerd only")
	}
	cid := strings.TrimPrefix(container, prefix)
	decoded, err = hex.DecodeString(cid)
	if err != nil || len(decoded) != 32 || cid != strings.ToLower(cid) {
		return nil, fmt.Errorf("original CPU container ID is invalid")
	}
	var qosPath string
	switch qos {
	case "Guaranteed":
	case "Burstable":
		qosPath = "burstable"
	case "BestEffort":
		qosPath = "besteffort"
	default:
		return nil, fmt.Errorf("original CPU Pod QoS unavailable")
	}
	systemdUID := strings.ReplaceAll(uid, "-", "_")
	if qosPath == "" {
		return []string{
			"/kubepods.slice/kubepods-pod" + systemdUID + ".slice/cri-containerd-" + cid + ".scope",
			"/kubepods/pod" + uid + "/" + cid,
		}, nil
	}
	return []string{
		"/kubepods.slice/kubepods-" + qosPath + ".slice/kubepods-" + qosPath + "-pod" + systemdUID + ".slice/cri-containerd-" + cid + ".scope",
		"/kubepods/" + qosPath + "/pod" + uid + "/" + cid,
	}, nil
}
