//go:build linux

package resourceguard

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"strings"

	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
	"golang.org/x/sys/unix"
)

const compactKernelRoleIntentName = "initial-compact-kernel-roles.intent.json"
const compactKernelRoleCompleteName = "initial-compact-kernel-roles.complete.json"

type compactKernelRoleIntent struct {
	ProtocolVersion uint32                          `json:"protocol_version"`
	RuntimeSHA256   string                          `json:"runtime_sha256"`
	Identity        Identity                        `json:"identity"`
	Namespaces      [4]control.Uint64               `json:"namespaces"`
	Allocator       NormalV1KernelAllocatorControls `json:"allocator"`
}

func compactKernelRoleTargets(raw []byte, source SourceConfig) (NormalV1KernelAllocatorControls, error) {
	var zero NormalV1KernelAllocatorControls
	assets, err := RenderRuntimePolicyAssets(raw)
	if err != nil {
		return zero, err
	}
	plan, err := compactKernelTemplate(assets["dsga-kernel-bootstrap.json"], assets["dsga-physical-kernel.json"], raw, source)
	if err != nil {
		return zero, err
	}
	return plan.Controls, nil
}

func prepareCompactKernelRoles(ctx context.Context, state *lockedState, source SourceConfig, raw []byte,
	id Identity, recoverOriginal bool) error {
	allocator, err := compactKernelRoleTargets(raw, source)
	if err != nil {
		return err
	}
	ns, err := kernelBootstrapNamespaces()
	if err != nil {
		return err
	}
	release, err := kernelText("/proc/sys/kernel/osrelease")
	if err != nil {
		return err
	}
	notes, err := physicalKernelNotes()
	ref := CompactKernelForPolicy(source.CompactBoot)
	if err != nil || release != ref.KernelRelease || physicalDigest(notes) != ref.KernelNotesSHA256 {
		return fmt.Errorf("compact role preparation requires exact live metadata guard kernel")
	}
	intent, err := json.Marshal(compactKernelRoleIntent{1, physicalDigest(raw), id, ns, allocator})
	if err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := persistCompactPhysicalStage(state, compactKernelRoleIntentName, intent, recoverOriginal); err != nil {
		return err
	}
	if !recoverOriginal {
		for _, v := range compactRoleKernelWrites(allocator) {
			if err := ctx.Err(); err != nil {
				return err
			}
			if err := writeNumber(v.path, v.value); err != nil {
				return fmt.Errorf("%w: original compact kernel control %s: %v", ErrUnknown, v.path, err)
			}
		}
	}
	if err := verifyCompactKernelRoleControls(allocator); err != nil {
		return err
	}
	done, err := json.Marshal(struct {
		ProtocolVersion uint32 `json:"protocol_version"`
		IntentSHA256    string `json:"intent_sha256"`
	}{1, physicalDigest(intent)})
	if err != nil {
		return err
	}
	return persistCompactPhysicalStage(state, compactKernelRoleCompleteName, done, recoverOriginal)
}

type compactKernelControl struct {
	path  string
	value uint64
}

func compactRoleKernelWrites(p NormalV1KernelAllocatorControls) []compactKernelControl {
	return []compactKernelControl{
		{"/proc/sys/user/max_user_namespaces", 0},
		{"/proc/sys/kernel/modules_disabled", 1},
		{"/proc/sys/vm/watermark_boost_factor", uint64(p.WatermarkBoostFactor)},
		{"/proc/sys/vm/percpu_pagelist_high_fraction", uint64(p.PerCPUPagelistHighFraction)},
		{"/proc/sys/vm/watermark_scale_factor", uint64(p.WatermarkScaleFactor)},
		{"/proc/sys/vm/min_free_kbytes", uint64(p.MinFreeKBytes)},
	}
}

func verifyCompactKernelRoleControls(p NormalV1KernelAllocatorControls) error {
	for _, v := range compactRoleKernelWrites(p) {
		n, err := readNumber(v.path, false)
		if err != nil || n != v.value {
			return fmt.Errorf("%w: original Compact role control differs: %s", ErrUnknown, v.path)
		}
	}
	modules, err := kernelText("/proc/modules")
	if err != nil || modules != "" {
		return fmt.Errorf("%w: original Compact modules are not closed", ErrUnknown)
	}
	lsm, err := kernelText("/sys/kernel/security/lsm")
	if err != nil || !strings.Contains(","+lsm+",", ",landlock,") {
		return fmt.Errorf("%w: original Compact Landlock source differs", ErrUnknown)
	}
	abi, _, errno := unix.Syscall(unix.SYS_LANDLOCK_CREATE_RULESET, 0, 0, unix.LANDLOCK_CREATE_RULESET_VERSION)
	if errno != 0 || abi != 6 {
		return fmt.Errorf("%w: original Compact Landlock ABI differs", ErrUnknown)
	}
	return nil
}

func checkOriginalCompactKernelRoles(state *lockedState, source SourceConfig, raw []byte, id Identity) error {
	controls, err := compactKernelRoleTargets(raw, source)
	if err != nil {
		return err
	}
	return checkCompactKernelTargets(state, raw, id, controls)
}

func checkCompactKernelTargets(state *lockedState, raw []byte, id Identity, controls NormalV1KernelAllocatorControls) error {
	ns, err := kernelBootstrapNamespaces()
	if err != nil {
		return err
	}
	expected, err := json.Marshal(compactKernelRoleIntent{1, physicalDigest(raw), id, ns, controls})
	if err != nil {
		return err
	}
	intent, found, err := state.readPhysicalFile(compactKernelRoleIntentName)
	if err != nil || !found || !bytes.Equal(intent, expected) {
		return fmt.Errorf("%w: original Compact kernel role intent changed", ErrUnknown)
	}
	complete, found, err := state.readPhysicalFile(compactKernelRoleCompleteName)
	var proof struct {
		ProtocolVersion uint32 `json:"protocol_version"`
		IntentSHA256    string `json:"intent_sha256"`
	}
	if err != nil || !found || control.UnmarshalObject(complete, &proof) != nil ||
		proof.ProtocolVersion != 1 || proof.IntentSHA256 != physicalDigest(expected) {
		return fmt.Errorf("%w: original Compact kernel role completion changed", ErrUnknown)
	}
	return verifyCompactKernelRoleControls(controls)
}
