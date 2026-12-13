//go:build linux

package resourceguard

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"reflect"

	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
	"github.com/neondatabase/autoscaling/pkg/dsga/bootprotocol"
)

const compactRoleIntentName = "initial-compact-roles.intent.json"
const compactRoleCompleteName = "initial-compact-roles.complete.json"

type compactRoleIntent struct {
	ProtocolVersion uint32                      `json:"protocol_version"`
	PhysicalSHA256  string                      `json:"physical_sha256"`
	RuntimeSHA256   string                      `json:"runtime_sha256"`
	Policy          NormalSplitTopologyPolicy   `json:"policy"`
	Original        NormalSplitTopologySnapshot `json:"original"`
}

type compactRoleComplete struct {
	ProtocolVersion uint32                      `json:"protocol_version"`
	IntentSHA256    string                      `json:"intent_sha256"`
	Observed        NormalSplitTopologySnapshot `json:"observed"`
}

func compactInitialRolePolicy(runtime []byte, limits Limits) (NormalSplitTopologyPolicy, error) {
	var p NormalSplitTopologyPolicy
	var original RuntimeDocument
	if json.Unmarshal(runtime, &original) != nil {
		return p, fmt.Errorf("compact original role runtime is malformed")
	}
	source, err := original.Source()
	if err != nil || source.CompactBoot == nil || !reflect.DeepEqual(source.Limits, limits) {
		return p, fmt.Errorf("compact original role limits differ from frozen runtime")
	}
	assets, err := RenderRuntimePolicyAssets(runtime)
	if err != nil {
		return p, err
	}
	p, err = runtimeSplitTopologyPolicy(assets["dsga-normal-split.json"], runtime, original, source)
	if err != nil {
		return NormalSplitTopologyPolicy{}, err
	}
	leaves, err := normalInflightSum(uint64(p.PrivateMemoryMaxBytes), uint64(p.InitialArraysMemoryMaxBytes))
	if err != nil || leaves > uint64(limits.MemoryMaxBytes) {
		return NormalSplitTopologyPolicy{}, fmt.Errorf("compact original role leaf budgets exceed Normal")
	}
	return p, nil
}

// prepareCompactRoleCgroups uses only the original distinct private/arrays
// cgroup helpers. The Compact journals never alias dynamic memory or role WAL.
func prepareCompactRoleCgroups(ctx context.Context, state *lockedState, k normalSplitKernel, runtime []byte, limits Limits,
	guest CompactGuestStartup, receipt bootprotocol.CompactGuestPhysicalReceipt, recoverOriginal bool) error {
	policy, err := compactInitialRolePolicy(runtime, limits)
	if err != nil {
		return err
	}
	guest.PrivateMemoryBytes, guest.ArraysMemoryBytes = uint64(policy.PrivateMemoryMaxBytes), uint64(policy.InitialArraysMemoryMaxBytes)
	if _, _, err := compactGuardBudget(limits, guest); err != nil {
		return err
	}
	if recoverOriginal {
		if _, err := readOriginalCompactRoleCgroups(state, k, runtime, guest.Identity, receipt.PhysicalSHA256, limits); err != nil {
			return err
		}
		for _, name := range []string{compactRoleIntentName, compactRoleCompleteName} {
			if err := state.syncPhysicalFile(name); err != nil {
				return err
			}
		}
		return nil
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	original, err := k.normalSplitRead()
	if err != nil {
		return err
	}
	if splitBasic(original) != nil || normalSplitLockedDirectory(state, original) != nil || splitEmpty(original) != nil ||
		original.Identity != guest.Identity || original.Parent.Controllers != "" || original.Private != nil || original.Arrays != nil {
		return fmt.Errorf("compact topology requires empty original Guard groups before creation")
	}
	intent := compactRoleIntent{ProtocolVersion: 1, PhysicalSHA256: receipt.PhysicalSHA256,
		RuntimeSHA256: physicalDigest(runtime), Policy: policy, Original: original}
	raw, err := json.Marshal(intent)
	if err != nil {
		return err
	}
	for _, name := range []string{compactRoleIntentName, compactRoleCompleteName, compactRoleIdentityName("private"), compactRoleIdentityName("arrays")} {
		if _, exists, err := state.readPhysicalFile(name); err != nil || exists {
			return fmt.Errorf("%w: original compact role records already exist", ErrUnknown)
		}
	}
	if err := state.createPhysicalFile(compactRoleIntentName, raw); err != nil {
		return err
	}
	if err := k.normalSplitEnable(); err != nil {
		return err
	}
	intentSHA := physicalDigest(raw)
	for _, leaf := range []struct {
		name string
		max  control.Uint64
		pids control.Uint64
	}{
		{"private", policy.PrivateMemoryMaxBytes, policy.PrivatePidsMaxTasks},
		{"arrays", policy.InitialArraysMemoryMaxBytes, 1},
	} {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := k.normalSplitCreate(leaf.name); err != nil {
			return err
		}
		current, err := k.normalSplitRead()
		if err != nil {
			return fmt.Errorf("%w: read original Compact role %s after creation: %w", ErrUnknown, leaf.name, err)
		}
		if err := splitStable(original, current); err != nil {
			return fmt.Errorf("%w: verify original Compact role %s parent identity: %w", ErrUnknown, leaf.name, err)
		}
		if err := splitEmpty(current); err != nil {
			return fmt.Errorf("%w: verify empty Compact role %s (parent memory.current=%d, swap.current=%d): %w",
				ErrUnknown, leaf.name, current.Parent.MemoryCurrentBytes, current.Parent.SwapCurrentBytes, err)
		}
		node := compactRoleNode(current, leaf.name)
		if node == nil || !node.RootControlled || node.Device != current.Parent.Device || node.Inode == 0 || node.Controllers != "" {
			return fmt.Errorf("%w: compact original role leaf identity unavailable", ErrUnknown)
		}
		binding, err := json.Marshal(normalSplitLeafIdentity{ProtocolVersion: 1, IntentSHA256: intentSHA,
			Name: leaf.name, Device: node.Device, Inode: node.Inode})
		if err != nil {
			return err
		}
		if err := state.createPhysicalFile(compactRoleIdentityName(leaf.name), binding); err != nil {
			return err
		}
		if err := k.normalSplitSet(leaf.name, leaf.max, leaf.pids); err != nil {
			return err
		}
	}
	final, err := k.normalSplitRead()
	if err != nil || splitStable(original, final) != nil || splitEmpty(final) != nil ||
		splitPlaced(policy, final) != nil || final.Arrays.MemoryMaxBytes != policy.InitialArraysMemoryMaxBytes {
		return fmt.Errorf("%w: compact original role topology is unconfirmed", ErrUnknown)
	}
	if err := checkCompactRoleIdentities(state, final, intentSHA); err != nil {
		return err
	}
	done, err := json.Marshal(compactRoleComplete{ProtocolVersion: 1, IntentSHA256: intentSHA, Observed: final})
	if err != nil {
		return err
	}
	return state.createPhysicalFile(compactRoleCompleteName, done)
}

func readOriginalCompactRoleCgroups(state *lockedState, k normalSplitKernel, runtime []byte, identity Identity,
	physicalSHA string, limits Limits) (NormalSplitTopologySnapshot, error) {
	var zero NormalSplitTopologySnapshot
	policy, err := compactInitialRolePolicy(runtime, limits)
	if err != nil {
		return zero, err
	}
	return readCompactRoleCgroupsWithPolicy(state, k, runtime, identity, physicalSHA, policy)
}

func readCompactRoleCgroupsWithPolicy(state *lockedState, k normalSplitKernel, runtime []byte, identity Identity, physicalSHA string, policy NormalSplitTopologyPolicy) (NormalSplitTopologySnapshot, error) {
	var zero NormalSplitTopologySnapshot
	raw, exists, err := state.readPhysicalFile(compactRoleIntentName)
	var recorded struct {
		ProtocolVersion uint32                      `json:"protocol_version"`
		PhysicalSHA256  string                      `json:"physical_sha256"`
		RuntimeSHA256   string                      `json:"runtime_sha256"`
		Policy          json.RawMessage             `json:"policy"`
		Original        NormalSplitTopologySnapshot `json:"original"`
	}
	if err != nil || !exists || control.UnmarshalObject(raw, &recorded) != nil {
		return zero, fmt.Errorf("%w: original compact role intent is unconfirmed", ErrUnknown)
	}
	expectedPolicy, err := json.Marshal(policy)
	if err != nil || !bytes.Equal(recorded.Policy, expectedPolicy) ||
		recorded.ProtocolVersion != 1 || recorded.PhysicalSHA256 != physicalSHA || recorded.RuntimeSHA256 != physicalDigest(runtime) ||
		recorded.Original.Identity != identity || splitBasic(recorded.Original) != nil ||
		splitEmpty(recorded.Original) != nil || recorded.Original.Private != nil || recorded.Original.Arrays != nil {
		return zero, fmt.Errorf("%w: original compact role intent is unconfirmed", ErrUnknown)
	}
	intent := compactRoleIntent{
		ProtocolVersion: recorded.ProtocolVersion,
		PhysicalSHA256:  recorded.PhysicalSHA256,
		RuntimeSHA256:   recorded.RuntimeSHA256,
		Policy:          policy,
		Original:        recorded.Original,
	}
	canonical, err := json.Marshal(intent)
	if err != nil || !bytes.Equal(canonical, raw) || normalSplitLockedDirectory(state, intent.Original) != nil {
		return zero, fmt.Errorf("%w: original compact role intent changed", ErrUnknown)
	}
	done, exists, err := state.readPhysicalFile(compactRoleCompleteName)
	var complete compactRoleComplete
	if err != nil || !exists || control.UnmarshalObject(done, &complete) != nil || complete.ProtocolVersion != 1 ||
		complete.IntentSHA256 != physicalDigest(raw) || splitStable(intent.Original, complete.Observed) != nil ||
		splitPlaced(policy, complete.Observed) != nil || splitEmpty(complete.Observed) != nil ||
		complete.Observed.Arrays.MemoryMaxBytes != policy.InitialArraysMemoryMaxBytes {
		return zero, fmt.Errorf("%w: original compact role completion is unconfirmed", ErrUnknown)
	}
	canonical, err = json.Marshal(complete)
	if err != nil || !bytes.Equal(canonical, done) {
		return zero, fmt.Errorf("%w: compact role completion changed", ErrUnknown)
	}
	current, err := k.normalSplitRead()
	if err != nil || splitStable(complete.Observed, current) != nil || splitPlaced(policy, current) != nil ||
		current.Arrays.MemoryMaxBytes != policy.InitialArraysMemoryMaxBytes ||
		!splitSameNode(*complete.Observed.Private, *current.Private) || !splitSameNode(*complete.Observed.Arrays, *current.Arrays) {
		return zero, fmt.Errorf("%w: original compact role topology changed", ErrUnknown)
	}
	if err := checkCompactRoleIdentities(state, current, complete.IntentSHA256); err != nil {
		return zero, err
	}
	return current, nil
}

func readCompactArraySplitLayout(state *lockedState, k normalSplitKernel, source SourceConfig,
	runtime []byte, id Identity) (NormalSplitTopologySnapshot, error) {
	policy, err := compactInitialRolePolicy(runtime, source.Limits)
	if err != nil {
		return NormalSplitTopologySnapshot{}, err
	}
	return readCompactArraySplitWithPolicy(state, k, source, runtime, id, policy)
}

func readCompactArraySplitWithPolicy(state *lockedState, k normalSplitKernel, source SourceConfig, runtime []byte, id Identity, policy NormalSplitTopologyPolicy) (NormalSplitTopologySnapshot, error) {
	var zero NormalSplitTopologySnapshot
	if id.VMUID != source.Config.VMUID || id.ComputeInstanceID != source.Config.ComputeInstanceID {
		return zero, fmt.Errorf("compact array split current VM differs")
	}
	receipt, _, err := readCommittedCompactPhysicalWitness(state, runtime, id, CompactKernelForPolicy(source.CompactBoot).KernelNotesSHA256)
	if err != nil {
		return zero, err
	}
	if err := compactGuestPhysicalChallenge(source, runtime, receipt.Challenge); err != nil {
		return zero, err
	}
	return readCompactRoleCgroupsWithPolicy(state, k, runtime, id, receipt.PhysicalSHA256, policy)
}

func compactRoleNode(snapshot NormalSplitTopologySnapshot, name string) *normalSplitNode {
	if name == "private" {
		return snapshot.Private
	}
	return snapshot.Arrays
}

func compactRoleIdentityName(name string) string {
	return "initial-compact-roles." + name + ".identity.json"
}

func checkCompactRoleIdentities(state *lockedState, snapshot NormalSplitTopologySnapshot, intentSHA string) error {
	for _, name := range []string{"private", "arrays"} {
		raw, exists, err := state.readPhysicalFile(compactRoleIdentityName(name))
		var saved normalSplitLeafIdentity
		node := compactRoleNode(snapshot, name)
		if err != nil || !exists || control.UnmarshalObject(raw, &saved) != nil || saved.ProtocolVersion != 1 ||
			saved.IntentSHA256 != intentSHA || saved.Name != name || node == nil || saved.Device != node.Device || saved.Inode != node.Inode {
			return fmt.Errorf("%w: original compact role inode changed", ErrUnknown)
		}
	}
	return nil
}
