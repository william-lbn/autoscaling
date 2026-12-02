//go:build linux

package vmguard

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
	"github.com/neondatabase/autoscaling/pkg/dsga/migrationprofile"
	"reflect"
	"sort"
	"strings"
	"time"
)

type portableCPUThread struct {
	ThreadID int64                      `json:"thread-id"`
	Props    map[string]json.RawMessage `json:"props"`
	QOMPath  string                     `json:"qom-path"`
	Index    uint32                     `json:"cpu-index"`
	Target   string                     `json:"target"`
}
type portableCPUSlot struct {
	Index            uint32                     `json:"index"`
	Type             string                     `json:"type"`
	Topology         map[string]json.RawMessage `json:"topology"`
	Properties       map[string]json.RawMessage `json:"properties"`
	PropertiesSHA256 string                     `json:"properties_sha256"`
}

// 这是原QMP模型与已realize属性的读回。自动0保留原义，不推导实际TSC/CPUID，
// 不从模型/属性同值推导Node迁移资格或整个设备/网络/磁盘ABI。
type portableModelReadback struct {
	ProtocolVersion   uint32              `json:"protocol_version"`
	Scope             string              `json:"scope"`
	BirthSourceSHA256 string              `json:"birth_source_sha256"`
	ProfileSHA256     string              `json:"profile_sha256"`
	QEMUPID           int                 `json:"qemu_pid"`
	QEMUStartTicks    uint64              `json:"qemu_start_ticks"`
	VersionJSON       json.RawMessage     `json:"version_json"`
	KVMJSON           json.RawMessage     `json:"kvm_json"`
	MachineType       string              `json:"machine_type"`
	VMUUID            string              `json:"vm_uuid"`
	ModelJSON         json.RawMessage     `json:"model_json"`
	ModelSHA256       string              `json:"model_sha256"`
	CPUThreadsBefore  []portableCPUThread `json:"cpu_threads_before"`
	CPUThreadsAfter   []portableCPUThread `json:"cpu_threads_after"`
	CPUs              []portableCPUSlot   `json:"cpus"`
	Hardware          initialBootHardware `json:"hardware"`
}
type portableModelEvidence struct {
	record  portableModelReadback
	rawSHA  string
	file    [3]uint64
	birth   *portableBirthEvidence
	process *initialBootProcess
}

func decodePortableCPUThreads(raw []byte, maximum uint32) ([]portableCPUThread, error) {
	if maximum == 0 || maximum > 64 || control.ValidateJSON(raw, 65536, 2048) != nil {
		return nil, fmt.Errorf("complete bounded original CPU set required")
	}
	var entries []json.RawMessage
	if err := json.Unmarshal(raw, &entries); err != nil || len(entries) != int(maximum) {
		return nil, fmt.Errorf("original present CPU set is incomplete")
	}
	rows := make([]portableCPUThread, len(entries))
	for i, entry := range entries {
		if err := control.UnmarshalObjectBounded(entry, &rows[i], 4096, 32); err != nil {
			return nil, fmt.Errorf("incomplete original QMP CPU identity: %w", err)
		}
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].Index < rows[j].Index })
	paths := map[string]bool{}
	threads := map[int64]bool{}
	for i, v := range rows {
		if v.Index != uint32(i) || v.ThreadID <= 0 || threads[v.ThreadID] || v.Target != "x86_64" || !strings.HasPrefix(v.QOMPath, "/machine/") || len(v.QOMPath) > 256 || strings.Contains(v.QOMPath, "..") || paths[v.QOMPath] || len(v.Props) < 3 || len(v.Props) > 4 {
			return nil, fmt.Errorf("original CPU identity/topology differs")
		}
		for name, value := range v.Props {
			var number *uint32
			if name != "core-id" && name != "socket-id" && name != "thread-id" && name != "node-id" {
				return nil, fmt.Errorf("unknown CPU topology")
			}
			if json.Unmarshal(value, &number) != nil || number == nil || (name == "core-id" && *number != v.Index) || (name != "core-id" && *number != 0) {
				return nil, fmt.Errorf("original fixed SMP topology changed")
			}
		}
		for _, name := range []string{"core-id", "socket-id", "thread-id"} {
			if v.Props[name] == nil {
				return nil, fmt.Errorf("CPU topology missing")
			}
		}
		paths[v.QOMPath] = true
		threads[v.ThreadID] = true
	}
	return rows, nil
}
func readPortableModel(ctx context.Context, q *nativeQMP, p *initialBootProcess, source initialBootSource, m *portableBirthEvidence, hardware initialBootHardware) (portableModelReadback, error) {
	var out portableModelReadback
	if ctx == nil || q == nil || p == nil || m == nil || m.profile == nil || source.MigrationProfileProtocolVersion != 1 {
		return out, ErrUnknown
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	d := m.profile.Definition()
	c, err := q.connect(ctx)
	if err != nil {
		return out, err
	}
	defer c.close()
	if err = p.checkPeer(c, source); err != nil {
		return out, err
	}
	command := func(name string, args any) (json.RawMessage, error) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		return initialQMPCommand(ctx, q, c, name, args)
	}
	out = portableModelReadback{ProtocolVersion: 1, Scope: "original-portable-qemu-model-readback-v1", BirthSourceSHA256: m.rawSHA, ProfileSHA256: m.record.Profile.SHA256, QEMUPID: p.pid, QEMUStartTicks: p.start, Hardware: hardware}
	out, err = readPortableQMPModel(out, source, d, command)
	if err != nil {
		return out, err
	}
	if err = p.checkPeer(c, source); err != nil {
		return out, err
	}
	return out, nil
}

// The caller pins the original QMP peer across this complete read sequence.
func readPortableQMPModel(out portableModelReadback, source initialBootSource, d migrationprofile.Definition, command func(string, any) (json.RawMessage, error)) (portableModelReadback, error) {
	var err error
	out.VersionJSON, err = command("query-version", nil)
	if err != nil {
		return out, err
	}
	var version struct {
		QEMU struct {
			Major *uint32 `json:"major"`
			Minor *uint32 `json:"minor"`
			Micro *uint32 `json:"micro"`
		} `json:"qemu"`
		Package string `json:"package"`
	}
	if control.UnmarshalObjectBounded(out.VersionJSON, &version, 4096, 32) != nil || version.QEMU.Major == nil || version.QEMU.Minor == nil || version.QEMU.Micro == nil || [3]uint32{*version.QEMU.Major, *version.QEMU.Minor, *version.QEMU.Micro} != d.QEMU.Version {
		return out, fmt.Errorf("original portable QEMU version differs")
	}
	out.KVMJSON, err = command("query-kvm", nil)
	if err != nil {
		return out, err
	}
	var kvm struct {
		Enabled *bool `json:"enabled"`
		Present *bool `json:"present"`
	}
	if control.UnmarshalObjectBounded(out.KVMJSON, &kvm, 1024, 16) != nil || kvm.Enabled == nil || kvm.Present == nil || *kvm.Enabled != (d.QEMU.Accelerator == "kvm") || (*kvm.Enabled && !*kvm.Present) {
		return out, fmt.Errorf("original portable accelerator differs")
	}
	machine, err := command("qom-get", map[string]any{"path": "/machine", "property": "type"})
	if err != nil {
		return out, err
	}
	if json.Unmarshal(machine, &out.MachineType) != nil || out.MachineType != d.QEMU.MachineType+"-machine" {
		return out, fmt.Errorf("actual portable machine type differs")
	}
	uuidRaw, err := command("query-uuid", nil)
	if err != nil {
		return out, err
	}
	var uuid struct {
		UUID string `json:"UUID"`
	}
	expectedUUID, err := source.Identity.QEMUUUID()
	if err != nil || control.UnmarshalObjectBounded(uuidRaw, &uuid, 1024, 16) != nil || uuid.UUID != expectedUUID {
		return out, fmt.Errorf("original Guest VM UUID changed")
	}
	out.VMUUID = uuid.UUID
	out.ModelJSON, err = command("query-cpu-model-expansion", map[string]any{"type": "full", "model": map[string]any{"name": d.QEMU.CPUModel}})
	if err != nil {
		return out, err
	}
	out.ModelSHA256, err = migrationprofile.ExpandedCPUModelSHA256(d.QEMU.CPUModel, out.ModelJSON)
	if err != nil || out.ModelSHA256 != d.QEMU.ExpandedCPUModelSHA256 {
		return out, fmt.Errorf("original named CPU definition differs: %v", err)
	}
	var model struct {
		Model struct {
			Name  string                     `json:"name"`
			Props map[string]json.RawMessage `json:"props"`
		} `json:"model"`
	}
	if err = json.Unmarshal(out.ModelJSON, &model); err != nil {
		return out, err
	}
	names := make([]string, 0, len(model.Model.Props))
	for name := range model.Model.Props {
		names = append(names, name)
	}
	sort.Strings(names)
	before, err := command("query-cpus-fast", nil)
	if err != nil {
		return out, err
	}
	out.CPUThreadsBefore, err = decodePortableCPUThreads(before, source.SMPMaximum)
	if err != nil {
		return out, err
	}
	for _, cpu := range out.CPUThreadsBefore {
		rawType, err := command("qom-get", map[string]any{"path": cpu.QOMPath, "property": "type"})
		if err != nil {
			return out, err
		}
		var kind string
		if json.Unmarshal(rawType, &kind) != nil || control.ValidateID(kind, "original realized CPU type") != nil {
			return out, fmt.Errorf("original CPU type missing")
		}
		values := make(map[string]json.RawMessage, len(names))
		for _, name := range names {
			value, err := command("qom-get", map[string]any{"path": cpu.QOMPath, "property": name})
			if err != nil {
				return out, err
			}
			values[name] = bytes.Clone(value)
		}
		encoded, err := json.Marshal(map[string]any{"model": map[string]any{"name": kind, "props": values}})
		if err != nil {
			return out, err
		}
		hash, err := migrationprofile.ExpandedCPUModelSHA256(d.QEMU.CPUModel, encoded)
		if err != nil {
			return out, err
		}
		out.CPUs = append(out.CPUs, portableCPUSlot{cpu.Index, kind, cpu.Props, values, hash})
	}
	after, err := command("query-cpus-fast", nil)
	if err != nil {
		return out, err
	}
	out.CPUThreadsAfter, err = decodePortableCPUThreads(after, source.SMPMaximum)
	if err != nil || !reflect.DeepEqual(out.CPUThreadsBefore, out.CPUThreadsAfter) {
		return out, fmt.Errorf("original CPU threads changed across property reads: %v", err)
	}
	return out, nil
}

func capturePortableModelLocked(ctx context.Context, s *lockedState, l *linuxInitialLifecycle, source initialBootSource, p *initialBootProcess, hardware initialBootHardware) (*portableModelEvidence, error) {
	if source.MigrationProfileProtocolVersion == 0 {
		return nil, nil
	}
	if l == nil {
		return nil, ErrUnknown
	}
	l.mu.Lock()
	m := l.portableBirth
	l.mu.Unlock()
	if m == nil || m.recheckLocked(s, source) != nil {
		return nil, ErrUnknown
	}
	value, err := readPortableModel(ctx, l.q, p, source, m, hardware)
	if err != nil {
		return nil, err
	}
	if err = m.recheckLocked(s, source); err != nil {
		return nil, err
	}
	raw := initialBootCanonical(value)
	if err = portableWriteOnce(s, portableABIFile, raw); err != nil {
		return nil, err
	}
	id, err := portableFileIdentity(s, portableABIFile, raw)
	if err != nil {
		return nil, err
	}
	return &portableModelEvidence{value, initialBootSHA(raw), id, m, p}, nil
}
func (v *portableModelEvidence) recheckLocked(s *lockedState, source initialBootSource, p *initialBootProcess) error {
	if v == nil || v.birth == nil || v.process == nil || p != v.process || p.pid != v.record.QEMUPID || p.start != v.record.QEMUStartTicks || v.record.Scope != "original-portable-qemu-model-readback-v1" || v.record.ProtocolVersion != 1 || v.record.BirthSourceSHA256 != source.MigrationProfileSourceSHA256 || v.record.ProfileSHA256 != source.MigrationProfileSHA256 || len(v.record.CPUs) != int(source.SMPMaximum) {
		return ErrUnknown
	}
	if err := v.birth.recheckLocked(s, source); err != nil {
		return err
	}
	if err := p.alive(); err != nil {
		return err
	}
	raw := initialBootCanonical(v.record)
	if initialBootSHA(raw) != v.rawSHA {
		return ErrUnknown
	}
	id, err := portableFileIdentity(s, portableABIFile, raw)
	if err != nil || id != v.file {
		return fmt.Errorf("original realized-model WAL changed: %v", err)
	}
	return nil
}
