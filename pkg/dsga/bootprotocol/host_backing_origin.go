package bootprotocol

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
	"io"
	"math"
)

const HostBackingOriginProtocolVersion uint32 = 1
const HostBackingOriginScope = "host-backing-origin-host-reference-v1"
const HostBackingOriginAckScope = "host-backing-origin-guest-reference-v1"
const HostBackingOriginCommitScope = "host-backing-origin-host-commit-v1"

// BackendID是QOM backend对象，RegionID是原QMP实际region标识，两者不能靠
// pc.ram常量互推。LogicalGuestBytes属于Guest；其余span/页型仅属于Host。
type HostBackingBackend struct {
	Role              string `json:"role"`
	BackendID         string `json:"backend_id"`
	RegionID          string `json:"region_id"`
	LogicalGuestBytes uint64 `json:"logical_guest_bytes"`
	PageSizeBytes     uint64 `json:"page_size_bytes"`
	FileSpanBytes     uint64 `json:"file_span_bytes"`
	OffsetBytes       uint64 `json:"offset_bytes"`
	MappingBytes      uint64 `json:"mapping_bytes"`
	Device            uint64 `json:"device"`
	Inode             uint64 `json:"inode"`
	Seals             uint32 `json:"seals"`
}
type HostBackingOriginBacking struct {
	ProtocolVersion     uint32               `json:"protocol_version"`
	Kind                string               `json:"kind"`
	HostSourceSHA256    string               `json:"host_source_sha256"`
	PolicySHA256        string               `json:"policy_sha256"`
	NodeClaimSHA256     string               `json:"node_claim_sha256"`
	BirthSHA256         string               `json:"birth_sha256"`
	KernelFactsSHA256   string               `json:"kernel_facts_sha256"`
	CgroupBindingSHA256 string               `json:"cgroup_binding_sha256"`
	Backends            []HostBackingBackend `json:"backends"`
}

func (b HostBackingOriginBacking) backends() (HostBackingBackend, HostBackingBackend, error) {
	var base, virtio HostBackingBackend
	fail := func() (HostBackingBackend, HostBackingBackend, error) {
		return base, virtio, fmt.Errorf("original Host backing evidence shape differs")
	}
	if b.ProtocolVersion != 1 || b.Kind != "hugetlb-fixed-max" || len(b.Backends) != 2 {
		return fail()
	}
	for _, h := range []string{b.HostSourceSHA256, b.PolicySHA256, b.NodeClaimSHA256, b.BirthSHA256, b.KernelFactsSHA256, b.CgroupBindingSHA256} {
		if !digest(h) {
			return fail()
		}
	}
	for _, v := range b.Backends {
		if control.ValidateID(v.BackendID, "original Host backend") != nil || control.ValidateID(v.RegionID, "original Host region") != nil || v.LogicalGuestBytes == 0 || v.LogicalGuestBytes > math.MaxInt64 || v.PageSizeBytes < 4096 || v.PageSizeBytes > math.MaxInt64 || v.PageSizeBytes&(v.PageSizeBytes-1) != 0 || v.FileSpanBytes == 0 || v.FileSpanBytes > math.MaxInt64 || v.FileSpanBytes%v.PageSizeBytes != 0 || v.OffsetBytes%v.PageSizeBytes != 0 || v.OffsetBytes >= v.FileSpanBytes || v.LogicalGuestBytes > v.FileSpanBytes-v.OffsetBytes || v.MappingBytes != v.FileSpanBytes-v.OffsetBytes || v.Device == 0 || v.Inode == 0 || v.Seals != 7 {
			return fail()
		}
		switch v.Role {
		case "base":
			if base.BackendID != "" {
				return fail()
			}
			base = v
		case "virtio":
			if virtio.BackendID != "" {
				return fail()
			}
			virtio = v
		default:
			return fail()
		}
	}
	if base.BackendID == "" || virtio.BackendID == "" || base.BackendID == virtio.BackendID || base.RegionID == virtio.RegionID || base.PageSizeBytes != virtio.PageSizeBytes || base.Device == virtio.Device && base.Inode == virtio.Inode {
		return fail()
	}
	return base, virtio, nil
}

// 1..5沿原初启链；9..11是独立Host backing来源，绝不编码成normal 6/7/8。
// 所有SHA/FD几何在这里只核形状，真正producer/Guest opaque来源仍须核原事实。
type HostBackingOriginHostReference struct {
	ProtocolVersion        uint32                    `json:"protocol_version"`
	Scope                  string                    `json:"scope"`
	GuestPhysicalProfileID string                    `json:"guest_physical_profile_id"`
	Prepared               InitialPrebootReceipt     `json:"prepared"`
	Movable                InitialMovableReceipt     `json:"movable"`
	Completion             InitialCompletion         `json:"completion"`
	Process                NormalMemoryQEMUReference `json:"process"`
	MaximumVCPUs           uint32                    `json:"maximum_vcpus"`
	HardwareSHA256         string                    `json:"hardware_sha256"`
	QMP                    NormalMemoryQMPInputs     `json:"qmp"`
	Backing                HostBackingOriginBacking  `json:"backing"`
}
type HostBackingGuestGeometry struct {
	BaseBytes      control.Uint64
	BackendBytes   control.Uint64
	MaximumBytes   control.Uint64
	DeviceAddress  control.Uint64
	RequestedBytes control.Uint64
	ActualBytes    control.Uint64
	QEMUVersion    [3]uint32
}

func (r HostBackingOriginHostReference) guestGeometry() (HostBackingGuestGeometry, error) {
	var none HostBackingGuestGeometry
	if r.ProtocolVersion != 1 || r.Scope != HostBackingOriginScope || r.GuestPhysicalProfileID != NormalMemoryOriginMetadataProfileID || r.Prepared.Challenge.KernelBuildSHA256 != NormalMemoryOriginMetadataKernelSHA256 || r.Prepared.Validate() != nil || r.Movable.Validate() != nil || r.Movable.Challenge.Preboot != r.Prepared || r.Completion.MatchReceipt(r.Movable) != nil || r.Process.PID <= 1 || r.Process.StartTicks == 0 || r.Process.ExecutableDevice == 0 || r.Process.ExecutableInode == 0 || !digest(r.Process.ExecutableSHA256) || !digest(r.Process.CommandSHA256) || control.ValidateIncarnation(r.Process.LaunchNonce) != nil || r.MaximumVCPUs == 0 || r.MaximumVCPUs > 64 || !digest(r.HardwareSHA256) {
		return none, fmt.Errorf("original Host backing reference binding differs")
	}
	base, virtio, err := r.Backing.backends()
	if err != nil {
		return none, err
	}
	c := r.Prepared.Challenge
	if base.LogicalGuestBytes != uint64(c.OriginalBase) || uint64(c.Maximum) <= base.LogicalGuestBytes || virtio.LogicalGuestBytes != uint64(c.Maximum)-base.LogicalGuestBytes || base.PageSizeBytes > uint64(c.Identity.BlockBytes) || uint64(c.Identity.BlockBytes)%base.PageSizeBytes != 0 {
		return none, fmt.Errorf("Guest logical maximum differs from independent Host backing")
	}
	g, err := decodeQEMUMemoryGeometry(c.Identity, c.OriginalBase, r.QMP, base.BackendID, virtio.BackendID)
	if err != nil || g.RequestedBytes != c.BusinessMinimum || g.ActualBytes != c.BusinessMinimum {
		return none, fmt.Errorf("original Host backing QMP logical geometry differs")
	}
	return HostBackingGuestGeometry{BaseBytes: g.BaseBytes, BackendBytes: g.BackendBytes, MaximumBytes: g.MaximumBytes, DeviceAddress: g.DeviceAddress, RequestedBytes: g.RequestedBytes, ActualBytes: g.ActualBytes, QEMUVersion: g.QEMUVersion}, nil
}
func (r HostBackingOriginHostReference) Validate() error { _, err := r.guestGeometry(); return err }

// 这是纯数据交叉核对，不包装NormalMemoryOriginHostReference，也不把Host
// normal上限/页池span写成Guest Mmax。Guest实际zone/kernel来源仍由原Root获取。
func DecodeHostBackingGuestGeometry(r HostBackingOriginHostReference) (HostBackingGuestGeometry, error) {
	return r.guestGeometry()
}
func (r HostBackingOriginHostReference) SHA256() (string, error) {
	if err := r.Validate(); err != nil {
		return "", err
	}
	raw, err := json.Marshal(r)
	if err != nil {
		return "", err
	}
	h := sha256.Sum256(raw)
	return hex.EncodeToString(h[:]), nil
}

// 新wire只存一次完整Movable（内含Prepared）；Completion复用该同一Challenge。
// Go API与SHA仍绑定完整初始事实，省去重复副本而不增帧长/压缩/未知字段。
type hostBackingOriginCompletionWire struct {
	ProtocolVersion      uint32 `json:"protocol_version"`
	Scope                string `json:"scope"`
	MovableReceiptSHA256 string `json:"movable_receipt_sha256"`
	HostStageSHA256      string `json:"host_stage_sha256"`
}
type hostBackingOriginReferenceWire struct {
	ProtocolVersion        uint32                          `json:"protocol_version"`
	Scope                  string                          `json:"scope"`
	GuestPhysicalProfileID string                          `json:"guest_physical_profile_id"`
	Movable                InitialMovableReceipt           `json:"movable"`
	Completion             hostBackingOriginCompletionWire `json:"completion"`
	Process                NormalMemoryQEMUReference       `json:"process"`
	MaximumVCPUs           uint32                          `json:"maximum_vcpus"`
	HardwareSHA256         string                          `json:"hardware_sha256"`
	QMP                    NormalMemoryQMPInputs           `json:"qmp"`
	Backing                HostBackingOriginBacking        `json:"backing"`
}

func (r HostBackingOriginHostReference) MarshalJSON() ([]byte, error) {
	if err := r.Validate(); err != nil {
		return nil, err
	}
	completion := hostBackingOriginCompletionWire{r.Completion.ProtocolVersion, r.Completion.Scope, r.Completion.MovableReceiptSHA256, r.Completion.HostStageSHA256}
	v := hostBackingOriginReferenceWire{r.ProtocolVersion, r.Scope, r.GuestPhysicalProfileID, r.Movable, completion, r.Process, r.MaximumVCPUs, r.HardwareSHA256, r.QMP, r.Backing}
	return json.Marshal(v)
}
func (r *HostBackingOriginHostReference) UnmarshalJSON(raw []byte) error {
	var v hostBackingOriginReferenceWire
	if err := control.UnmarshalObjectBounded(raw, &v, MaxFrameBytes, 4096); err != nil {
		return err
	}
	completion := InitialCompletion{ProtocolVersion: v.Completion.ProtocolVersion, Scope: v.Completion.Scope, Challenge: v.Movable.Challenge, MovableReceiptSHA256: v.Completion.MovableReceiptSHA256, HostStageSHA256: v.Completion.HostStageSHA256}
	out := HostBackingOriginHostReference{ProtocolVersion: v.ProtocolVersion, Scope: v.Scope, GuestPhysicalProfileID: v.GuestPhysicalProfileID, Prepared: v.Movable.Challenge.Preboot, Movable: v.Movable, Completion: completion, Process: v.Process, MaximumVCPUs: v.MaximumVCPUs, HardwareSHA256: v.HardwareSHA256, QMP: v.QMP, Backing: v.Backing}
	if err := out.Validate(); err != nil {
		return err
	}
	*r = out
	return nil
}

type HostBackingOriginGuestAck struct {
	ProtocolVersion     uint32 `json:"protocol_version"`
	Scope               string `json:"scope"`
	HostReferenceSHA256 string `json:"host_reference_sha256"`
	GuestSourceSHA256   string `json:"guest_source_sha256"`
	GuestBootID         string `json:"guest_boot_id"`
	RootInstanceNonce   string `json:"root_instance_nonce"`
}

func (a HostBackingOriginGuestAck) Validate() error {
	if a.ProtocolVersion != 1 || a.Scope != HostBackingOriginAckScope || !digest(a.HostReferenceSHA256) || !digest(a.GuestSourceSHA256) || !uuid(a.GuestBootID) || !digest(a.RootInstanceNonce) {
		return fmt.Errorf("Host backing Guest acknowledgement differs")
	}
	return nil
}
func (a HostBackingOriginGuestAck) MatchReference(r HostBackingOriginHostReference) error {
	h, err := r.SHA256()
	if err != nil {
		return err
	}
	if a.Validate() != nil || a.HostReferenceSHA256 != h || a.GuestBootID != r.Prepared.GuestBootID || a.RootInstanceNonce != r.Movable.RootInstanceNonce {
		return fmt.Errorf("Host backing Guest acknowledgement changed original reference")
	}
	return nil
}
func (a *HostBackingOriginGuestAck) UnmarshalJSON(raw []byte) error {
	type plain HostBackingOriginGuestAck
	var p plain
	if err := control.UnmarshalObjectBounded(raw, &p, MaxFrameBytes, 4096); err != nil {
		return err
	}
	v := HostBackingOriginGuestAck(p)
	if err := v.Validate(); err != nil {
		return err
	}
	*a = v
	return nil
}
func HostBackingOriginGuestAckSHA256(a HostBackingOriginGuestAck) (string, error) {
	if err := a.Validate(); err != nil {
		return "", err
	}
	raw, err := json.Marshal(a)
	if err != nil {
		return "", err
	}
	h := sha256.Sum256(raw)
	return hex.EncodeToString(h[:]), nil
}

type HostBackingOriginHostCommit struct {
	ProtocolVersion     uint32 `json:"protocol_version"`
	Scope               string `json:"scope"`
	OriginalNonce       string `json:"original_nonce"`
	HostStageSHA256     string `json:"host_stage_sha256"`
	HostReferenceSHA256 string `json:"host_reference_sha256"`
	GuestAckSHA256      string `json:"guest_ack_sha256"`
	GuestBootID         string `json:"guest_boot_id"`
	RootInstanceNonce   string `json:"root_instance_nonce"`
}

func (c HostBackingOriginHostCommit) Validate() error {
	if c.ProtocolVersion != 1 || c.Scope != HostBackingOriginCommitScope || !digest(c.OriginalNonce) || !digest(c.HostStageSHA256) || !digest(c.HostReferenceSHA256) || !digest(c.GuestAckSHA256) || !uuid(c.GuestBootID) || !digest(c.RootInstanceNonce) {
		return fmt.Errorf("Host backing Host commit differs")
	}
	return nil
}
func (c HostBackingOriginHostCommit) MatchReferenceAndAck(r HostBackingOriginHostReference, a HostBackingOriginGuestAck) error {
	if err := c.Validate(); err != nil {
		return err
	}
	if err := a.MatchReference(r); err != nil {
		return err
	}
	h, _ := r.SHA256()
	ah, _ := HostBackingOriginGuestAckSHA256(a)
	if c.OriginalNonce != r.Prepared.Challenge.Nonce || c.HostStageSHA256 != r.Completion.HostStageSHA256 || c.HostReferenceSHA256 != h || c.GuestAckSHA256 != ah || c.GuestBootID != a.GuestBootID || c.RootInstanceNonce != a.RootInstanceNonce {
		return fmt.Errorf("Host backing commit changed original prefix")
	}
	return nil
}
func NewHostBackingOriginHostCommit(r HostBackingOriginHostReference, a HostBackingOriginGuestAck) (HostBackingOriginHostCommit, error) {
	var none HostBackingOriginHostCommit
	if err := a.MatchReference(r); err != nil {
		return none, err
	}
	h, _ := r.SHA256()
	ah, _ := HostBackingOriginGuestAckSHA256(a)
	v := HostBackingOriginHostCommit{1, HostBackingOriginCommitScope, r.Prepared.Challenge.Nonce, r.Completion.HostStageSHA256, h, ah, a.GuestBootID, a.RootInstanceNonce}
	return v, v.MatchReferenceAndAck(r, a)
}
func (c *HostBackingOriginHostCommit) UnmarshalJSON(raw []byte) error {
	type plain HostBackingOriginHostCommit
	var p plain
	if err := control.UnmarshalObjectBounded(raw, &p, MaxFrameBytes, 4096); err != nil {
		return err
	}
	v := HostBackingOriginHostCommit(p)
	if err := v.Validate(); err != nil {
		return err
	}
	*c = v
	return nil
}
func WriteHostBackingOriginHostReference(w io.Writer, v HostBackingOriginHostReference) error {
	if err := v.Validate(); err != nil {
		return err
	}
	return writeFrame(w, 9, v)
}
func ReadHostBackingOriginHostReference(r io.Reader) (HostBackingOriginHostReference, error) {
	var v HostBackingOriginHostReference
	err := readFrame(r, 9, &v)
	return v, err
}
func WriteHostBackingOriginGuestAck(w io.Writer, v HostBackingOriginGuestAck) error {
	if err := v.Validate(); err != nil {
		return err
	}
	return writeFrame(w, 10, v)
}
func ReadHostBackingOriginGuestAck(r io.Reader) (HostBackingOriginGuestAck, error) {
	var v HostBackingOriginGuestAck
	err := readFrame(r, 10, &v)
	return v, err
}
func WriteHostBackingOriginHostCommit(w io.Writer, v HostBackingOriginHostCommit) error {
	if err := v.Validate(); err != nil {
		return err
	}
	return writeFrame(w, 11, v)
}
func ReadHostBackingOriginHostCommit(r io.Reader) (HostBackingOriginHostCommit, error) {
	var v HostBackingOriginHostCommit
	err := readFrame(r, 11, &v)
	return v, err
}
