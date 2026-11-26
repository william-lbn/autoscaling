package resourceguard

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"math"
)

const (
	nativeBirthWireMagic      = "NDSGBR01"
	nativeBirthHeaderBytes    = 112
	nativeBirthRequestBytes   = 232
	nativeBirthRequestV2Bytes = 264
)

// 这是尚未接入生产出生链的内部传输组件。Expected 必须来自原 root Pending
// 及可信构建 ABI；收到一帧或 SO_PEERCRED 匹配都不证明 AS/maps/filter/入组。
// 本组件不迁移 cgroup、不落 Enrolled、不发送 ACK，也不授予 normal/VM 降限。
type nativeBirthExpected struct {
	Nonce             [32]byte
	SourceSHA         [32]byte
	ProfileSHA        [32]byte
	AddressSpaceBytes uint64
	MaxBuffers        uint32
	PageBytes         uint32
	ElementBytes      [4]uint64
	ProtocolVersion   uint32    `json:"protocol_version,omitempty"`
	ArrayProvider     string    `json:"array_provider,omitempty"`
	ArrayPageBytes    [4]uint64 `json:"array_page_bytes,omitempty"`
}

type nativeBirthRange struct {
	Base          uint64
	ReservedBytes uint64
	ElementBytes  uint64
}

type nativeBirthRequest struct {
	Original           nativeBirthExpected
	TotalReservedBytes uint64
	Ranges             [4]nativeBirthRange
}

func (e nativeBirthExpected) geometry() ([4]uint64, uint64, error) {
	var lengths [4]uint64
	if e.Nonce == [32]byte{} || e.SourceSHA == [32]byte{} || e.ProfileSHA == [32]byte{} ||
		e.AddressSpaceBytes == 0 || e.AddressSpaceBytes > math.MaxInt64 || e.AddressSpaceBytes%(64<<10) != 0 ||
		e.MaxBuffers == 0 || e.MaxBuffers > math.MaxInt32 || e.PageBytes != 4096 || e.providerGeometry() != nil {
		return lengths, 0, fmt.Errorf("original native birth source or geometry missing")
	}
	var total uint64
	for i, element := range e.ElementBytes {
		// 只支持当前普通页 PG17 ABI，不能用对端自报 element/页尺寸补齐来源。
		page := e.granule(i)
		if element == 0 || element > 1<<20 || uint64(e.MaxBuffers) > (math.MaxUint64-(page-1))/element {
			return lengths, 0, fmt.Errorf("invalid original native array ABI or multiplication")
		}
		length := (uint64(e.MaxBuffers)*element + page - 1) &^ (page - 1)
		if length > math.MaxUint64-total {
			return lengths, 0, fmt.Errorf("native array reservation overflow")
		}
		lengths[i] = length
		total += length
	}
	if total >= e.AddressSpaceBytes {
		return lengths, 0, fmt.Errorf("native array reservation leaves no non-array address space")
	}
	return lengths, total, nil
}

func nativeBirthHeader(raw []byte, kind uint32, expected nativeBirthExpected) error {
	magic := nativeBirthWireMagic
	if expected.wireVersion() == 2 {
		magic = "NDSGBR02"
	}
	if len(raw) < nativeBirthHeaderBytes || !bytes.Equal(raw[:8], []byte(magic)) ||
		binary.BigEndian.Uint32(raw[8:12]) != expected.wireVersion() || binary.BigEndian.Uint32(raw[12:16]) != kind ||
		!bytes.Equal(raw[16:48], expected.Nonce[:]) || !bytes.Equal(raw[48:80], expected.SourceSHA[:]) ||
		!bytes.Equal(raw[80:112], expected.ProfileSHA[:]) {
		return fmt.Errorf("native birth frame differs from original pending source")
	}
	return nil
}

// 精确长度/网络字节序，不接受扩展尾部、请求兼 ACK、另 nonce 或自报 ABI。
// 地址只接受本 profile 的低 47-bit、4KiB 对齐用户区。真正映射/完整 seccomp
// 核验须由原锁内独立内核读回完成，不能因为帧通过就从该数据扣除 R。
func decodeNativeBirthRequest(raw []byte, expected nativeBirthExpected) (nativeBirthRequest, error) {
	var result nativeBirthRequest
	lengths, total, err := expected.geometry()
	if err != nil {
		return result, err
	}
	if len(raw) != expected.wireBytes() {
		return result, fmt.Errorf("invalid native birth request length")
	}
	if err := nativeBirthHeader(raw, 1, expected); err != nil {
		return result, err
	}
	if binary.BigEndian.Uint64(raw[112:120]) != expected.AddressSpaceBytes ||
		binary.BigEndian.Uint32(raw[120:124]) != expected.MaxBuffers ||
		binary.BigEndian.Uint32(raw[124:128]) != expected.PageBytes ||
		binary.BigEndian.Uint64(raw[128:136]) != total {
		return result, fmt.Errorf("native birth frame changed original limits or reservation")
	}
	result.Original = expected
	result.TotalReservedBytes = total
	for i := range result.Ranges {
		offset := 136 + i*24
		r := nativeBirthRange{binary.BigEndian.Uint64(raw[offset : offset+8]), binary.BigEndian.Uint64(raw[offset+8 : offset+16]), binary.BigEndian.Uint64(raw[offset+16 : offset+24])}
		page := expected.granule(i)
		if expected.wireVersion() == 2 && binary.BigEndian.Uint64(raw[232+8*i:240+8*i]) != page {
			return nativeBirthRequest{}, fmt.Errorf("native birth changed original provider granule")
		}
		if r.Base < page || r.Base%page != 0 || r.ReservedBytes != lengths[i] || r.ElementBytes != expected.ElementBytes[i] ||
			r.Base >= 1<<47 || r.ReservedBytes > (1<<47)-r.Base {
			return nativeBirthRequest{}, fmt.Errorf("invalid native birth array mapping geometry")
		}
		for j := 0; j < i; j++ {
			old := result.Ranges[j]
			if r.Base < old.Base+old.ReservedBytes && old.Base < r.Base+r.ReservedBytes {
				return nativeBirthRequest{}, fmt.Errorf("overlapping native birth array reservations")
			}
		}
		result.Ranges[i] = r
	}
	return result, nil
}

// 只构造回显字节；调用者未来必须在原映射/filter/迁组核验和 Enrolled fsync
// 全部成功后才发送，不能将此纯格式函数当 Root 授权。当前没有生产发送者。
func encodeNativeBirthACK(expected nativeBirthExpected) ([nativeBirthHeaderBytes]byte, error) {
	var raw [nativeBirthHeaderBytes]byte
	if _, _, err := expected.geometry(); err != nil {
		return raw, err
	}
	magic := nativeBirthWireMagic
	if expected.wireVersion() == 2 {
		magic = "NDSGBR02"
	}
	copy(raw[:8], magic)
	binary.BigEndian.PutUint32(raw[8:12], expected.wireVersion())
	binary.BigEndian.PutUint32(raw[12:16], 2)
	copy(raw[16:48], expected.Nonce[:])
	copy(raw[48:80], expected.SourceSHA[:])
	copy(raw[80:112], expected.ProfileSHA[:])
	return raw, nil
}

// v2 用值数组避免可变指针改变已冻结来源；normal JSON 不新增零值字段。
func (e nativeBirthExpected) MarshalJSON() ([]byte, error) {
	type plain nativeBirthExpected
	var granules *[4]uint64
	if e.ArrayPageBytes != ([4]uint64{}) {
		value := e.ArrayPageBytes
		granules = &value
	}
	return json.Marshal(struct {
		plain
		Granules *[4]uint64 `json:"array_page_bytes,omitempty"`
	}{plain(e), granules})
}

func (e nativeBirthExpected) wireVersion() uint32 {
	if e.ProtocolVersion == 2 {
		return 2
	}
	return 1
}
func (e nativeBirthExpected) wireBytes() int {
	if e.wireVersion() == 2 {
		return nativeBirthRequestV2Bytes
	}
	return nativeBirthRequestBytes
}
func (e nativeBirthExpected) granule(i int) uint64 {
	if e.wireVersion() == 2 {
		return e.ArrayPageBytes[i]
	}
	return uint64(e.PageBytes)
}
func (e nativeBirthExpected) providerGeometry() error {
	if e.ProtocolVersion == 0 && e.ArrayProvider == "" && e.ArrayPageBytes == ([4]uint64{}) {
		return nil
	}
	if e.ProtocolVersion != 2 || e.ArrayProvider != "hugetlb" {
		return fmt.Errorf("invalid original native provider version")
	}
	for _, page := range e.ArrayPageBytes {
		if page < 2<<20 || page > 1<<30 || page&(page-1) != 0 || page != e.ArrayPageBytes[0] {
			return fmt.Errorf("invalid original native provider granule")
		}
	}
	return nil
}

// 唯一 typed->wire 规范化；恢复、filter audit 与收包复用相同 geometry 校验。
func encodeNativeBirthRequestValue(request nativeBirthRequest) ([]byte, error) {
	ack, err := encodeNativeBirthACK(request.Original)
	if err != nil {
		return nil, err
	}
	raw := make([]byte, request.Original.wireBytes())
	copy(raw, ack[:])
	binary.BigEndian.PutUint32(raw[12:16], 1)
	binary.BigEndian.PutUint64(raw[112:120], request.Original.AddressSpaceBytes)
	binary.BigEndian.PutUint32(raw[120:124], request.Original.MaxBuffers)
	binary.BigEndian.PutUint32(raw[124:128], request.Original.PageBytes)
	binary.BigEndian.PutUint64(raw[128:136], request.TotalReservedBytes)
	for i, r := range request.Ranges {
		o := 136 + 24*i
		binary.BigEndian.PutUint64(raw[o:o+8], r.Base)
		binary.BigEndian.PutUint64(raw[o+8:o+16], r.ReservedBytes)
		binary.BigEndian.PutUint64(raw[o+16:o+24], r.ElementBytes)
		if request.Original.wireVersion() == 2 {
			binary.BigEndian.PutUint64(raw[232+8*i:240+8*i], request.Original.granule(i))
		}
	}
	decoded, err := decodeNativeBirthRequest(raw, request.Original)
	if err != nil || decoded != request {
		return nil, fmt.Errorf("typed native request differs from original canonical wire: %v", err)
	}
	return raw, nil
}
