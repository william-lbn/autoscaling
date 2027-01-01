package bootprotocol

import (
	"fmt"
	"io"

	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
	"github.com/neondatabase/autoscaling/pkg/api/runnercpu"
)

// CPU writes have their own private port. The single-use bootstrap stream,
// unauthenticated HTTP daemon and main memory ledger are never write paths.
const CPUTopologyPort = "tech.neon.dsga.cpu.0"
const cpuRequestFrame uint16 = 0x4301
const cpuReplyFrame uint16 = 0x4302

type CPUTopology struct {
	Command      runnercpu.Command `json:"command"`
	SourceSHA256 string            `json:"source_sha256"`
	Minimum      uint32            `json:"min_millicores"`
	Maximum      uint32            `json:"max_millicores"`
	Target       uint32            `json:"target_millicores"`
}

func (v CPUTopology) Online() uint32 { return (v.Target + 999) / 1000 }

func (v CPUTopology) Validate() error {
	if v.Command.Validate() != nil || !digest(v.SourceSHA256) || v.Minimum < 10 || v.Minimum > v.Target || v.Target > v.Maximum || v.Maximum > runnercpu.MaximumVCPUs*1000 {
		return fmt.Errorf("invalid managed CPU target")
	}
	return nil
}

func (v CPUTopology) Matches(id RunnerIdentity, compute, digest string) bool {
	c := v.Command.Identity
	return id.Validate() == nil && v.Validate() == nil && v.SourceSHA256 == digest && c.ComputeInstanceID == compute &&
		c.VMUID == id.VMUID && c.Incarnation == id.Incarnation && c.RunnerPodUID == id.RunnerPodUID && c.RunnerBootID == id.RunnerBootID && c.NodeUID == id.NodeUID
}

type CPURequest struct {
	Topology CPUTopology `json:"topology"`
	Nonce    string      `json:"nonce"`
}

type CPUReply struct {
	Request CPURequest `json:"request"`
	Online  uint32     `json:"online"`
}

func (v *CPURequest) UnmarshalJSON(data []byte) error {
	type wire CPURequest
	return control.UnmarshalObject(data, (*wire)(v))
}

func (v *CPUReply) UnmarshalJSON(data []byte) error {
	type wire CPUReply
	return control.UnmarshalObject(data, (*wire)(v))
}

func (v CPURequest) valid() bool { return digest(v.Nonce) && v.Topology.Validate() == nil }

func ReadCPURequest(r io.Reader) (CPURequest, error) {
	var v CPURequest
	if err := readFrame(r, cpuRequestFrame, &v); err != nil {
		return CPURequest{}, err
	}
	if !v.valid() {
		return CPURequest{}, fmt.Errorf("invalid request on private CPU port")
	}
	return v, nil
}

func WriteCPURequest(w io.Writer, v CPURequest) error {
	if !v.valid() {
		return fmt.Errorf("invalid CPU request")
	}
	return writeFrame(w, cpuRequestFrame, v)
}

func WriteCPUReply(w io.Writer, v CPUReply) error {
	if !v.Request.valid() || v.Online != v.Request.Topology.Online() {
		return fmt.Errorf("unconfirmed CPU topology")
	}
	return writeFrame(w, cpuReplyFrame, v)
}

func ConfirmCPUReply(r io.Reader, original CPURequest) error {
	var v CPUReply
	if err := readFrame(r, cpuReplyFrame, &v); err != nil {
		return err
	}
	if !original.valid() || v.Request != original || v.Online != original.Topology.Online() {
		return fmt.Errorf("CPU receipt differs from original request")
	}
	return nil
}
