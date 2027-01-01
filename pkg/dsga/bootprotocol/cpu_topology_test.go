package bootprotocol

import (
	"bytes"
	"github.com/neondatabase/autoscaling/pkg/api/runnercpu"
	"strings"
	"testing"
)

func cpuProtocolRequest() CPURequest {
	v, _ := prebootFixture()
	owner := v.Identity
	cmd := runnercpu.Command{ProtocolVersion: runnercpu.ProtocolVersion, Generation: 3, Identity: runnercpu.Identity{VMUID: owner.VMUID, ComputeInstanceID: "compute", Incarnation: owner.Incarnation, RunnerPodUID: owner.RunnerPodUID, RunnerBootID: owner.RunnerBootID, NodeUID: owner.NodeUID}}
	return CPURequest{Topology: CPUTopology{Command: cmd, Minimum: 500, Maximum: 4000, Target: 1750, SourceSHA256: v.SourceSHA256}, Nonce: strings.Repeat("cd", 32)}
}

func TestTopologyOriginalAndOnlineReadback(t *testing.T) {
	c, _ := prebootFixture()
	v := cpuProtocolRequest()
	if !v.Topology.Matches(c.Identity, "compute", c.SourceSHA256) {
		t.Fatal("valid producer rejected")
	}
	var b bytes.Buffer
	if err := WriteCPURequest(&b, v); err != nil {
		t.Fatal(err)
	}
	got, err := ReadCPURequest(&b)
	if err != nil || got != v {
		t.Fatalf("request mismatch: %v", err)
	}
	if err = WriteCPUReply(&b, CPUReply{Request: got, Online: 2}); err != nil {
		t.Fatal(err)
	}
	if err = ConfirmCPUReply(&b, v); err != nil {
		t.Fatal(err)
	}
}
func TestTopologyIdentityAndGeneration(t *testing.T) {
	c, _ := prebootFixture()
	v := cpuProtocolRequest()
	changed := c.Identity
	changed.RunnerPodUID = "other"
	if v.Topology.Matches(changed, "compute", c.SourceSHA256) || v.Topology.Matches(c.Identity, "other", c.SourceSHA256) || v.Topology.Matches(c.Identity, "compute", v.Nonce) {
		t.Fatal("source mismatch accepted")
	}
	v.Topology.Command.Generation = 0
	if WriteCPURequest(&bytes.Buffer{}, v) == nil {
		t.Fatal("empty generation accepted")
	}
}
func TestTopologyBoundsAndStrictFrame(t *testing.T) {
	v := cpuProtocolRequest()
	var b bytes.Buffer
	good := v.Topology.Target
	for _, n := range []uint32{0, 499, 4001, ^uint32(0)} {
		v.Topology.Target = n
		if WriteCPURequest(&b, v) == nil || b.Len() != 0 {
			t.Fatal("wrote an invalid target")
		}
	}
	v.Topology.Target = good
	if err := WriteCPURequest(&b, v); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadCPURequest(bytes.NewReader(b.Bytes()[:b.Len()-1])); err == nil {
		t.Fatal("truncated frame accepted")
	}
	for _, bad := range [][]byte{[]byte(`{"nonce":"x","nonce":"y"}`), bytes.Replace(b.Bytes()[frameHeaderBytes:], []byte(`"nonce"`), []byte(`"Nonce"`), 1)} {
		if v.UnmarshalJSON(bad) == nil {
			t.Fatal("invalid request decoded")
		}
	}
}
func TestTopologyWrongReadbackAndStaleReply(t *testing.T) {
	v := cpuProtocolRequest()
	var b bytes.Buffer
	if WriteCPUReply(&b, CPUReply{Request: v, Online: 1}) == nil {
		t.Fatal("stale count accepted")
	}
	if err := WriteCPUReply(&b, CPUReply{Request: v, Online: 2}); err != nil {
		t.Fatal(err)
	}
	v.Nonce = strings.Repeat("fe", 32)
	if ConfirmCPUReply(&b, v) == nil {
		t.Fatal("old response accepted")
	}
}
