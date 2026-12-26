package dsga

import (
	"encoding/json"
	"math"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestPrewarmResultWireRequiresAllSixFields(t *testing.T) {
	const wire = `{"outcome":"completed","total_pages":5,"installed_pages":3,"skipped_pages":2,"acknowledged_pages":4,"acknowledged_known":true}`
	want := PrewarmResult{Outcome: "completed", TotalPages: 5, InstalledPages: 3, SkippedPages: 2, AcknowledgedPages: 4, AcknowledgedKnown: true}
	var actual PrewarmResult
	require.NoError(t, json.Unmarshal([]byte(wire), &actual))
	require.Equal(t, want, actual)
	out, err := json.Marshal(actual)
	require.NoError(t, err)
	require.Equal(t, wire, string(out))
	var fields map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(out, &fields))
	require.Len(t, fields, 6)
	reject := func(raw string) {
		t.Helper()
		require.Error(t, json.Unmarshal([]byte(raw), &actual), raw)
		require.Equal(t, want, actual)
	}
	for _, key := range []string{"outcome", "total_pages", "installed_pages", "skipped_pages", "acknowledged_pages", "acknowledged_known"} {
		value := fields[key]
		delete(fields, key)
		absent, err := json.Marshal(fields)
		require.NoError(t, err)
		reject(string(absent))
		fields[key] = json.RawMessage("null")
		null, err := json.Marshal(fields)
		require.NoError(t, err)
		reject(string(null))
		fields[key] = value
	}
	for _, invalid := range []string{`"5"`, "-1", "5.0", "5e0", "4294967296"} {
		reject(strings.Replace(wire, `"total_pages":5`, `"total_pages":`+invalid, 1))
	}
	reject(strings.Replace(wire, "true", "1", 1))
	reject(strings.Replace(wire, "outcome", "Outcome", 1))
	reject(`{"outcome":"completed",` + wire[1:])
	reject(`{"other":false,` + wire[1:])
	reject("null")
	reject("[]")
}

func TestPrewarmResultConservesPagesWithoutInferringSuccess(t *testing.T) {
	for _, valid := range []PrewarmResult{
		{Outcome: "completed"},
		{Outcome: "completed", AcknowledgedKnown: true},
		{Outcome: "completed", TotalPages: 4, SkippedPages: 4},
		{Outcome: "completed", TotalPages: math.MaxInt32, InstalledPages: math.MaxInt32,
			AcknowledgedKnown: true, AcknowledgedPages: math.MaxInt32},
		{Outcome: "skipped"}, {Outcome: "cancelled"}, {Outcome: "failed"}, {Outcome: "unconfirmed"},
	} {
		require.NoError(t, valid.Validate())
		wire, err := json.Marshal(valid)
		require.NoError(t, err)
		var got PrewarmResult
		require.NoError(t, json.Unmarshal(wire, &got))
		require.Equal(t, valid, got)
	}
	for _, invalid := range []PrewarmResult{
		{}, {Outcome: "Completed"}, {Outcome: "canceled"},
		{Outcome: "completed", TotalPages: math.MaxInt32 + 1, InstalledPages: math.MaxInt32 + 1},
		{Outcome: "completed", TotalPages: 1, InstalledPages: math.MaxUint32, SkippedPages: 2},
		{Outcome: "completed", TotalPages: 2, InstalledPages: 1},
		{Outcome: "completed", TotalPages: 1, SkippedPages: 1, AcknowledgedKnown: true, AcknowledgedPages: 2},
		{Outcome: "completed", TotalPages: 1, InstalledPages: 1, AcknowledgedPages: 1},
		{Outcome: "cancelled", AcknowledgedKnown: true}, {Outcome: "skipped", SkippedPages: 1},
		{Outcome: "failed", TotalPages: 1, InstalledPages: 1}, {Outcome: "unconfirmed", AcknowledgedPages: 1},
	} {
		require.Error(t, invalid.Validate())
		wire, err := json.Marshal(invalid)
		require.NoError(t, err)
		var got PrewarmResult
		require.Error(t, json.Unmarshal(wire, &got))
	}
}

func TestPrewarmResultLegacyBytesAndOwnerReply(t *testing.T) {
	command := prewarmMailboxFixture(t, time.Unix(1796892000, 0))
	command.Command.Action = CoordinationStatusPrewarm
	command.OriginalOrigin = "22180298-6721-4849-a50c-41e7776c6d45"
	intent := PrewarmIntent{ProtocolVersion: 1, Origin: command.OriginalOrigin, Key: *command.Command.Key}
	release := false
	receipt := PrewarmReceipt{ProtocolVersion: 1, Scope: "compute_local_prewarm_task", ReleaseAuthorized: &release,
		Origin: intent.Origin, Key: intent.Key, State: "local_exited"}
	cp := PrewarmCheckpoint{ProtocolVersion: 1, Incarnation: command.Incarnation, Intent: intent, Phase: "local_exited"}
	wire := func(value any) string {
		t.Helper()
		raw, err := json.Marshal(value)
		require.NoError(t, err)
		return string(raw)
	}
	legacy := `{"protocol_version":1,"scope":"compute_local_prewarm_task","release_authorized":false,"origin":"` + intent.Origin + `","key":` + wire(intent.Key) + `,"state":"local_exited"}`
	require.Equal(t, legacy, wire(receipt))
	require.Equal(t, `{"protocol_version":1,"incarnation":"`+cp.Incarnation+`","intent":`+wire(intent)+`,"phase":"local_exited"}`, wire(cp))
	require.NoError(t, receipt.Validate(intent))
	require.NoError(t, cp.Validate())
	result := PrewarmResult{Outcome: "completed", TotalPages: 3, InstalledPages: 2, SkippedPages: 1}
	receipt.Result, cp.Result = result, result
	var reuse PrewarmReceipt
	require.NoError(t, json.Unmarshal([]byte(wire(receipt)), &reuse))
	require.Equal(t, result, reuse.Result)
	require.NoError(t, json.Unmarshal([]byte(legacy), &reuse))
	require.Zero(t, reuse.Result)
	require.Error(t, json.Unmarshal([]byte(legacy[:len(legacy)-1]+`,"result":null}`), &reuse))
	cp.ProviderPlanSHA256, cp.ProviderRequestSHA256 = strings.Repeat("a", 64), strings.Repeat("b", 64)
	digest := strings.Repeat("7", 64)
	reply := PrewarmOwnerReply{Operation: command.Operation, RequestSHA256: digest, Instance: command.Command.Instance,
		OwnerEpoch: command.Command.ExpectedOwnerEpoch, Checkpoint: &cp}
	raw := []byte(wire(reply))
	decoded, err := DecodePrewarmOwnerReply(raw, command, digest)
	require.NoError(t, err)
	require.Equal(t, reply, decoded)
	command.OriginalOrigin = "a4548b83-9c31-43e8-97de-74d1c8bb2312"
	_, err = DecodePrewarmOwnerReply(raw, command, digest)
	require.Error(t, err)
	for _, phase := range []string{"admitted", "running", "stop_requested", "unknown", "cancel_pending", PrewarmProviderDispatchPending} {
		receipt.State, cp.Phase = phase, phase
		require.Error(t, receipt.Validate(intent))
		require.Error(t, cp.Validate())
	}
}
