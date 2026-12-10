package dsga

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func prewarmMailboxFixture(t *testing.T, now time.Time) PrewarmOwnerCommand {
	t.Helper()
	operation := "op_01a3e797d6204492"
	id, err := PrewarmOperationID(operation)
	require.NoError(t, err)
	instance := Instance{VMUID: "original-vm", ComputeInstanceID: "original-compute", PGBootID: 7}
	key := Key{Instance: instance, IssuerEpoch: 3, Revision: 5, OperationID: id}
	return PrewarmOwnerCommand{
		Operation: operation, Incarnation: strings.Repeat("12", 16), IssuedAt: Uint64(now.Unix()),
		ExpiresAt: Uint64(now.Add(time.Minute).Unix()), Command: CoordinationCommand{
			ProtocolVersion: 1, Instance: CoordinationBinding(instance), ExpectedOwnerEpoch: 3,
			Action: CoordinationPrepareScopedPrewarm, Key: &key,
		},
	}
}

func TestPrewarmOwnerCommandAuthenticatesOriginalSelection(t *testing.T) {
	now := time.Unix(1796892000, 0)
	public, signer, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	command := prewarmMailboxFixture(t, now)
	envelope, err := SignPrewarmOwnerCommand(command, signer, now)
	require.NoError(t, err)
	raw, err := json.Marshal(envelope)
	require.NoError(t, err)
	result, sha, err := VerifyPrewarmOwnerCommand(raw, public, now)
	require.NoError(t, err)
	digest := sha256.Sum256(raw)
	require.Equal(t, hex.EncodeToString(digest[:]), sha)
	require.Equal(t, command, result)
	_, _, err = VerifyPrewarmOwnerCommand(raw, public, time.Unix(int64(command.ExpiresAt), 0))
	require.Error(t, err)
	anotherKey, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	_, _, err = VerifyPrewarmOwnerCommand(raw, anotherKey, now)
	require.Error(t, err)
	_, _, err = VerifyPrewarmOwnerCommand(append([]byte(" "), raw...), public, now)
	require.Error(t, err)
	command.Operation = "op_replacement"
	_, err = SignPrewarmOwnerCommand(command, signer, now)
	require.Error(t, err)
	command = prewarmMailboxFixture(t, now)
	command.Command.Action = CoordinationStatusPrewarm
	_, err = SignPrewarmOwnerCommand(command, signer, now)
	require.Error(t, err)
	command.OriginalOrigin = "22180298-6721-4849-a50c-41e7776c6d45"
	_, err = SignPrewarmOwnerCommand(command, signer, now)
	require.NoError(t, err)
	command.Command.Action = CoordinationReplayVM
	_, err = SignPrewarmOwnerCommand(command, signer, now)
	require.Error(t, err)
}

func TestPrewarmOwnerReplyPreservesProcessAndUnknown(t *testing.T) {
	now := time.Unix(1796892000, 0)
	command := prewarmMailboxFixture(t, now)
	command.Command.Action = CoordinationFreezeScopedPrewarm
	command.Command.PrewarmProvider = &PrewarmProviderAuthorization{PlanSHA256: strings.Repeat("13", 32), RequestSHA256: strings.Repeat("42", 32)}
	command.OriginalOrigin = "22180298-6721-4849-a50c-41e7776c6d45"
	requestSHA := strings.Repeat("81", 32)
	checkpoint := PrewarmCheckpoint{
		ProtocolVersion: 1, Incarnation: command.Incarnation, Phase: PrewarmProviderDispatchPending,
		Intent:             PrewarmIntent{ProtocolVersion: 1, Origin: command.OriginalOrigin, Key: *command.Command.Key},
		ProviderPlanSHA256: command.Command.PrewarmProvider.PlanSHA256, ProviderRequestSHA256: command.Command.PrewarmProvider.RequestSHA256,
	}
	reply := PrewarmOwnerReply{
		Operation: command.Operation, RequestSHA256: requestSHA, Instance: command.Command.Instance,
		OwnerEpoch: command.Command.ExpectedOwnerEpoch, Checkpoint: &checkpoint,
	}
	require.NoError(t, reply.Validate(command, requestSHA))
	checkpoint.ProviderRequestSHA256 = strings.Repeat("43", 32)
	require.Error(t, reply.Validate(command, requestSHA))
	checkpoint.ProviderRequestSHA256 = command.Command.PrewarmProvider.RequestSHA256
	checkpoint.Intent.Origin = "996eff9c-d2e4-448e-831d-32c847a2edfd"
	require.Error(t, reply.Validate(command, requestSHA))
	reply.Unconfirmed = true
	require.Error(t, reply.Validate(command, requestSHA))
	reply.Checkpoint = nil
	require.NoError(t, reply.Validate(command, requestSHA))
	require.Error(t, reply.Validate(command, strings.Repeat("99", 32)))
}
