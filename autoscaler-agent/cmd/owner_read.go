package main

import (
	"context"
	"encoding/json"
	"io"
	"strconv"
	"time"

	"github.com/neondatabase/autoscaling/pkg/agent"
	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
	"github.com/neondatabase/autoscaling/pkg/dsga/localcontrol"
	"github.com/neondatabase/autoscaling/pkg/dsga/qualificationissuer"
)

func ownerReadTarget(args []string) (qualificationissuer.OwnerReadTarget, bool) {
	var t qualificationissuer.OwnerReadTarget
	if len(args) != 6 || args[0] != "owner-read" {
		return t, false
	}
	boot, e1 := strconv.ParseUint(args[3], 10, 64)
	epoch, e2 := strconv.ParseUint(args[4], 10, 64)
	if e1 != nil || e2 != nil || strconv.FormatUint(boot, 10) != args[3] || strconv.FormatUint(epoch, 10) != args[4] {
		return t, false
	}
	t.Owner = localcontrol.OwnerBinding{ProtocolVersion: 1, OwnerEpoch: control.Uint64(epoch), Instance: control.CoordinationBinding{
		VMUID: args[1], ComputeInstanceID: args[2], PGBootID: control.Uint64(boot),
	}}
	t.JournalSHA256 = args[5]
	return t, t.Validate() == nil
}

// Run before Agent startup. Only the configured management socket can be used.
// Do not print caller input, config, upstream errors or partial observations.
func runOwnerRead(ctx context.Context, args []string, out io.Writer) string {
	target, ok := ownerReadTarget(args)
	if !ok {
		return "usage: autoscaler-agent owner-read VM_UID COMPUTE_ID PG_BOOT_ID OWNER_EPOCH JOURNAL_SHA256"
	}
	env, err := agent.ArgsFromEnv()
	if err != nil || env.K8sPodUID == "" {
		return "owner_read_environment"
	}
	config, err := agent.ReadConfig(env.ConfigPath)
	if err != nil || config.DSGA == nil || config.DSGA.ControlSocketPath == "" {
		return "owner_read_config"
	}
	root, err := qualificationissuer.NewLocalRoot(config.DSGA.ControlSocketPath, 30*time.Second)
	if err != nil {
		return "owner_read_socket"
	}
	defer root.Close()
	readCtx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	snapshot, err := root.ReadOwnerSnapshot(readCtx, target)
	if err != nil {
		if reason := qualificationissuer.RootReadReason(err); reason != "" {
			return reason
		}
		return "owner_read_failed"
	}
	if json.NewEncoder(out).Encode(snapshot) != nil {
		return "owner_read_output"
	}
	return ""
}
