//go:build linux

package vmguard

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/neondatabase/autoscaling/pkg/dsga/migrationprofile"
	"github.com/stretchr/testify/require"
)

func TestPortableQMPRequiresOriginalCPUIndexAndTopology(t *testing.T) {
	const row = `{"thread-id":2285577,"props":{"core-id":0,"thread-id":0,"socket-id":0},"qom-path":"/machine/unattached/device[0]","cpu-index":0,"target":"x86_64"}`
	rows, err := decodePortableCPUThreads([]byte("["+row+"]"), 1)
	require.NoError(t, err)
	require.EqualValues(t, 2285577, rows[0].ThreadID)
	for _, pair := range [][2]string{
		{`,"cpu-index":0`, ``}, {`"cpu-index":0`, `"cpu-index":null`}, {`"thread-id":0`, `"thread-id":null`},
		{`"core-id":0`, `"core-id":null`}, {`"socket-id":0`, `"socket-id":null`}, {`"core-id":0`, `"core-id":0,"core-id":0`},
		{`"target":"x86_64"`, `"target":"different"`},
	} {
		_, err := decodePortableCPUThreads([]byte("["+strings.Replace(row, pair[0], pair[1], 1)+"]"), 1)
		require.Error(t, err, "%v", pair)
	}
	_, err = decodePortableCPUThreads([]byte("["+row+","+row+"]"), 2)
	require.Error(t, err)
}

func TestPortableAbsentProfileDoesNotRequireQMPOrNewWAL(t *testing.T) {
	result, err := capturePortableModelLocked(context.Background(), nil, nil, initialBootSource{}, nil, initialBootHardware{})
	require.NoError(t, err)
	require.Nil(t, result)
	_, err = capturePortableModelLocked(context.Background(), nil, nil, initialBootSource{MigrationProfileProtocolVersion: 1}, nil, initialBootHardware{})
	require.Error(t, err)
}

// A separately started, paused QEMU from the pinned Runner image provides this socket.
func TestPortableLiveBoundQMPModel(t *testing.T) {
	path := os.Getenv("DSGA_TEST_PORTABLE_QMP")
	if path == "" {
		t.Skip("requires independently started pinned QEMU")
	}
	id := Identity{VMUID: "vm", Incarnation: strings.Repeat("1", 32), RunnerPodUID: "runner", RunnerBootID: strings.Repeat("2", 32), NodeUID: "node", MinimumBytes: 1, MaximumBytes: 2, BlockBytes: 1}
	q := &nativeQMP{id: id, path: path, timeout: 2 * time.Second}
	ctx, cancel := context.WithTimeout(withInitialQMPIO(context.Background(), q), 25*time.Second)
	defer cancel()
	conn, err := q.connect(ctx)
	require.NoError(t, err)
	defer conn.close()
	command := func(name string, args any) (json.RawMessage, error) {
		return initialQMPCommand(ctx, q, conn, name, args)
	}
	def := migrationprofile.Definition{QEMU: migrationprofile.QEMUABI{Version: [3]uint32{8, 1, 5}, CPUModel: "qemu64", MachineType: "pc-q35-8.1", Accelerator: "tcg", ExpandedCPUModelSHA256: "ef7cfd1535429b7b1fae4f585689a850392bcb5bc8a0ee51cda57559c31c945c"}}
	source := initialBootSource{Identity: id, SMPMaximum: 2}
	result, err := readPortableQMPModel(portableModelReadback{}, source, def, command)
	require.NoError(t, err)
	require.Len(t, result.CPUs, 2)
	require.Equal(t, result.CPUThreadsBefore, result.CPUThreadsAfter)
	for _, cpu := range result.CPUs {
		require.Len(t, cpu.Properties, 456)
		require.JSONEq(t, "40", string(cpu.Properties["phys-bits"]))
		require.JSONEq(t, "0", string(cpu.Properties["tsc-frequency"]))
		require.NotEqual(t, result.ModelSHA256, cpu.PropertiesSHA256)
	}
	t.Logf("QEMU %v, machine %s, model %s, CPUs %d, properties %d, phys-bits=40, tsc-frequency=0", def.QEMU.Version, result.MachineType, result.ModelSHA256, len(result.CPUs), len(result.CPUs[0].Properties))
	source.Identity.RunnerBootID = strings.Repeat("3", 32)
	_, err = readPortableQMPModel(portableModelReadback{}, source, def, command)
	require.ErrorContains(t, err, "UUID changed")
}
