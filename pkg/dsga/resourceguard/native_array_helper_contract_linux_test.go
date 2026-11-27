//go:build linux && amd64

package resourceguard

import (
	"encoding/binary"
	"encoding/json"
	"github.com/stretchr/testify/require"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestNativeArrayHelperBuildPolicyContract(t *testing.T) {
	for _, tc := range []struct {
		name                string
		build, policy, wire uint32
		bad                 bool
	}{
		{"legacy", 1, 1, 1, false}, {"new-normal", 2, 2, 1, false}, {"new-huge", 2, 2, 2, false},
		{"old-policy-new-build", 2, 1, 1, true}, {"old-build-huge", 1, 2, 2, true}, {"unknown-build", 3, 2, 1, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := &nativeArrayHelperBuild{ProtocolVersion: tc.build, Path: fixedArrayHelperPath, SHA256: strings.Repeat("12", 32)}
			p := nativeBirthPolicy{ProtocolVersion: tc.policy, ArrayHelperProtocolVersion: tc.wire, ArrayHelperPath: h.Path, ArrayHelperELFSHA256: h.SHA256}
			e := nativeArrayHelperBuildMatchesPolicy(h, p)
			if tc.bad {
				require.Error(t, e)
			} else {
				require.NoError(t, e)
				p.ArrayHelperELFSHA256 = strings.Repeat("34", 32)
				require.Error(t, nativeArrayHelperBuildMatchesPolicy(h, p))
			}
		})
	}
}

// 合成ELF只覆盖真实collector/原文件边界与明确版本选择，不签发运行来源。
func TestNativeBirthBuildHelperContract2(t *testing.T) {
	for _, name := range []string{"explicit", "legacy-default", "missing-independent-sha", "wrong-independent-sha", "unknown-contract", "pg-no-abi", "helper-no-abi", "writable-helper-abi", "seed-cannot-upgrade"} {
		t.Run(name, func(t *testing.T) {
			seed, system, pgfile, canonical, open, lstat := nativeBuildCollectorFixture(t)
			pg := providerELFFixture()
			helper := helperABIFixture()
			contract := uint32(2)
			switch name {
			case "pg-no-abi":
				pg[267] = 'X'
			case "helper-no-abi":
				helper[267] = 'X'
			case "writable-helper-abi":
				binary.LittleEndian.PutUint64(helper[648:], 3)
			case "legacy-default", "seed-cannot-upgrade":
				contract = 0
			case "unknown-contract":
				contract = 3
			}
			require.NoError(t, os.WriteFile(pgfile, pg, 0555))
			helperfile := filepath.Join(filepath.Dir(pgfile), "helper")
			require.NoError(t, os.WriteFile(helperfile, helper, 0555))
			var m nativeBirthBuildManifest
			require.NoError(t, json.Unmarshal(seed, &m))
			m.ArrayHelper = &nativeArrayHelperBuild{ProtocolVersion: 1, Path: fixedArrayHelperPath, SHA256: physicalDigest(helper)}
			if name == "seed-cannot-upgrade" {
				m.ArrayHelper.ProtocolVersion = 2
			}
			seed, e := json.Marshal(m)
			require.NoError(t, e)
			independent := physicalDigest(helper)
			if name == "legacy-default" || name == "seed-cannot-upgrade" || name == "missing-independent-sha" {
				independent = ""
			}
			if name == "wrong-independent-sha" {
				independent = strings.Repeat("34", 32)
			}
			c := func(p string) (string, error) {
				if p == fixedArrayHelperPath {
					return p, nil
				}
				return canonical(p)
			}
			o := func(p string) (*os.File, error) {
				if p == fixedArrayHelperPath {
					return os.Open(helperfile)
				}
				return open(p)
			}
			raw, e := BuildNativeBirthManifestJSONForArrayHelper(seed, system, contract, independent, c, o, lstat)
			if name != "explicit" && name != "legacy-default" {
				require.Error(t, e)
				require.Nil(t, raw)
				return
			}
			require.NoError(t, e)
			var got nativeBirthBuildManifest
			require.NoError(t, json.Unmarshal(raw, &got))
			require.NoError(t, got.validate())
			want := uint32(2)
			if contract == 0 {
				want = 1
				old, e := BuildNativeBirthManifestJSON(seed, system, c, o, lstat)
				require.NoError(t, e)
				require.Equal(t, old, raw)
			}
			require.Equal(t, want, got.ArrayHelper.ProtocolVersion)
			require.Equal(t, physicalDigest(helper), got.ArrayHelper.SHA256)
			require.Equal(t, physicalDigest(system), got.RuntimeClosure.SystemManifestSHA256)
		})
	}
}
