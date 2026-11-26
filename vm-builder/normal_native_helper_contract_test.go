//go:build linux && amd64

package main

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"github.com/neondatabase/autoscaling/pkg/dsga/resourceguard"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"text/template"
)

func TestNormalNativeHelperContractSelectorTemplate(t *testing.T) {
	digest := strings.Repeat("12", 32)
	for _, c := range []struct {
		collector, contract uint
		sha                 string
		ok                  bool
	}{{0, 0, "", true}, {1, 0, "", true}, {1, 2, digest, true}, {0, 2, digest, false}, {1, 1, digest, false}, {1, 3, digest, false}, {1, 2, "", false}, {1, 0, digest, false}, {1, 2, strings.ToUpper(digest[:62]) + "FF", false}} {
		if (validateNormalNativeHelperContract(c.collector, c.contract, c.sha) == nil) != c.ok {
			t.Fatalf("selector differs: %+v", c)
		}
	}
	render := func(contract uint32, sha string) string {
		var b bytes.Buffer
		c := TemplatesContext{NormalSplit: true, NormalSystemMode: normalSplitV3BuildMode, NormalOrdinaryControlsVersion: 2, NormalNativeBirthVersion: 1, NormalNativeArrayHelperContract: contract, NormalNativeArrayHelperSHA: sha}
		if e := template.Must(template.New("Dockerfile").Parse(dockerfileVmBuilder)).Execute(&b, c); e != nil {
			t.Fatal(e)
		}
		return b.String()
	}
	old, new := render(0, ""), render(2, digest)
	extra := " --normal-native-array-helper-contract=2 --normal-native-array-helper-sha256=" + digest
	if strings.Contains(old, "--normal-native-array-helper") || !strings.Contains(new, extra) || strings.Replace(new, extra, "", 1) != old {
		t.Fatal("new explicit helper selector changed unrelated/default template bytes")
	}
}

func normalHelperABIModel(section string, version uint32) []byte {
	b := make([]byte, 1024)
	o := binary.LittleEndian
	copy(b, "\x7fELF\x02\x01\x01")
	o.PutUint16(b[16:], 2)
	o.PutUint16(b[18:], 62)
	o.PutUint32(b[20:], 1)
	o.PutUint64(b[32:], 64)
	o.PutUint64(b[40:], 512)
	o.PutUint16(b[52:], 64)
	o.PutUint16(b[54:], 56)
	o.PutUint16(b[56:], 1)
	o.PutUint16(b[58:], 64)
	o.PutUint16(b[60:], 3)
	o.PutUint16(b[62:], 1)
	p := b[64:]
	o.PutUint32(p, 1)
	o.PutUint32(p[4:], 4)
	o.PutUint64(p[16:], 0x400000)
	o.PutUint64(p[32:], 1024)
	o.PutUint64(p[40:], 1024)
	o.PutUint64(p[48:], 4096)
	names := []byte("\x00.shstrtab\x00" + section + "\x00")
	copy(b[256:], names)
	s := b[576:]
	o.PutUint32(s, 1)
	o.PutUint32(s[4:], 3)
	o.PutUint64(s[24:], 256)
	o.PutUint64(s[32:], uint64(len(names)))
	o.PutUint64(s[48:], 1)
	s = b[640:]
	o.PutUint32(s, 11)
	o.PutUint32(s[4:], 1)
	o.PutUint64(s[8:], 2)
	o.PutUint64(s[16:], 0x400180)
	o.PutUint64(s[24:], 384)
	o.PutUint64(s[32:], 4)
	o.PutUint64(s[48:], 4)
	o.PutUint32(b[384:], version)
	return b
}

func TestNormalNativeHelperPublicationReadback2(t *testing.T) {
	for _, name := range []string{"exact", "wrong-sha", "legacy-downgrade"} {
		t.Run(name, func(t *testing.T) {
			root, initial := normalSystemCompleteFixture(t)
			pg := normalHelperABIModel(".neon_dsga_provider_abi", 1)
			helper := normalHelperABIModel(".neon_dsga_array_helper_abi", 2)
			helperPath := "/neonvm/bin/neon-dsga-array-populate"
			if e := os.WriteFile(filepath.Join(root, "/usr/local/bin/postgres"), pg, 0555); e != nil {
				t.Fatal(e)
			}
			if e := os.WriteFile(filepath.Join(root, helperPath), helper, 0555); e != nil {
				t.Fatal(e)
			}
			seedPath := filepath.Join(root, normalNativeBuildPath)
			seed, e := os.ReadFile(seedPath)
			if e != nil {
				t.Fatal(e)
			}
			var fields map[string]json.RawMessage
			if e = json.Unmarshal(seed, &fields); e != nil {
				t.Fatal(e)
			}
			fields["array_helper"], e = json.Marshal(map[string]any{"protocol_version": 1, "path": helperPath, "sha256": normalDigest(helper)})
			if e != nil {
				t.Fatal(e)
			}
			seed, e = json.Marshal(fields)
			if e != nil {
				t.Fatal(e)
			}
			if e = os.WriteFile(seedPath, seed, 0444); e != nil {
				t.Fatal(e)
			}
			dataParent := filepath.Join(root, normalPGDataParent)
			if e = os.MkdirAll(dataParent, 0755); e != nil {
				t.Fatal(e)
			}
			im, e := newNormalNativeImage(root)
			if e != nil {
				t.Fatal(e)
			}
			if e = im.checkNormalPGDataParent(normalTestPlan(), true); e != nil {
				t.Fatal(e)
			}
			sha := normalDigest(helper)
			given := sha
			if name == "wrong-sha" {
				given = strings.Repeat("34", 32)
			}
			e = publishCompleteNormalNativeBirthImageForArrayHelper(root, initial, 17, normalDigest(pg), 2, given)
			if name == "wrong-sha" {
				if e == nil {
					t.Fatal("foreign independent helper digest published")
				}
				if _, err := os.Stat(filepath.Join(root, resourceguard.NormalSystemSourceManifestPath)); !os.IsNotExist(err) {
					t.Fatal("failed publication left usable System manifest", err)
				}
				return
			}
			if e != nil {
				t.Fatal(e)
			}
			plan := normalTestJSON(normalTestPlan())
			base := strings.Repeat("ab", 32)
			if name == "legacy-downgrade" {
				if _, e = readbackNormalImage(root, plan, base, 17, normalDigest(pg)); e == nil {
					t.Fatal("old readback adopted new helper2 image")
				}
				return
			}
			got, e := readbackNormalImageForArrayHelper(root, plan, base, 17, normalDigest(pg), 2, sha)
			if e != nil {
				t.Fatal(e)
			}
			original, e := os.ReadFile(seedPath)
			if e != nil || got.NativeBirthSHA256 != normalDigest(original) {
				t.Fatal("final native receipt differs", e)
			}
			if _, e = readbackNormalImageForArrayHelper(root, plan, base, 17, normalDigest(pg), 2, strings.Repeat("56", 32)); e == nil {
				t.Fatal("readback accepted different independent helper digest")
			}
			after, e := os.ReadFile(seedPath)
			if e != nil || !bytes.Equal(original, after) {
				t.Fatal("readonly verification changed original manifest", e)
			}
		})
	}
}
