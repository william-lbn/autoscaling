//go:build linux

package resourceguard

import (
	"os"
	"path/filepath"
	"testing"
)

func layoutTestFile(t *testing.T) (*os.File, string) {
	t.Helper()
	p := filepath.Join(t.TempDir(), "member")
	if err := os.WriteFile(p, []byte("first"), 0600); err != nil {
		t.Fatal(err)
	}
	alias := p + ".link"
	if err := os.Link(p, alias); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.Close() })
	return f, alias
}

func TestLayoutInvalidatesAliasWrite(t *testing.T) {
	f, alias := layoutTestFile(t)
	var c layoutELFCache
	defer c.clear()
	a := c.begin(nil)
	if a == nil {
		t.Fatal("inotify not active")
	}
	defer a.finish(false)
	if !c.observe(f) || !c.quiet() {
		t.Fatal("failed to watch opened file")
	}
	if _, err := nativeBirthFileHash(f); err != nil || !c.quiet() {
		t.Fatal("read changed watch", err)
	}
	if err := os.WriteFile(alias, []byte("other"), 0600); err != nil {
		t.Fatal(err)
	}
	if c.quiet() || c.quiet() {
		t.Fatal("missed mutation through hard link")
	}
}

func TestLayoutWatchLifecycle(t *testing.T) {
	f, _ := layoutTestFile(t)
	var c layoutELFCache
	defer c.clear()
	a := c.begin(nil)
	if a == nil || !c.observe(f) {
		t.Fatal("watch setup")
	}
	if c.begin(nil) != nil {
		t.Fatal("concurrent reader must not wait or reuse partial result")
	}
	if err := os.Chmod(f.Name(), 0400); err != nil {
		t.Fatal(err)
	}
	a.finish(true)
	if c.files != nil || c.watch != nil {
		t.Fatal("uncertain measurement survived")
	}
	a = c.begin(nil)
	if a == nil || !c.quiet() {
		t.Fatal("new audit")
	}
	a.finish(false)
	if c.files != nil || c.watch != nil {
		t.Fatal("failed closure survived")
	}
}

func TestLayoutIdentityRequiresStableFile(t *testing.T) {
	f, alias := layoutTestFile(t)
	get := func() layoutELFMember {
		info, e := f.Stat()
		if e != nil {
			t.Fatal(e)
		}
		obj, e := normalFilesystemFDObject(int(f.Fd()))
		if e != nil {
			t.Fatal(e)
		}
		return layoutELFMember{object: obj, info: info}
	}
	before := get()
	if !before.same(get()) {
		t.Fatal("stable identity changed")
	}
	moved := get()
	moved.object.MountID++
	if before.same(moved) {
		t.Fatal("mount change ignored")
	}
	if err := os.Remove(alias); err != nil {
		t.Fatal(err)
	}
	if before.same(get()) {
		t.Fatal("link count change ignored")
	}
}

func TestLayoutGraphBindsManifest(t *testing.T) {
	f, alias := layoutTestFile(t)
	sum, err := nativeBirthFileHash(f)
	if err != nil {
		t.Fatal(err)
	}
	m := nativeBirthBuildFile{Path: f.Name(), SHA256: sum}
	c := layoutELFCache{files: map[nativeBirthBuildFile]layoutELFMember{m: {}}}
	if !c.matches([]nativeBirthBuildFile{m}) || c.matches(nil) ||
		c.matches([]nativeBirthBuildFile{{Path: alias, SHA256: sum}}) ||
		c.matches([]nativeBirthBuildFile{{Path: m.Path, SHA256: physicalDigest([]byte("other"))}}) {
		t.Fatal("manifest identity must bind path and digest")
	}
}

func TestLayoutColdReaderPreservesChecks(t *testing.T) {
	f, _ := layoutTestFile(t)
	var cold *layoutELFAudit
	entry := nativeBirthBuildFile{Path: f.Name(), SHA256: physicalDigest([]byte("other"))}
	if _, err := cold.inspect(entry, f); err == nil || err.Error() != "native pre-main file digest differs" {
		t.Fatal("digest not enforced", err)
	}
	sum, err := nativeBirthFileHash(f)
	if err != nil {
		t.Fatal(err)
	}
	entry.SHA256 = sum
	if _, err := cold.inspect(entry, f); err == nil {
		t.Fatal("invalid ELF accepted")
	}
	var disabled *layoutELFCache
	if disabled.begin(nil) != nil {
		t.Fatal("birth must read fresh")
	}
}

func TestLayoutRejectsWritableMount(t *testing.T) {
	f, _ := layoutTestFile(t)
	if _, ok := layoutELFIdentity(f); ok {
		t.Fatal("writable source eligible")
	}
	var c layoutELFCache
	defer c.clear()
	a := c.begin(nil)
	if a == nil {
		t.Fatal("watch setup")
	}
	_, err := a.inspect(nativeBirthBuildFile{Path: f.Name()}, f)
	if err == nil || a.next != nil || a.reads != 1 || a.hits != 0 {
		t.Fatal("untrusted source bypassed full read")
	}
	a.finish(false)
}
