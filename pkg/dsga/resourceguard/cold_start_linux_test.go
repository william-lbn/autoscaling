//go:build linux

package resourceguard

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
)

func TestColdStartSharedDependencies(t *testing.T) {
	graph := map[string]nativeBirthELFMetadata{
		"/pg": {Needed: []string{"a", "b"}},
		"/a":  {Needed: []string{"c"}},
		"/b":  {Needed: []string{"c", "a"}},
		"/c":  {Needed: []string{"a"}},
		"/ld": {Needed: []string{"c"}},
	}
	calls := map[string]int{}
	resolve := func(name string) (string, error) {
		calls[name]++
		return "/" + name, nil
	}
	for n := 1; n <= 2; n++ {
		if err := verifyNativeLoaderGraph(graph, "/pg", "/ld", resolve); err != nil {
			t.Fatal(err)
		}
		if len(calls) != 3 || calls["a"] != n || calls["b"] != n || calls["c"] != n {
			t.Fatalf("walk %d: %v", n, calls)
		}
	}
}

func TestColdStartResolutionFailures(t *testing.T) {
	graph := map[string]nativeBirthELFMetadata{"/pg": {Needed: []string{"a"}}, "/a": {}}
	path := "/a"
	var failure error
	resolve := func(string) (string, error) { return path, failure }
	check := func() error { return verifyNativeLoaderGraph(graph, "/pg", "", resolve) }
	if err := check(); err != nil {
		t.Fatal(err)
	}
	path = "/missing"
	if check() == nil {
		t.Fatal("stale path accepted")
	}
	failure = os.ErrPermission
	if !errors.Is(check(), failure) {
		t.Fatal("lookup failure lost")
	}
	path, failure = "/a", nil
	if err := check(); err != nil {
		t.Fatal(err)
	}
	if verifyNativeLoaderGraph(graph, "/pg", "/new-interpreter", resolve) == nil {
		t.Fatal("interpreter omitted")
	}
	graph["/orphan"] = nativeBirthELFMetadata{}
	if check() == nil {
		t.Fatal("unreachable file accepted")
	}
}

func TestColdStartRejectsUnsafeNeeded(t *testing.T) {
	for _, name := range []string{"", "/lib/other", "$ORIGIN", "a\x00b"} {
		graph := map[string]nativeBirthELFMetadata{"/pg": {Needed: []string{name}}}
		if verifyNativeLoaderGraph(graph, "/pg", "", func(string) (string, error) {
			t.Fatal("invalid name reached the loader")
			return "", nil
		}) == nil {
			t.Fatalf("accepted %q", name)
		}
	}
}

func TestColdStartHashIsolation(t *testing.T) {
	var scratch nativeClosureScratch
	p := filepath.Join(t.TempDir(), "source")
	var first *byte
	for _, data := range [][]byte{bytes.Repeat([]byte("original"), 20000), []byte("short"), {}} {
		if err := os.WriteFile(p, data, 0600); err != nil {
			t.Fatal(err)
		}
		f, err := os.Open(p)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = f.Seek(3, io.SeekStart); err != nil {
			f.Close()
			t.Fatal(err)
		}
		got, err := scratch.fileHash(f)
		pos, seekErr := f.Seek(0, io.SeekCurrent)
		f.Close()
		if err != nil || got != physicalDigest(data) || seekErr != nil || pos != 3 {
			t.Fatalf("hash or offset changed: %v %d", err, pos)
		}
		if first == nil {
			first = &scratch.buf[0]
		} else if first != &scratch.buf[0] {
			t.Fatal("allocated per file")
		}
	}
}

func TestColdStartReadError(t *testing.T) {
	f, _ := layoutTestFile(t)
	var scratch nativeClosureScratch
	if _, err := scratch.fileHash(f); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	if digest, err := scratch.fileHash(f); err == nil || digest != "" {
		t.Fatal("closed file measured")
	}
}

func TestColdStartColdMeasurement(t *testing.T) {
	f, _ := layoutTestFile(t)
	var cold *layoutELFAudit
	var scratch nativeClosureScratch
	item := nativeBirthBuildFile{Path: f.Name(), SHA256: physicalDigest([]byte("first"))}
	if _, err := cold.inspectWithScratch(item, f, &scratch); err == nil {
		t.Fatal("invalid ELF accepted")
	}
	if err := os.WriteFile(f.Name(), []byte("other"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := cold.inspectWithScratch(item, f, &scratch); err == nil || err.Error() != "native pre-main file digest differs" {
		t.Fatal("content not re-read", err)
	}
}

func TestColdStartSocketPreflight(t *testing.T) {
	p := filepath.Join(t.TempDir(), "listener")
	endpoints := []controllerEndpoint{{"unixpacket", p}}
	check := func() error { return controllerSocketsPresent(context.Background(), endpoints) }
	if !errors.Is(check(), os.ErrNotExist) {
		t.Fatal("missing socket")
	}
	if err := os.WriteFile(p, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if !errors.Is(check(), ErrUnknown) {
		t.Fatal("regular file")
	}
	if err := os.Symlink(p, p+".link"); err != nil {
		t.Fatal(err)
	}
	endpoints[0].path = p + ".link"
	if !errors.Is(check(), ErrUnknown) {
		t.Fatal("alias")
	}
}

func TestColdStartCancelledProbe(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := controllerSocketsPresent(ctx, []controllerEndpoint{{"unix", "missing"}}); !errors.Is(err, context.Canceled) {
		t.Fatal("lookup happened after cancellation", err)
	}
}
