//go:build linux

package vmguard

import (
	"bytes"
	"io"
	"testing"
	"testing/iotest"
)

func TestInitialQEMUExecutableStream(t *testing.T) {
	data := bytes.Repeat([]byte{1}, 65537)
	want, n := initialBootSHA(data), int64(len(data))
	if !matchesQEMUExecutable(iotest.HalfReader(bytes.NewReader(data)), n, want) {
		t.Fatal("valid executable rejected")
	}
	for _, size := range []int64{-1, 0, n - 1, n + 1, 256<<20 + 1} {
		if matchesQEMUExecutable(bytes.NewReader(data), size, want) {
			t.Fatalf("accepted size %d", size)
		}
	}
	if matchesQEMUExecutable(io.MultiReader(bytes.NewReader(data), iotest.ErrReader(io.ErrUnexpectedEOF)), n, want) {
		t.Fatal("accepted read error")
	}
	data[n-1]++
	if matchesQEMUExecutable(bytes.NewReader(data), n, want) {
		t.Fatal("accepted changed content")
	}
}

func BenchmarkInitialQEMUExecutable(b *testing.B) {
	data := make([]byte, 16596656)
	want := initialBootSHA(data)
	for _, mode := range []string{"readAll", "stream"} {
		b.Run(mode, func(b *testing.B) {
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				r := bytes.NewReader(data)
				if mode == "stream" {
					if !matchesQEMUExecutable(r, int64(len(data)), want) {
						b.Fatal("stream")
					}
				} else {
					buf, err := io.ReadAll(io.LimitReader(r, 256<<20+1))
					if err != nil || len(buf) != len(data) || initialBootSHA(buf) != want {
						b.Fatal("readAll")
					}
				}
			}
		})
	}
}
