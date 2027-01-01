package dsga

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"testing"
	"unicode/utf8"
)

// Keep the token-decoder implementation as an independent compatibility oracle.
func referenceJSONLimits(data []byte, maxBytes, maxValues, byteLimit, valueLimit int) error {
	if maxBytes < 1 || maxBytes > byteLimit || maxValues < 1 || maxValues > valueLimit || len(data) > maxBytes || !utf8.Valid(data) {
		return fmt.Errorf("invalid DSGA JSON size or UTF-8")
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	tokens := 0
	if err := referenceUniqueValue(decoder, 0, &tokens, maxValues); err != nil {
		return err
	}
	if _, err := decoder.Token(); err != io.EOF {
		return fmt.Errorf("trailing DSGA JSON data")
	}
	return nil
}

func referenceUniqueValue(decoder *json.Decoder, depth int, tokens *int, maxValues int) error {
	*tokens += 1
	if depth > 32 || *tokens > maxValues {
		return fmt.Errorf("DSGA JSON exceeds structural limits")
	}
	token, err := decoder.Token()
	if err != nil {
		return err
	}
	delim, isDelim := token.(json.Delim)
	if !isDelim {
		return nil
	}
	switch delim {
	case '{':
		seen := make(map[string]bool)
		for decoder.More() {
			keyToken, err := decoder.Token()
			if err != nil {
				return err
			}
			key, ok := keyToken.(string)
			if !ok {
				return fmt.Errorf("non-string DSGA JSON key")
			}
			if seen[key] {
				return fmt.Errorf("duplicate DSGA field %q", key)
			}
			seen[key] = true
			if err := referenceUniqueValue(decoder, depth+1, tokens, maxValues); err != nil {
				return err
			}
		}
	case '[':
		for decoder.More() {
			if err := referenceUniqueValue(decoder, depth+1, tokens, maxValues); err != nil {
				return err
			}
		}
	default:
		return fmt.Errorf("unexpected DSGA JSON delimiter")
	}
	_, err = decoder.Token()
	return err
}

func compareStructure(t *testing.T, data []byte, limit int) {
	t.Helper()
	baseline := referenceJSONLimits(data, 1<<20, limit, 1<<20, 65536)
	fields, err := checkDocument(data, 1<<20, limit, 1<<20, 65536)
	if (err == nil) != (baseline == nil) {
		t.Fatalf("acceptance mismatch at %d for %.300q: %v / %v", limit, data, err, baseline)
	}
	if err != nil {
		return
	}
	if bytes.TrimSpace(data)[0] != '{' {
		if fields != nil {
			t.Fatal("non-object indexed")
		}
		return
	}
	var values map[string]json.RawMessage
	if json.Unmarshal(data, &values) != nil || fields == nil || len(values) != len(fields) {
		t.Fatal("root object shape mismatch")
	}
	for k, raw := range values {
		if null, ok := fields[k]; !ok || null != bytes.Equal(raw, []byte("null")) {
			t.Fatalf("wrong presence/null for %q", k)
		}
	}
}

func TestDocumentIndexWireParity(t *testing.T) {
	for _, sample := range structureCorpus() {
		for _, limit := range []int{1, 2, 3, 5, 8, 33, 64, 65536} {
			compareStructure(t, []byte(sample), limit)
		}
		for i := range sample {
			compareStructure(t, []byte(sample[:i]), 128)
		}
	}
	for i := 0; i < 40; i++ {
		compareStructure(t, []byte(strings.Repeat("[", i)+"0"+strings.Repeat("]", i)), 128)
		compareStructure(t, []byte(strings.Repeat("{\"k\":", i)+"null"+strings.Repeat("}", i)), 128)
	}
}

func structureCorpus() []string {
	return []string{
		"null", "true", "-0.0e+7", "{}", "[]", "[1,2,3,[]]", "1e10000", "null null", "\xef\xbb\xbf{}",
		"{\"x\":\"\xff\"}", " \t{ \"a\" \n: null , \"b\" : true }\r\n",
		`{"s":"a\\b\",:[]{}","n":1.3e-9,"o":[{},[1,2,null,false]]}`,
		`{"a":1,"\u0061":2}`, `{"a":{"":1,"":null}}`, `[{"\ud800":1,"�":0}]`,
		`{"中":0,"\u4e2d":null}`, `{"\ud83d\ude42":1,"🙂":null}`, `{"a":[{"a":1},{"a":2}],"A":false}`,
		`[{"ok":true},0]xxx`, `{"flag":nul}`, `{"key":1,}`, `{"\\\"":"\"","\\":"\\","\t":{},"":null}`,
	}
}

func TestDocumentIndexExactNames(t *testing.T) {
	type shape struct {
		N    uint32  `json:"n"`
		V    *string `json:"v"`
		Flag bool    `json:"flag,omitempty"`
	}
	for _, s := range []string{`{"n":0,"v":null}`, `{"\u006e":0,"v":"","flag":false}`} {
		var dst shape
		if err := UnmarshalObject([]byte(s), &dst); err != nil {
			t.Fatal(err)
		}
	}
	for _, s := range []string{`{"n":0,"v":null,"flag":null}`, `{"n":0,"V":null}`, `{"n":0,"v":null,"N":1}`, `{"n":null,"v":null}`, `{"n":0}`, `{"n":0,"v":null,"\u006e":1}`, `{"n":1.5,"v":null}`} {
		var dst shape
		if UnmarshalObject([]byte(s), &dst) == nil {
			t.Fatalf("bad shape accepted: %s", s)
		}
	}
}

func TestDocumentIndexMutations(t *testing.T) {
	for _, s := range structureCorpus() {
		b := []byte(s)
		for i, old := range b {
			for _, c := range []byte("{}[],\"\\ \n:0tnx\xff") {
				b[i] = c
				compareStructure(t, b, 64)
			}
			b[i] = old
		}
	}
}

func FuzzDocumentIndexParity(f *testing.F) {
	for _, s := range structureCorpus() {
		f.Add([]byte(s), uint16(40))
	}
	f.Fuzz(func(t *testing.T, data []byte, n uint16) {
		if len(data) > 65536 {
			t.Skip()
		}
		compareStructure(t, data, 1+int(n))
	})
}

func BenchmarkObservationStructure(b *testing.B) {
	value := []byte("[" + strings.Repeat(`{"id":"x","seq":17,"values":[1,2,3],"observed":true,"error":null},`, 63) + `{"id":"z"}]`)
	for _, impl := range []struct {
		name  string
		check func([]byte, int, int, int, int) error
	}{
		{"tokens", referenceJSONLimits}, {"index", validateJSONLimits},
	} {
		b.Run(impl.name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				if err := impl.check(value, 1<<20, 65536, 1<<20, 65536); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
