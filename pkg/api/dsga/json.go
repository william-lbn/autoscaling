// Package dsga 定义与Neon正式管理SQL/HTTP相同的独立协议，不把旧Monitor的Ok或
// VM传播Revision解释为内存许可。所有64位值以规范字符串传输，拒绝静默丢失字段。
package dsga

import (
	"bytes"
	"encoding/json"
	"fmt"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"unicode/utf8"
)

// Uint64的JSON只能是无符号规范十进制字符串；0是否允许由所在业务字段决定。
// 不用encoding/json的,string选项，因为还须显式拒绝前导零、符号和其他模糊表示。
type Uint64 uint64

func (v Uint64) MarshalJSON() ([]byte, error) {
	return []byte(`"` + strconv.FormatUint(uint64(v), 10) + `"`), nil
}

func (v *Uint64) UnmarshalJSON(data []byte) error {
	var text string
	if err := json.Unmarshal(data, &text); err != nil {
		return fmt.Errorf("DSGA uint64 requires a string: %w", err)
	}
	if len(text) == 0 || len(text) > 20 || (len(text) > 1 && text[0] == '0') {
		return fmt.Errorf("noncanonical DSGA uint64")
	}
	for _, b := range []byte(text) {
		if b < '0' || b > '9' {
			return fmt.Errorf("nondecimal DSGA uint64")
		}
	}
	value, err := strconv.ParseUint(text, 10, 64)
	if err != nil {
		return fmt.Errorf("DSGA uint64 exceeds its range: %w", err)
	}
	*v = Uint64(value)
	return nil
}

// UnmarshalObject供本协议的显式UnmarshalJSON使用，into必须是无方法的结构别名，
// 否则会递归调用自身。先按原始token拒绝任意层重复键，再只用RawMessage检查必填
// 与精确字段名，最后从原始字节做有类型解码；绝不经float/map归一化意图。
// 所有无omitempty的字段（包括可为null的指针）必须出现；Go默认的大小写折叠也拒绝。
// 最多64KiB/32层/2048个值节点，供有界持久状态复用；单次Resize原始入口另限制16KiB。
func UnmarshalObject(data []byte, into any) error {
	return UnmarshalObjectBounded(data, into, 64*1024, 2048)
}

type objectField struct {
	name     string
	optional bool
	nullable bool
}

type objectSchema struct {
	fields []objectField
	names  map[string]bool
}

// Schema metadata is immutable and keyed by the Go destination type. Every
// document still passes through the original byte, shape and typed checks.
var objectSchemas sync.Map

func schemaForObject(destination reflect.Type) (*objectSchema, error) {
	if cached, ok := objectSchemas.Load(destination); ok {
		return cached.(*objectSchema), nil
	}
	schema := &objectSchema{names: make(map[string]bool)}
	for i := 0; i < destination.NumField(); i++ {
		field := destination.Field(i)
		if !field.IsExported() {
			continue
		}
		tag := strings.Split(field.Tag.Get("json"), ",")
		if tag[0] == "" || tag[0] == "-" || schema.names[tag[0]] {
			return nil, fmt.Errorf("DSGA schema requires unique explicit JSON field names")
		}
		f := objectField{name: tag[0], nullable: field.Type.Kind() == reflect.Pointer || field.Type.Kind() == reflect.Slice}
		for _, flag := range tag[1:] {
			f.optional = f.optional || flag == "omitempty"
		}
		schema.fields = append(schema.fields, f)
		schema.names[f.name] = true
	}
	cached, _ := objectSchemas.LoadOrStore(destination, schema)
	return cached.(*objectSchema), nil
}

// 持久账本有多条完整历史，显式扩大对象边界；请求入口仍使用原64KiB/2048默认值。
// 上限封顶1MiB/65536个值，禁止以可配置的无限制解码破坏内存边界。
func UnmarshalObjectBounded(data []byte, into any, maxBytes, maxValues int) error {
	fields, err := checkDocument(data, maxBytes, maxValues, 1<<20, 65536)
	if err != nil {
		return err
	}
	if fields == nil {
		return fmt.Errorf("DSGA value requires an object")
	}
	destinationType := reflect.TypeOf(into)
	if destinationType == nil || destinationType.Kind() != reflect.Pointer || destinationType.Elem().Kind() != reflect.Struct {
		return fmt.Errorf("DSGA decoder requires a struct alias pointer")
	}
	if _, recursive := into.(json.Unmarshaler); recursive {
		return fmt.Errorf("DSGA decoder requires a plain struct alias without UnmarshalJSON")
	}
	schema, err := schemaForObject(destinationType.Elem())
	if err != nil {
		return err
	}
	for _, field := range schema.fields {
		null, present := fields[field.name]
		if !present && !field.optional {
			return fmt.Errorf("missing DSGA field %q", field.name)
		}
		// encoding/json会把null布尔/整数静默变成零值，Rust/C则不接受。可为null
		// 的协议字段必须显式使用指针；字节slice的null由各模型的Planned语义处理。
		if present && !field.nullable && null {
			return fmt.Errorf("nonnull DSGA field %q is null", field.name)
		}
	}
	for key := range fields {
		if !schema.names[key] {
			return fmt.Errorf("unknown DSGA field %q", key)
		}
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	decoder.DisallowUnknownFields()
	return decoder.Decode(into)
}

// 只检查有界原始JSON/任意层重复键，不把此检查当作领域回执已被核验。
func ValidateJSON(data []byte, maxBytes, maxValues int) error {
	return validateJSONLimits(data, maxBytes, maxValues, 1<<20, 65536)
}

// ValidateObservationJSON仅供显式的大型只读观测（例如存储控制器全分片聚合）。
// 保持普通控制请求ValidateJSON原有1MiB/65536值的上限，调用者不能因读聚合
// 的需要放宽写协议。此入口最多8MiB/262144值，仍使用相同的32层、重复键、
// UTF-8与尾随数据检查；返回通过不是身份/来源/完整分片的领域证明。
func ValidateObservationJSON(data []byte, maxBytes, maxValues int) error {
	return validateJSONLimits(data, maxBytes, maxValues, 8<<20, 262144)
}

func validateJSONLimits(data []byte, maxBytes, maxValues, byteLimit, valueLimit int) error {
	_, err := checkDocument(data, maxBytes, maxValues, byteLimit, valueLimit)
	return err
}

// encoding/json owns the grammar, Unicode escape handling and typed decoding.
// Walk validated bytes once for the extra protocol rules. Retain only names
// and nullness, never a second copy of each nested value or a cross-read cache.
func checkDocument(data []byte, maxBytes, maxValues, byteLimit, valueLimit int) (map[string]bool, error) {
	if maxBytes < 1 || maxBytes > byteLimit || maxValues < 1 || maxValues > valueLimit || len(data) > maxBytes || !utf8.Valid(data) {
		return nil, fmt.Errorf("invalid DSGA JSON size or UTF-8")
	}
	if !json.Valid(data) {
		return nil, fmt.Errorf("invalid DSGA JSON document")
	}
	v := documentIndex{data: data, remaining: maxValues}
	return v.value(0)
}

type documentIndex struct {
	data           []byte
	pos, remaining int
}

// All calls that expect a token are within a complete, validated document.
func (v *documentIndex) next() byte {
	for v.data[v.pos] <= ' ' {
		v.pos++
	}
	return v.data[v.pos]
}

func (v *documentIndex) quoted() ([]byte, bool) {
	start := v.pos
	v.pos++
	escaped := false
	for {
		switch v.data[v.pos] {
		case '"':
			v.pos++
			return v.data[start:v.pos], escaped
		case '\\':
			escaped = true
			v.pos++
		}
		v.pos++
	}
}

func (v *documentIndex) value(depth int) (map[string]bool, error) {
	v.remaining--
	if depth > 32 || v.remaining < 0 {
		return nil, fmt.Errorf("DSGA JSON exceeds structural limits")
	}
	switch v.next() {
	case '{':
		v.pos++
		fields := make(map[string]bool)
		for v.next() != '}' {
			if len(fields) > 0 {
				v.pos++
				v.next()
			} // comma
			raw, escaped := v.quoted()
			var key string
			if escaped {
				if err := json.Unmarshal(raw, &key); err != nil {
					return nil, err
				}
			} else {
				key = string(raw[1 : len(raw)-1])
			}
			if _, ok := fields[key]; ok {
				return nil, fmt.Errorf("duplicate DSGA field %q", key)
			}
			v.next()
			v.pos++ // colon
			fields[key] = v.next() == 'n'
			if _, err := v.value(depth + 1); err != nil {
				return nil, err
			}
		}
		v.pos++
		return fields, nil
	case '[':
		v.pos++
		for v.next() != ']' {
			if _, err := v.value(depth + 1); err != nil {
				return nil, err
			}
			if v.next() == ',' {
				v.pos++
			}
		}
		v.pos++
	case '"':
		v.quoted()
	default:
		for v.pos < len(v.data) {
			b := v.data[v.pos]
			if b <= ' ' || b == ',' || b == ']' || b == '}' {
				break
			}
			v.pos++
		}
	}
	return nil, nil
}
