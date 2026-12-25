package store

import (
	"fmt"
	"strconv"
	"strings"
	"unicode/utf8"

	"iosstore/core"
)

// PlistTypeName 返回对齐 Rust plist crate 的类型名。
func PlistTypeName(value core.Plist) string {
	switch value.Type() {
	case core.PlistBool:
		return "boolean"
	case core.PlistInteger:
		return "integer"
	case core.PlistReal:
		return "floating point"
	case core.PlistString:
		return "string"
	case core.PlistData:
		return "byte array"
	case core.PlistDate:
		return "date"
	case core.PlistArrayType:
		return "sequence"
	case core.PlistDictType:
		return "map"
	case core.PlistUID:
		return "uid"
	default:
		return "value"
	}
}

func invalidTypeErr(found, expected string) error {
	return core.Errorf("invalid type: %s, expected %s", found, expected)
}

// PlistMap 校验并返回 Plist 字典。
func PlistMap(value core.Plist) (core.PlistDict, error) {
	if value.Type() != core.PlistDictType {
		return nil, invalidTypeErr(PlistTypeName(value), "a map")
	}
	return plistDict(value), nil
}

// PlistStringField 读取可选字符串字段（缺失返回 ""）。
func PlistStringField(dict core.Plist, key string) (string, error) {
	val, ok := plistGet(dict, key)
	if !ok {
		return "", nil
	}
	s, ok := val.AsString()
	if !ok {
		return "", invalidTypeErr(PlistTypeName(val), "a string")
	}
	return s, nil
}

// PlistOptionalStringField 读取可选字符串字段。
func PlistOptionalStringField(dict core.Plist, key string) (*string, error) {
	val, ok := plistGet(dict, key)
	if !ok {
		return nil, nil
	}
	s, ok := val.AsString()
	if !ok {
		return nil, invalidTypeErr(PlistTypeName(val), "a string")
	}
	return &s, nil
}

// PlistStringOrIntField 读取字符串或整数字段（缺失返回 ""）。
func PlistStringOrIntField(dict core.Plist, key string) (string, error) {
	val, ok := plistGet(dict, key)
	if !ok {
		return "", nil
	}
	if s, ok := val.AsString(); ok {
		return s, nil
	}
	if n, ok := val.AsInteger(); ok {
		return strconv.FormatInt(n, 10), nil
	}
	return "", core.NewError("data did not match any variant of untagged enum StringOrInt")
}

// PlistI64Field 读取可选整数字段（缺失返回 0）。
func PlistI64Field(dict core.Plist, key string) (int64, error) {
	val, ok := plistGet(dict, key)
	if !ok {
		return 0, nil
	}
	n, ok := val.AsInteger()
	if !ok {
		return 0, invalidTypeErr(PlistTypeName(val), "i64")
	}
	return n, nil
}

// JSONTypeName 返回对齐 serde_json 的类型名。
func JSONTypeName(value core.JSON) string {
	switch value.Type() {
	case core.JSONNull:
		return "null"
	case core.JSONBool:
		return "boolean"
	case core.JSONInt, core.JSONUInt:
		return "integer"
	case core.JSONDouble:
		return "floating point"
	case core.JSONString:
		return "string"
	case core.JSONArrayType:
		return "sequence"
	case core.JSONObjectType:
		return "map"
	default:
		return "value"
	}
}

// JSONObjectMap 校验并返回 JSON 对象。
func JSONObjectMap(value core.JSON) (core.JSONObject, error) {
	if !value.IsObject() {
		return nil, invalidTypeErr(JSONTypeName(value), "a map")
	}
	return jsonObj(value), nil
}

func jsonPresent(obj core.JSON, key string) (core.JSON, bool) {
	v, ok := jsonGet(obj, key)
	if !ok || v.IsNull() {
		return core.JSON{}, false
	}
	return v, true
}

// JSONStringField 读取可选/可空字符串字段。
func JSONStringField(obj core.JSON, key string) (string, error) {
	v, ok := jsonPresent(obj, key)
	if !ok {
		return "", nil
	}
	s, ok := v.AsString()
	if !ok {
		return "", invalidTypeErr(JSONTypeName(v), "a string")
	}
	return s, nil
}

// JSONI64Field 读取可选/可空 int64 字段。
func JSONI64Field(obj core.JSON, key string) (int64, error) {
	v, ok := jsonPresent(obj, key)
	if !ok {
		return 0, nil
	}
	if !v.IsInteger() {
		return 0, invalidTypeErr(JSONTypeName(v), "i64")
	}
	n, ok := v.AsI64()
	if !ok {
		return 0, core.NewError("invalid value: integer, expected i64")
	}
	return n, nil
}

// JSONU64Field 读取可选/可空 uint64 字段。
func JSONU64Field(obj core.JSON, key string) (uint64, error) {
	v, ok := jsonPresent(obj, key)
	if !ok {
		return 0, nil
	}
	if !v.IsInteger() {
		return 0, invalidTypeErr(JSONTypeName(v), "usize")
	}
	n, ok := v.AsU64()
	if !ok {
		return 0, core.NewError("invalid value: integer, expected usize")
	}
	return n, nil
}

// JSONF64Field 读取可选/可空 float64 字段。
func JSONF64Field(obj core.JSON, key string) (float64, error) {
	v, ok := jsonPresent(obj, key)
	if !ok {
		return 0, nil
	}
	if !v.IsNumber() {
		return 0, invalidTypeErr(JSONTypeName(v), "f64")
	}
	n, ok := v.AsF64()
	if !ok {
		return 0, invalidTypeErr(JSONTypeName(v), "f64")
	}
	return n, nil
}

// JSONRequired 读取必填字段。
func JSONRequired(obj core.JSON, key string) (core.JSON, error) {
	v, ok := jsonGet(obj, key)
	if !ok {
		return core.JSON{}, core.Errorf("missing field `%s`", key)
	}
	return v, nil
}

// JSONRequiredString 读取必填字符串字段。
func JSONRequiredString(obj core.JSON, key string) (string, error) {
	v, err := JSONRequired(obj, key)
	if err != nil {
		return "", err
	}
	s, ok := v.AsString()
	if !ok {
		return "", invalidTypeErr(JSONTypeName(v), "a string")
	}
	return s, nil
}

// JSONRequiredU64 读取必填 uint64 字段。
func JSONRequiredU64(obj core.JSON, key string) (uint64, error) {
	v, err := JSONRequired(obj, key)
	if err != nil {
		return 0, err
	}
	if !v.IsInteger() {
		return 0, invalidTypeErr(JSONTypeName(v), "u64")
	}
	n, ok := v.AsU64()
	if !ok {
		return 0, core.NewError("invalid value: integer, expected u64")
	}
	return n, nil
}

// JSONRequiredBool 读取必填布尔字段。
func JSONRequiredBool(obj core.JSON, key string) (bool, error) {
	v, err := JSONRequired(obj, key)
	if err != nil {
		return false, err
	}
	b, ok := v.AsBool()
	if !ok {
		return false, invalidTypeErr(JSONTypeName(v), "a boolean")
	}
	return b, nil
}

func isUnicodeWhitespace(r rune) bool {
	return (r >= 0x09 && r <= 0x0d) || r == 0x20 || r == 0x85 || r == 0xa0 ||
		r == 0x1680 || (r >= 0x2000 && r <= 0x200a) || r == 0x2028 || r == 0x2029 ||
		r == 0x202f || r == 0x205f || r == 0x3000
}

// RustDebugStr 格式化字符串为 Rust `{:?}` 风格。
func RustDebugStr(text string) string {
	var b strings.Builder
	b.Grow(len(text) + 2)
	b.WriteByte('"')
	for i := 0; i < len(text); {
		r, size := utf8.DecodeRuneInString(text[i:])
		switch r {
		case '"':
			b.WriteString(`\"`)
		case '\\':
			b.WriteString(`\\`)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		case 0:
			b.WriteString(`\0`)
		default:
			if r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) {
				fmt.Fprintf(&b, `\u{%x}`, r)
			} else {
				b.WriteString(text[i : i+size])
			}
		}
		i += size
	}
	b.WriteByte('"')
	return b.String()
}

// ValidHeaderValue 检查 HTTP header value 是否合法（bytes >= 0x20 且 != 0x7f，或 '\t'）。
func ValidHeaderValue(value string) bool {
	for i := 0; i < len(value); i++ {
		b := value[i]
		if !((b >= 0x20 && b != 0x7f) || b == '\t') {
			return false
		}
	}
	return true
}

// GuidFor 将 6 字节硬件 ID 编码为大写十六进制 GUID 字符串。
func GuidFor(hardwareID [6]byte) string {
	return fmt.Sprintf("%02X%02X%02X%02X%02X%02X",
		hardwareID[0], hardwareID[1], hardwareID[2], hardwareID[3], hardwareID[4], hardwareID[5])
}

// TrimUnicode 按 Unicode White_Space 去除首尾空白。
func TrimUnicode(text string) string {
	start := 0
	for start < len(text) {
		r, size := utf8.DecodeRuneInString(text[start:])
		if !isUnicodeWhitespace(r) {
			break
		}
		start += size
	}
	end := len(text)
	for end > start {
		r, size := utf8.DecodeLastRuneInString(text[start:end])
		if !isUnicodeWhitespace(r) {
			break
		}
		end -= size
	}
	return text[start:end]
}

// CollapseWhitespace 按 Unicode White_Space 折叠空白为单个 ASCII 空格。
func CollapseWhitespace(text string) string {
	var b strings.Builder
	pendingSpace := false
	for i := 0; i < len(text); {
		r, size := utf8.DecodeRuneInString(text[i:])
		if isUnicodeWhitespace(r) {
			pendingSpace = b.Len() > 0
		} else {
			if pendingSpace {
				b.WriteByte(' ')
				pendingSpace = false
			}
			b.WriteString(text[i : i+size])
		}
		i += size
	}
	return b.String()
}

// UTF8CharCount 统计 UTF-8 字符串中的标量值数量。
func UTF8CharCount(text string) int {
	count := 0
	for i := 0; i < len(text); i++ {
		if (text[i] & 0xc0) != 0x80 {
			count++
		}
	}
	return count
}

// ParseRustU64 解析 Rust u64::from_str 格式（可选前导 '+'，其余全 ASCII 数字）。
func ParseRustU64(text string) (uint64, bool) {
	if strings.HasPrefix(text, "+") {
		text = text[1:]
	}
	if len(text) == 0 {
		return 0, false
	}
	for i := 0; i < len(text); i++ {
		if text[i] < '0' || text[i] > '9' {
			return 0, false
		}
	}
	v, err := strconv.ParseUint(text, 10, 64)
	if err != nil {
		return 0, false
	}
	return v, true
}

// RequireU64 解析 uint64 并在失败时附加上下文。
func RequireU64(text, context string) (uint64, error) {
	v, ok := ParseRustU64(text)
	if !ok {
		msg := "invalid digit found in string"
		if text == "" {
			msg = "cannot parse integer from empty string"
		}
		return 0, core.NewError(msg).Context(context)
	}
	return v, nil
}
