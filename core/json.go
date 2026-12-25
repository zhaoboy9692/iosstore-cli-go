package core

import (
	"fmt"
	"math"
	"sort"
	"strconv"
	"strings"
)

// JSONType 表示 JSON 节点类型。
type JSONType int

const (
	JSONNull JSONType = iota
	JSONBool
	JSONInt
	JSONUInt
	JSONDouble
	JSONString
	JSONArrayType
	JSONObjectType
)

// JSONMember 表示有序 JSON 对象中的一个键值对。
type JSONMember struct {
	Key   string
	Value JSON
}

// JSONArray 是 JSON 数组。
type JSONArray []JSON

// JSONObject 是保持插入顺序且 key 唯一的 JSON 对象。
type JSONObject []JSONMember

// JSON 是保持对象键插入顺序的 JSON 值（对齐 serde_json::Value + preserve_order）。
type JSON struct {
	typ     JSONType
	b       bool
	i       int64
	u       uint64
	f       float64
	s       string
	arr     JSONArray
	obj     JSONObject
}

func JSONNullValue() JSON           { return JSON{typ: JSONNull} }
func JSONBoolValue(v bool) JSON     { return JSON{typ: JSONBool, b: v} }
func JSONIntValue(v int64) JSON     { return JSON{typ: JSONInt, i: v} }
func JSONUIntValue(v uint64) JSON   { return JSON{typ: JSONUInt, u: v} }
func JSONDoubleValue(v float64) JSON { return JSON{typ: JSONDouble, f: v} }
func JSONStringValue(v string) JSON { return JSON{typ: JSONString, s: v} }
func JSONArrayValue(items ...JSON) JSON {
	arr := make(JSONArray, len(items))
	copy(arr, items)
	return JSON{typ: JSONArrayType, arr: arr}
}
func JSONObjectValue(members ...JSONMember) JSON {
	j := JSON{typ: JSONObjectType, obj: make(JSONObject, 0, len(members))}
	for _, m := range members {
		_ = j.Set(m.Key, m.Value)
	}
	return j
}

func (j JSON) Type() JSONType { return j.typ }
func (j JSON) IsNull() bool   { return j.typ == JSONNull }
func (j JSON) IsBool() bool   { return j.typ == JSONBool }
func (j JSON) IsNumber() bool { return j.typ == JSONInt || j.typ == JSONUInt || j.typ == JSONDouble }
func (j JSON) IsInteger() bool {
	return j.typ == JSONInt || j.typ == JSONUInt
}
func (j JSON) IsString() bool { return j.typ == JSONString }
func (j JSON) IsArray() bool  { return j.typ == JSONArrayType }
func (j JSON) IsObject() bool { return j.typ == JSONObjectType }

func (j JSON) AsBool() (bool, bool) {
	if j.typ != JSONBool {
		return false, false
	}
	return j.b, true
}

func (j JSON) AsI64() (int64, bool) {
	switch j.typ {
	case JSONInt:
		return j.i, true
	case JSONUInt:
		if j.u <= math.MaxInt64 {
			return int64(j.u), true
		}
		return 0, false
	default:
		return 0, false
	}
}

func (j JSON) AsU64() (uint64, bool) {
	switch j.typ {
	case JSONUInt:
		return j.u, true
	case JSONInt:
		if j.i >= 0 {
			return uint64(j.i), true
		}
		return 0, false
	default:
		return 0, false
	}
}

func (j JSON) AsF64() (float64, bool) {
	switch j.typ {
	case JSONDouble:
		return j.f, true
	case JSONInt:
		return float64(j.i), true
	case JSONUInt:
		return float64(j.u), true
	default:
		return 0, false
	}
}

func (j JSON) AsString() (string, bool) {
	if j.typ != JSONString {
		return "", false
	}
	return j.s, true
}

func (j JSON) AsArray() (JSONArray, bool) {
	if j.typ != JSONArrayType {
		return nil, false
	}
	return j.arr, true
}

func (j JSON) AsObject() (JSONObject, bool) {
	if j.typ != JSONObjectType {
		return nil, false
	}
	return j.obj, true
}

func (j JSON) Str(fallback string) string {
	if j.typ == JSONString {
		return j.s
	}
	return fallback
}

func (j JSON) I64(fallback int64) int64 {
	if v, ok := j.AsI64(); ok {
		return v
	}
	return fallback
}

func (j JSON) Boolean(fallback bool) bool {
	if j.typ == JSONBool {
		return j.b
	}
	return fallback
}

func (j *JSON) Get(key string) *JSON {
	if j == nil || j.typ != JSONObjectType {
		return nil
	}
	for i := range j.obj {
		if j.obj[i].Key == key {
			return &j.obj[i].Value
		}
	}
	return nil
}

func (j JSON) GetValue(key string) JSON {
	if j.typ != JSONObjectType {
		return JSONNullValue()
	}
	for i := range j.obj {
		if j.obj[i].Key == key {
			return j.obj[i].Value
		}
	}
	return JSONNullValue()
}

func (j JSON) At(index int) JSON {
	if j.typ != JSONArrayType || index < 0 || index >= len(j.arr) {
		return JSONNullValue()
	}
	return j.arr[index]
}

func (j JSON) Contains(key string) bool {
	if j.typ != JSONObjectType {
		return false
	}
	for i := range j.obj {
		if j.obj[i].Key == key {
			return true
		}
	}
	return false
}

func (j *JSON) Set(key string, value JSON) error {
	if j.typ == JSONNull {
		j.typ = JSONObjectType
	}
	if j.typ != JSONObjectType {
		return Errorf("cannot set key on JSON %s", jsonTypeName(j.typ))
	}
	for i := range j.obj {
		if j.obj[i].Key == key {
			j.obj[i].Value = value
			return nil
		}
	}
	j.obj = append(j.obj, JSONMember{Key: key, Value: value})
	return nil
}

func (j *JSON) Remove(key string) bool {
	if j.typ != JSONObjectType {
		return false
	}
	for i := range j.obj {
		if j.obj[i].Key == key {
			j.obj = append(j.obj[:i], j.obj[i+1:]...)
			return true
		}
	}
	return false
}

func (j *JSON) Push(value JSON) error {
	if j.typ == JSONNull {
		j.typ = JSONArrayType
	}
	if j.typ != JSONArrayType {
		return Errorf("cannot push onto JSON %s", jsonTypeName(j.typ))
	}
	j.arr = append(j.arr, value)
	return nil
}

func (j JSON) Len() int {
	switch j.typ {
	case JSONArrayType:
		return len(j.arr)
	case JSONObjectType:
		return len(j.obj)
	default:
		return 0
	}
}

func (j *JSON) SortAllObjects() {
	switch j.typ {
	case JSONArrayType:
		for i := range j.arr {
			j.arr[i].SortAllObjects()
		}
	case JSONObjectType:
		sort.SliceStable(j.obj, func(i, k int) bool {
			return j.obj[i].Key < j.obj[k].Key
		})
		for i := range j.obj {
			j.obj[i].Value.SortAllObjects()
		}
	}
}

func (j JSON) Clone() JSON {
	switch j.typ {
	case JSONArrayType:
		arr := make(JSONArray, len(j.arr))
		for i := range j.arr {
			arr[i] = j.arr[i].Clone()
		}
		return JSON{typ: JSONArrayType, arr: arr}
	case JSONObjectType:
		obj := make(JSONObject, len(j.obj))
		for i := range j.obj {
			obj[i] = JSONMember{Key: j.obj[i].Key, Value: j.obj[i].Value.Clone()}
		}
		return JSON{typ: JSONObjectType, obj: obj}
	default:
		return j
	}
}

// Equal 按 serde_json::Value 语义判等：整数按数值比较，浮点与整数永不相等，对象忽略键顺序。
func (j JSON) Equal(o JSON) bool {
	if j.IsInteger() && o.IsInteger() {
		a, okA := j.AsI64()
		b, okB := o.AsI64()
		if okA && okB {
			return a == b
		}
		ua, okUA := j.AsU64()
		ub, okUB := o.AsU64()
		return okUA && okUB && ua == ub
	}
	if j.typ != o.typ {
		return false
	}
	switch j.typ {
	case JSONNull:
		return true
	case JSONBool:
		return j.b == o.b
	case JSONDouble:
		return j.f == o.f
	case JSONString:
		return j.s == o.s
	case JSONArrayType:
		if len(j.arr) != len(o.arr) {
			return false
		}
		for i := range j.arr {
			if !j.arr[i].Equal(o.arr[i]) {
				return false
			}
		}
		return true
	case JSONObjectType:
		if len(j.obj) != len(o.obj) {
			return false
		}
		for _, m := range j.obj {
			found := false
			for _, om := range o.obj {
				if om.Key == m.Key {
					if !m.Value.Equal(om.Value) {
						return false
					}
					found = true
					break
				}
			}
			if !found {
				return false
			}
		}
		return true
	default:
		return false
	}
}

func jsonTypeName(t JSONType) string {
	switch t {
	case JSONNull:
		return "null"
	case JSONBool:
		return "boolean"
	case JSONInt, JSONUInt, JSONDouble:
		return "number"
	case JSONString:
		return "string"
	case JSONArrayType:
		return "array"
	case JSONObjectType:
		return "object"
	default:
		return "value"
	}
}

// --- 序列化（对齐 serde_json 1.0.154）---

func appendJSONQuoted(out *strings.Builder, text string) {
	const hexChars = "0123456789abcdef"
	out.WriteByte('"')
	start := 0
	for i := 0; i < len(text); i++ {
		c := text[i]
		var esc byte
		switch {
		case c == '"':
			esc = '"'
		case c == '\\':
			esc = '\\'
		case c < 0x20:
			switch c {
			case '\b':
				esc = 'b'
			case '\t':
				esc = 't'
			case '\n':
				esc = 'n'
			case '\f':
				esc = 'f'
			case '\r':
				esc = 'r'
			default:
				esc = 'u'
			}
		}
		if esc == 0 {
			continue
		}
		out.WriteString(text[start:i])
		out.WriteByte('\\')
		out.WriteByte(esc)
		if esc == 'u' {
			out.WriteString("00")
			out.WriteByte(hexChars[c>>4])
			out.WriteByte(hexChars[c&0xf])
		}
		start = i + 1
	}
	out.WriteString(text[start:])
	out.WriteByte('"')
}

func JSONQuote(text string) string {
	var out strings.Builder
	appendJSONQuoted(&out, text)
	return out.String()
}

func appendJSONDouble(out *strings.Builder, value float64) {
	if math.IsNaN(value) || math.IsInf(value, 0) {
		out.WriteString("null")
		return
	}
	if math.Signbit(value) {
		out.WriteByte('-')
	}
	mag := math.Abs(value)
	if mag == 0 {
		out.WriteString("0.0")
		return
	}
	parts := DecomposeDouble(mag)
	digits := parts.Digits
	exp := parts.Exponent
	n := len(digits)
	if exp >= -5 && exp <= 15 {
		if n-1 <= exp {
			out.WriteString(digits)
			for range exp - (n - 1) {
				out.WriteByte('0')
			}
			out.WriteString(".0")
		} else if exp >= 0 {
			out.WriteString(digits[:exp+1])
			out.WriteByte('.')
			out.WriteString(digits[exp+1:])
		} else {
			out.WriteString("0.")
			for range -exp - 1 {
				out.WriteByte('0')
			}
			out.WriteString(digits)
		}
		return
	}
	out.WriteByte(digits[0])
	if n > 1 {
		out.WriteByte('.')
		out.WriteString(digits[1:])
	}
	out.WriteByte('e')
	if exp < 0 {
		out.WriteByte('-')
		out.WriteString(strconv.Itoa(-exp))
	} else {
		out.WriteByte('+')
		out.WriteString(strconv.Itoa(exp))
	}
}

type jsonDumper struct {
	out    strings.Builder
	indent int
	depth  int
}

func (d *jsonDumper) newline() {
	d.out.WriteByte('\n')
	for range d.depth * d.indent {
		d.out.WriteByte(' ')
	}
}

func (d *jsonDumper) dump(v JSON) {
	switch v.typ {
	case JSONNull:
		d.out.WriteString("null")
	case JSONBool:
		if v.b {
			d.out.WriteString("true")
		} else {
			d.out.WriteString("false")
		}
	case JSONInt:
		d.out.WriteString(strconv.FormatInt(v.i, 10))
	case JSONUInt:
		d.out.WriteString(strconv.FormatUint(v.u, 10))
	case JSONDouble:
		appendJSONDouble(&d.out, v.f)
	case JSONString:
		appendJSONQuoted(&d.out, v.s)
	case JSONArrayType:
		d.out.WriteByte('[')
		if len(v.arr) > 0 {
			d.depth++
			for i, item := range v.arr {
				if i > 0 {
					d.out.WriteByte(',')
				}
				if d.indent >= 0 {
					d.newline()
				}
				d.dump(item)
			}
			d.depth--
			if d.indent >= 0 {
				d.newline()
			}
		}
		d.out.WriteByte(']')
	case JSONObjectType:
		d.out.WriteByte('{')
		if len(v.obj) > 0 {
			d.depth++
			for i, m := range v.obj {
				if i > 0 {
					d.out.WriteByte(',')
				}
				if d.indent >= 0 {
					d.newline()
				}
				appendJSONQuoted(&d.out, m.Key)
				d.out.WriteByte(':')
				if d.indent >= 0 {
					d.out.WriteByte(' ')
				}
				d.dump(m.Value)
			}
			d.depth--
			if d.indent >= 0 {
				d.newline()
			}
		}
		d.out.WriteByte('}')
	}
}

func (j JSON) Dump() string {
	d := jsonDumper{indent: -1}
	d.dump(j)
	return d.out.String()
}

func (j JSON) DumpPretty(indent int) string {
	if indent < 0 {
		indent = 2
	}
	d := jsonDumper{indent: indent}
	d.dump(j)
	return d.out.String()
}

// --- 严格 RFC 8259 解析器（对齐 serde_json 1.0.154，最大嵌套深度 128）---

const jsonMaxDepth = 128

type jsonParser struct {
	s    string
	pos  int
	line int
	col  int
}

func (p *jsonParser) fail(msg string) error {
	return Errorf("invalid JSON: %s at line %d column %d", msg, p.line, p.col)
}

func (p *jsonParser) failEOF() error {
	return p.fail("EOF while parsing a value")
}

func (p *jsonParser) peek() (byte, bool) {
	if p.pos >= len(p.s) {
		return 0, false
	}
	return p.s[p.pos], true
}

func (p *jsonParser) next() byte {
	c := p.s[p.pos]
	p.pos++
	if c == '\n' {
		p.line++
		p.col = 0
	} else {
		p.col++
	}
	return c
}

func (p *jsonParser) skipWS() {
	for p.pos < len(p.s) {
		c := p.s[p.pos]
		if c == ' ' || c == '\t' || c == '\r' || c == '\n' {
			p.next()
		} else {
			break
		}
	}
}

func (p *jsonParser) parseValue(depth int) (JSON, error) {
	p.skipWS()
	c, ok := p.peek()
	if !ok {
		return JSONNullValue(), p.failEOF()
	}
	switch c {
	case 'n':
		return p.parseLiteral("null", JSONNullValue())
	case 't':
		return p.parseLiteral("true", JSONBoolValue(true))
	case 'f':
		return p.parseLiteral("false", JSONBoolValue(false))
	case '"':
		s, err := p.parseString()
		if err != nil {
			return JSONNullValue(), err
		}
		return JSONStringValue(s), nil
	case '[':
		if depth >= jsonMaxDepth-1 {
			return JSONNullValue(), p.fail("recursion limit exceeded")
		}
		return p.parseArray(depth + 1)
	case '{':
		if depth >= jsonMaxDepth-1 {
			return JSONNullValue(), p.fail("recursion limit exceeded")
		}
		return p.parseObject(depth + 1)
	case '-', '0', '1', '2', '3', '4', '5', '6', '7', '8', '9':
		return p.parseNumber()
	default:
		return JSONNullValue(), p.fail("expected value")
	}
}

func (p *jsonParser) parseLiteral(lit string, val JSON) (JSON, error) {
	for i := 0; i < len(lit); i++ {
		if p.pos >= len(p.s) {
			return JSONNullValue(), p.failEOF()
		}
		if p.s[p.pos] != lit[i] {
			return JSONNullValue(), p.fail("expected ident")
		}
		p.next()
	}
	return val, nil
}

func (p *jsonParser) parseHex4() (uint32, error) {
	var v uint32
	for range 4 {
		if p.pos >= len(p.s) {
			return 0, p.fail("EOF while parsing a string")
		}
		d := hexValue(p.next())
		if d < 0 {
			return 0, p.fail("invalid escape")
		}
		v = v<<4 | uint32(d)
	}
	return v, nil
}

func appendUTF8Rune(out *strings.Builder, r rune) {
	out.WriteRune(r)
}

func (p *jsonParser) parseString() (string, error) {
	if p.pos >= len(p.s) || p.s[p.pos] != '"' {
		return "", p.fail("expected string")
	}
	p.next()
	var out strings.Builder
	start := p.pos
	for p.pos < len(p.s) {
		c := p.s[p.pos]
		if c == '"' {
			out.WriteString(p.s[start:p.pos])
			p.next()
			return out.String(), nil
		}
		if c == '\\' {
			out.WriteString(p.s[start:p.pos])
			p.next()
			if p.pos >= len(p.s) {
				return "", p.fail("EOF while parsing a string")
			}
			esc := p.next()
			switch esc {
			case '"', '\\', '/':
				out.WriteByte(esc)
			case 'b':
				out.WriteByte('\b')
			case 'f':
				out.WriteByte('\f')
			case 'n':
				out.WriteByte('\n')
			case 'r':
				out.WriteByte('\r')
			case 't':
				out.WriteByte('\t')
			case 'u':
				cp, err := p.parseHex4()
				if err != nil {
					return "", err
				}
				if cp >= 0xDC00 && cp <= 0xDFFF {
					return "", p.fail("lone leading surrogate in hex escape")
				}
				if cp >= 0xD800 && cp <= 0xDBFF {
					if p.pos+2 > len(p.s) || p.s[p.pos] != '\\' || p.s[p.pos+1] != 'u' {
						return "", p.fail("unexpected end of hex escape")
					}
					p.next()
					p.next()
					low, err := p.parseHex4()
					if err != nil {
						return "", err
					}
					if low < 0xDC00 || low > 0xDFFF {
						return "", p.fail("unexpected end of hex escape")
					}
					cp = 0x10000 + (((cp - 0xD800) << 10) | (low - 0xDC00))
				}
				appendUTF8Rune(&out, rune(cp))
			default:
				return "", p.fail("invalid escape")
			}
			start = p.pos
			continue
		}
		if c < 0x20 {
			return "", p.fail("control character (\\u0000-\\u001F) found while parsing a string")
		}
		p.next()
	}
	return "", p.fail("EOF while parsing a string")
}

func (p *jsonParser) parseArray(depth int) (JSON, error) {
	p.next() // '['
	arr := make(JSONArray, 0)
	p.skipWS()
	if c, ok := p.peek(); ok && c == ']' {
		p.next()
		return JSON{typ: JSONArrayType, arr: arr}, nil
	}
	for {
		item, err := p.parseValue(depth)
		if err != nil {
			return JSONNullValue(), err
		}
		arr = append(arr, item)
		p.skipWS()
		c, ok := p.peek()
		if !ok {
			return JSONNullValue(), p.fail("EOF while parsing a list")
		}
		if c == ']' {
			p.next()
			return JSON{typ: JSONArrayType, arr: arr}, nil
		}
		if c != ',' {
			return JSONNullValue(), p.fail("expected `,` or `]`")
		}
		p.next()
		p.skipWS()
		if nc, ok := p.peek(); ok && nc == ']' {
			return JSONNullValue(), p.fail("trailing comma")
		}
	}
}

func (p *jsonParser) parseObject(depth int) (JSON, error) {
	p.next() // '{'
	obj := JSON{typ: JSONObjectType, obj: make(JSONObject, 0)}
	p.skipWS()
	if c, ok := p.peek(); ok && c == '}' {
		p.next()
		return obj, nil
	}
	for {
		p.skipWS()
		if c, ok := p.peek(); !ok {
			return JSONNullValue(), p.fail("EOF while parsing an object")
		} else if c != '"' {
			if c == '}' {
				return JSONNullValue(), p.fail("trailing comma")
			}
			return JSONNullValue(), p.fail("key must be a string")
		}
		key, err := p.parseString()
		if err != nil {
			return JSONNullValue(), err
		}
		p.skipWS()
		if c, ok := p.peek(); !ok {
			return JSONNullValue(), p.fail("EOF while parsing an object")
		} else if c != ':' {
			return JSONNullValue(), p.fail("expected `:`")
		}
		p.next()
		val, err := p.parseValue(depth)
		if err != nil {
			return JSONNullValue(), err
		}
		_ = obj.Set(key, val)
		p.skipWS()
		c, ok := p.peek()
		if !ok {
			return JSONNullValue(), p.fail("EOF while parsing an object")
		}
		if c == '}' {
			p.next()
			return obj, nil
		}
		if c != ',' {
			return JSONNullValue(), p.fail("expected `,` or `}`")
		}
		p.next()
	}
}

func (p *jsonParser) parseNumber() (JSON, error) {
	start := p.pos
	neg := false
	if c, ok := p.peek(); ok && c == '-' {
		neg = true
		p.next()
	}
	c, ok := p.peek()
	if !ok {
		return JSONNullValue(), p.fail("EOF while parsing a value")
	}
	if c == '0' {
		p.next()
	} else if c >= '1' && c <= '9' {
		p.next()
		for p.pos < len(p.s) && p.s[p.pos] >= '0' && p.s[p.pos] <= '9' {
			p.next()
		}
	} else {
		return JSONNullValue(), p.fail("invalid number")
	}
	isFloat := false
	if p.pos < len(p.s) && p.s[p.pos] == '.' {
		isFloat = true
		p.next()
		if p.pos >= len(p.s) || p.s[p.pos] < '0' || p.s[p.pos] > '9' {
			return JSONNullValue(), p.fail("invalid number")
		}
		for p.pos < len(p.s) && p.s[p.pos] >= '0' && p.s[p.pos] <= '9' {
			p.next()
		}
	}
	if p.pos < len(p.s) && (p.s[p.pos] == 'e' || p.s[p.pos] == 'E') {
		isFloat = true
		p.next()
		if p.pos < len(p.s) && (p.s[p.pos] == '+' || p.s[p.pos] == '-') {
			p.next()
		}
		if p.pos >= len(p.s) || p.s[p.pos] < '0' || p.s[p.pos] > '9' {
			return JSONNullValue(), p.fail("invalid number")
		}
		for p.pos < len(p.s) && p.s[p.pos] >= '0' && p.s[p.pos] <= '9' {
			p.next()
		}
	}
	lit := p.s[start:p.pos]
	if !isFloat {
		if lit == "-0" {
			return JSONDoubleValue(math.Copysign(0, -1)), nil
		}
		if neg {
			if v, err := strconv.ParseInt(lit, 10, 64); err == nil {
				return JSONIntValue(v), nil
			}
		} else {
			if v, err := strconv.ParseUint(lit, 10, 64); err == nil {
				return JSONUIntValue(v), nil
			}
		}
	}
	f, err := strconv.ParseFloat(lit, 64)
	if err != nil || math.IsInf(f, 0) || math.IsNaN(f) {
		return JSONNullValue(), p.fail(fmt.Sprintf("number out of range: %s", lit))
	}
	return JSONDoubleValue(f), nil
}

// ParseJSON 严格解析 RFC 8259 JSON 文档（拒绝尾随数据）。
func ParseJSON(text string) (JSON, error) {
	if !IsValidUTF8(text) {
		return JSONNullValue(), NewError("invalid JSON: invalid unicode code point")
	}
	p := jsonParser{s: text, pos: 0, line: 1, col: 0}
	val, err := p.parseValue(0)
	if err != nil {
		return JSONNullValue(), err
	}
	p.skipWS()
	if p.pos != len(p.s) {
		return JSONNullValue(), p.fail("trailing characters")
	}
	return val, nil
}
