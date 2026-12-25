package core

import (
	"bytes"
	"encoding/binary"
	"encoding/xml"
	"fmt"
	"io"
	"math"
	"sort"
	"strconv"
	"strings"
)

// PlistType 表示 Property List 节点类型。
type PlistType int

const (
	PlistBool PlistType = iota
	PlistInteger
	PlistReal
	PlistString
	PlistData
	PlistDate
	PlistArrayType
	PlistDictType
	PlistUID
)

// PlistDateValue 表示 Apple 参考时间（2001-01-01T00:00:00Z）以来的秒数。
type PlistDateValue struct {
	SecondsSince2001 float64
}

const appleEpochOffsetSeconds = 978307200 // 2001-01-01T00:00:00Z in Unix seconds

type PlistMember struct {
	Key   string
	Value Plist
}

type PlistArray []Plist
type PlistDict []PlistMember

// Plist 表示 Apple Property List 值（支持 XML 和 bplist00 二进制格式）。
type Plist struct {
	typ  PlistType
	b    bool
	i    int64
	f    float64
	s    string
	data []byte
	date PlistDateValue
	uid  uint64
	arr  PlistArray
	dict PlistDict
}

func PlistBoolValue(v bool) Plist            { return Plist{typ: PlistBool, b: v} }
func PlistIntValue(v int64) Plist            { return Plist{typ: PlistInteger, i: v} }
func PlistRealValue(v float64) Plist         { return Plist{typ: PlistReal, f: v} }
func PlistStringValue(v string) Plist        { return Plist{typ: PlistString, s: v} }
func PlistDataValue(v []byte) Plist          { return Plist{typ: PlistData, data: append([]byte(nil), v...)} }
func PlistDateFromApple(sec float64) Plist   { return Plist{typ: PlistDate, date: PlistDateValue{SecondsSince2001: sec}} }
func PlistUIDValue(v uint64) Plist           { return Plist{typ: PlistUID, uid: v} }
func PlistArrayValue(items ...Plist) Plist   { return Plist{typ: PlistArrayType, arr: append(PlistArray(nil), items...)} }
func PlistDictValue(members ...PlistMember) Plist {
	p := Plist{typ: PlistDictType, dict: make(PlistDict, 0, len(members))}
	for _, m := range members {
		p.Set(m.Key, m.Value)
	}
	return p
}

func (p Plist) Type() PlistType { return p.typ }

func (p Plist) AsBool() (bool, bool) {
	if p.typ != PlistBool {
		return false, false
	}
	return p.b, true
}

func (p Plist) AsInteger() (int64, bool) {
	if p.typ != PlistInteger {
		return 0, false
	}
	return p.i, true
}

func (p Plist) AsUnsigned() (uint64, bool) {
	if p.typ != PlistInteger || p.i < 0 {
		return 0, false
	}
	return uint64(p.i), true
}

func (p Plist) AsReal() (float64, bool) {
	switch p.typ {
	case PlistReal:
		return p.f, true
	case PlistInteger:
		return float64(p.i), true
	default:
		return 0, false
	}
}

func (p Plist) AsString() (string, bool) {
	if p.typ != PlistString {
		return "", false
	}
	return p.s, true
}

func (p Plist) AsData() ([]byte, bool) {
	if p.typ != PlistData {
		return nil, false
	}
	return p.data, true
}

func (p Plist) AsDate() (PlistDateValue, bool) {
	if p.typ != PlistDate {
		return PlistDateValue{}, false
	}
	return p.date, true
}

func (p Plist) AsUID() (uint64, bool) {
	if p.typ != PlistUID {
		return 0, false
	}
	return p.uid, true
}

func (p Plist) AsArray() (PlistArray, bool) {
	if p.typ != PlistArrayType {
		return nil, false
	}
	return p.arr, true
}

func (p Plist) AsDict() (PlistDict, bool) {
	if p.typ != PlistDictType {
		return nil, false
	}
	return p.dict, true
}

func (p *Plist) Get(key string) *Plist {
	if p == nil || p.typ != PlistDictType {
		return nil
	}
	for i := range p.dict {
		if p.dict[i].Key == key {
			return &p.dict[i].Value
		}
	}
	return nil
}

func (p *Plist) Set(key string, value Plist) {
	if p.typ != PlistDictType {
		p.typ = PlistDictType
		p.dict = nil
	}
	for i := range p.dict {
		if p.dict[i].Key == key {
			p.dict[i].Value = value
			return
		}
	}
	p.dict = append(p.dict, PlistMember{Key: key, Value: value})
}

func (p *Plist) Remove(key string) bool {
	if p.typ != PlistDictType {
		return false
	}
	for i := range p.dict {
		if p.dict[i].Key == key {
			p.dict = append(p.dict[:i], p.dict[i+1:]...)
			return true
		}
	}
	return false
}

func (p Plist) StringOrInt(key string) string {
	for i := range p.dict {
		if p.dict[i].Key == key {
			v := p.dict[i].Value
			switch v.typ {
			case PlistString:
				return v.s
			case PlistInteger:
				return strconv.FormatInt(v.i, 10)
			}
			return ""
		}
	}
	return ""
}

func (p Plist) Equal(o Plist) bool {
	if p.typ != o.typ {
		return false
	}
	switch p.typ {
	case PlistBool:
		return p.b == o.b
	case PlistInteger:
		return p.i == o.i
	case PlistReal:
		return math.Float64bits(p.f) == math.Float64bits(o.f)
	case PlistString:
		return p.s == o.s
	case PlistData:
		return bytes.Equal(p.data, o.data)
	case PlistDate:
		return math.Float64bits(p.date.SecondsSince2001) == math.Float64bits(o.date.SecondsSince2001)
	case PlistUID:
		return p.uid == o.uid
	case PlistArrayType:
		if len(p.arr) != len(o.arr) {
			return false
		}
		for i := range p.arr {
			if !p.arr[i].Equal(o.arr[i]) {
				return false
			}
		}
		return true
	case PlistDictType:
		if len(p.dict) != len(o.dict) {
			return false
		}
		for i := range p.dict {
			if p.dict[i].Key != o.dict[i].Key || !p.dict[i].Value.Equal(o.dict[i].Value) {
				return false
			}
		}
		return true
	default:
		return false
	}
}

// --- JSON 桥接 ---

func PlistFromJSON(j JSON) (Plist, error) {
	switch j.typ {
	case JSONNull:
		// JSON null 映射为空字符串 ""
		return PlistStringValue(""), nil
	case JSONBool:
		return PlistBoolValue(j.b), nil
	case JSONInt:
		return PlistIntValue(j.i), nil
	case JSONUInt:
		return PlistIntValue(int64(j.u)), nil
	case JSONDouble:
		return PlistRealValue(j.f), nil
	case JSONString:
		return PlistStringValue(j.s), nil
	case JSONArrayType:
		arr := make(PlistArray, len(j.arr))
		for i, item := range j.arr {
			v, err := PlistFromJSON(item)
			if err != nil {
				return Plist{}, err
			}
			arr[i] = v
		}
		return Plist{typ: PlistArrayType, arr: arr}, nil
	case JSONObjectType:
		dict := make(PlistDict, 0, len(j.obj))
		for _, m := range j.obj {
			v, err := PlistFromJSON(m.Value)
			if err != nil {
				return Plist{}, err
			}
			dict = append(dict, PlistMember{Key: m.Key, Value: v})
		}
		sort.SliceStable(dict, func(i, k int) bool { return dict[i].Key < dict[k].Key })
		return Plist{typ: PlistDictType, dict: dict}, nil
	default:
		return Plist{}, NewError("unsupported JSON value")
	}
}

func (p Plist) ToJSON() JSON {
	switch p.typ {
	case PlistBool:
		return JSONBoolValue(p.b)
	case PlistInteger:
		return JSONIntValue(p.i)
	case PlistReal:
		return JSONDoubleValue(p.f)
	case PlistString:
		return JSONStringValue(p.s)
	case PlistData:
		return JSONStringValue(Base64Encode(p.data))
	case PlistDate:
		sec := p.date.SecondsSince2001 + float64(appleEpochOffsetSeconds)
		unixSec := int64(math.Floor(sec))
		nanos := int32(math.Round((sec - float64(unixSec)) * 1e9))
		if nanos >= 1_000_000_000 {
			unixSec++
			nanos -= 1_000_000_000
		}
		return JSONStringValue(FormatRFC3339(Timestamp{Seconds: unixSec, Nanos: nanos}, 9, 0, true))
	case PlistUID:
		return JSONUIntValue(p.uid)
	case PlistArrayType:
		arr := make(JSONArray, len(p.arr))
		for i, item := range p.arr {
			arr[i] = item.ToJSON()
		}
		return JSON{typ: JSONArrayType, arr: arr}
	case PlistDictType:
		obj := make(JSONObject, len(p.dict))
		for i, m := range p.dict {
			obj[i] = JSONMember{Key: m.Key, Value: m.Value.ToJSON()}
		}
		return JSON{typ: JSONObjectType, obj: obj}
	default:
		return JSONNullValue()
	}
}

// --- 解析入口 ---

var bplistMagic = []byte("bplist00")

func ParsePlist(data []byte) (Plist, error) {
	if len(data) < 8 {
		return Plist{}, NewError("unexpected end of plist data")
	}
	if bytes.Equal(data[:8], bplistMagic) {
		return ParsePlistBinary(data)
	}
	return ParsePlistXML(data)
}

// --- XML Plist 解析 ---

func ParsePlistXML(data []byte) (Plist, error) {
	dec := xml.NewDecoder(bytes.NewReader(data))
	dec.Strict = true
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			return Plist{}, NewError("unexpected end of XML plist")
		}
		if err != nil {
			return Plist{}, Errorf("invalid XML plist: %s", err.Error())
		}
		if se, ok := tok.(xml.StartElement); ok {
			if se.Name.Local != "plist" {
				return Plist{}, Errorf("expected <plist> root element, found <%s>", se.Name.Local)
			}
			val, found, err := parseXMLPlistChild(dec)
			if err != nil {
				return Plist{}, err
			}
			if !found {
				return Plist{}, NewError("empty <plist> element")
			}
			return val, nil
		}
	}
}

func parseXMLPlistChild(dec *xml.Decoder) (Plist, bool, error) {
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			return Plist{}, false, nil
		}
		if err != nil {
			return Plist{}, false, Errorf("invalid XML plist: %s", err.Error())
		}
		switch t := tok.(type) {
		case xml.StartElement:
			v, err := parseXMLPlistElement(dec, t.Name.Local)
			return v, true, err
		case xml.EndElement:
			if t.Name.Local == "plist" || t.Name.Local == "array" || t.Name.Local == "dict" {
				return Plist{}, false, nil
			}
		}
	}
}

func readXMLText(dec *xml.Decoder, endName string) (string, error) {
	var b strings.Builder
	for {
		tok, err := dec.Token()
		if err != nil {
			return "", Errorf("invalid XML plist: %s", err.Error())
		}
		switch t := tok.(type) {
		case xml.CharData:
			b.Write(t)
		case xml.EndElement:
			if t.Name.Local != endName {
				return "", Errorf("expected </%s>, found </%s>", endName, t.Name.Local)
			}
			return b.String(), nil
		default:
			return "", Errorf("unexpected token inside <%s>", endName)
		}
	}
}

func parseXMLPlistElement(dec *xml.Decoder, name string) (Plist, error) {
	switch name {
	case "true":
		if _, err := readXMLText(dec, "true"); err != nil {
			return Plist{}, err
		}
		return PlistBoolValue(true), nil
	case "false":
		if _, err := readXMLText(dec, "false"); err != nil {
			return Plist{}, err
		}
		return PlistBoolValue(false), nil
	case "string":
		s, err := readXMLText(dec, "string")
		if err != nil {
			return Plist{}, err
		}
		return PlistStringValue(s), nil
	case "integer":
		s, err := readXMLText(dec, "integer")
		if err != nil {
			return Plist{}, err
		}
		s = TrimASCII(s)
		if v, err := strconv.ParseInt(s, 10, 64); err == nil {
			return PlistIntValue(v), nil
		}
		if u, err := strconv.ParseUint(s, 10, 64); err == nil {
			return PlistIntValue(int64(u)), nil
		}
		return Plist{}, Errorf("invalid integer %q", s)
	case "real":
		s, err := readXMLText(dec, "real")
		if err != nil {
			return Plist{}, err
		}
		s = TrimASCII(s)
		switch s {
		case "nan", "NaN":
			return PlistRealValue(math.NaN()), nil
		case "inf", "infinity", "+inf", "+infinity":
			return PlistRealValue(math.Inf(1)), nil
		case "-inf", "-infinity":
			return PlistRealValue(math.Inf(-1)), nil
		}
		f, err := strconv.ParseFloat(s, 64)
		if err != nil {
			return Plist{}, Errorf("invalid real %q", s)
		}
		return PlistRealValue(f), nil
	case "data":
		s, err := readXMLText(dec, "data")
		if err != nil {
			return Plist{}, err
		}
		b, err := Base64Decode(s)
		if err != nil {
			return Plist{}, err
		}
		return PlistDataValue(b), nil
	case "date":
		s, err := readXMLText(dec, "date")
		if err != nil {
			return Plist{}, err
		}
		ts, ok := ParseRFC3339(s)
		if !ok {
			return Plist{}, Errorf("invalid date %q", s)
		}
		appleSec := float64(ts.Seconds-appleEpochOffsetSeconds) + float64(ts.Nanos)/1e9
		return PlistDateFromApple(appleSec), nil
	case "array":
		arr := make(PlistArray, 0)
		for {
			item, ok, err := parseXMLPlistChild(dec)
			if err != nil {
				return Plist{}, err
			}
			if !ok {
				return Plist{typ: PlistArrayType, arr: arr}, nil
			}
			arr = append(arr, item)
		}
	case "dict":
		var dict PlistDict
		for {
			tok, err := dec.Token()
			if err != nil {
				return Plist{}, Errorf("invalid XML plist: %s", err.Error())
			}
			switch t := tok.(type) {
			case xml.EndElement:
				if t.Name.Local == "dict" {
					return Plist{typ: PlistDictType, dict: dict}, nil
				}
				return Plist{}, Errorf("unexpected </%s> inside <dict>", t.Name.Local)
			case xml.StartElement:
				if t.Name.Local != "key" {
					return Plist{}, Errorf("expected <key> inside <dict>, found <%s>", t.Name.Local)
				}
				key, err := readXMLText(dec, "key")
				if err != nil {
					return Plist{}, err
				}
				val, ok, err := parseXMLPlistChild(dec)
				if err != nil {
					return Plist{}, err
				}
				if !ok {
					return Plist{}, NewError("missing value for <key> in <dict>")
				}
				// 保留最后一个重复键的位置
				replaced := false
				for i := range dict {
					if dict[i].Key == key {
						dict[i].Value = val
						replaced = true
						break
					}
				}
				if !replaced {
					dict = append(dict, PlistMember{Key: key, Value: val})
				}
			}
		}
	default:
		return Plist{}, Errorf("unknown XML plist element <%s>", name)
	}
}

// --- XML Plist 序列化 ---

const xmlPlistHeader = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n" +
	"<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n" +
	"<plist version=\"1.0\">\n"

func escapeXMLText(out *strings.Builder, s string) {
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '<':
			out.WriteString("&lt;")
		case '>':
			out.WriteString("&gt;")
		case '&':
			out.WriteString("&amp;")
		case '"':
			out.WriteString("&quot;")
		case '\'':
			out.WriteString("&apos;")
		case '\r':
			out.WriteString("&#13;")
		default:
			out.WriteByte(s[i])
		}
	}
}

func formatPlistRealXML(v float64) string {
	switch {
	case math.IsNaN(v):
		return "nan"
	case math.IsInf(v, 1):
		return "inf"
	case math.IsInf(v, -1):
		return "-inf"
	case v == 0:
		if math.Signbit(v) {
			return "-0"
		}
		return "0"
	default:
		return strconv.FormatFloat(v, 'f', -1, 64)
	}
}

func writePlistIndent(out *strings.Builder, depth int) {
	for range depth {
		out.WriteByte('\t')
	}
}

func writePlistXMLValue(out *strings.Builder, p Plist, depth int) error {
	switch p.typ {
	case PlistBool:
		writePlistIndent(out, depth)
		if p.b {
			out.WriteString("<true/>\n")
		} else {
			out.WriteString("<false/>\n")
		}
	case PlistInteger:
		writePlistIndent(out, depth)
		out.WriteString("<integer>")
		out.WriteString(strconv.FormatInt(p.i, 10))
		out.WriteString("</integer>\n")
	case PlistReal:
		writePlistIndent(out, depth)
		out.WriteString("<real>")
		out.WriteString(formatPlistRealXML(p.f))
		out.WriteString("</real>\n")
	case PlistString:
		writePlistIndent(out, depth)
		out.WriteString("<string>")
		escapeXMLText(out, p.s)
		out.WriteString("</string>\n")
	case PlistData:
		writePlistIndent(out, depth)
		out.WriteString("<data>\n")
		b64 := Base64Encode(p.data)
		for i := 0; i < len(b64); i += 68 {
			end := i + 68
			if end > len(b64) {
				end = len(b64)
			}
			writePlistIndent(out, depth)
			out.WriteString(b64[i:end])
			out.WriteByte('\n')
		}
		writePlistIndent(out, depth)
		out.WriteString("</data>\n")
	case PlistDate:
		writePlistIndent(out, depth)
		out.WriteString("<date>")
		sec := p.date.SecondsSince2001 + float64(appleEpochOffsetSeconds)
		unixSec := int64(math.Floor(sec))
		out.WriteString(FormatRFC3339(Timestamp{Seconds: unixSec}, 0, 0, false))
		out.WriteString("</date>\n")
	case PlistArrayType:
		writePlistIndent(out, depth)
		if len(p.arr) == 0 {
			out.WriteString("<array/>\n")
			return nil
		}
		out.WriteString("<array>\n")
		for _, item := range p.arr {
			if err := writePlistXMLValue(out, item, depth+1); err != nil {
				return err
			}
		}
		writePlistIndent(out, depth)
		out.WriteString("</array>\n")
	case PlistDictType:
		writePlistIndent(out, depth)
		if len(p.dict) == 0 {
			out.WriteString("<dict/>\n")
			return nil
		}
		out.WriteString("<dict>\n")
		for _, m := range p.dict {
			writePlistIndent(out, depth+1)
			out.WriteString("<key>")
			escapeXMLText(out, m.Key)
			out.WriteString("</key>\n")
			if err := writePlistXMLValue(out, m.Value, depth+1); err != nil {
				return err
			}
		}
		writePlistIndent(out, depth)
		out.WriteString("</dict>\n")
	case PlistUID:
		return NewError("UID values cannot be serialized as XML plist")
	}
	return nil
}

func (p Plist) ToXML() ([]byte, error) {
	var out strings.Builder
	out.WriteString(xmlPlistHeader)
	if err := writePlistXMLValue(&out, p, 0); err != nil {
		return nil, err
	}
	out.WriteString("</plist>")
	return []byte(out.String()), nil
}

// --- Binary Plist (bplist00) 解析 ---

func readBEUint(data []byte, offset, size int) (uint64, error) {
	if offset < 0 || size < 0 || offset+size > len(data) || size > 8 {
		return 0, NewError("invalid binary plist integer size")
	}
	var v uint64
	for i := range size {
		v = v<<8 | uint64(data[offset+i])
	}
	return v, nil
}

type bplistReader struct {
	data         []byte
	offsetSize   int
	refSize      int
	numObjects   uint64
	offsetTable  uint64
	visiting     map[uint64]bool
}

func (r *bplistReader) readLength(pos int, low uint8) (uint64, int, error) {
	if low != 0x0f {
		return uint64(low), pos, nil
	}
	if pos >= len(r.data) {
		return 0, 0, NewError("truncated binary plist length")
	}
	marker := r.data[pos]
	pos++
	if marker&0xf0 != 0x10 {
		return 0, 0, NewError("invalid binary plist length marker")
	}
	byteLen := 1 << (marker & 0x0f)
	if byteLen > 8 || pos+byteLen > len(r.data) {
		return 0, 0, NewError("invalid binary plist length value")
	}
	v, err := readBEUint(r.data, pos, byteLen)
	return v, pos + byteLen, err
}

func (r *bplistReader) readObject(index uint64, depth int) (Plist, error) {
	if depth > 512 {
		return Plist{}, NewError("binary plist recursion limit exceeded")
	}
	if index >= r.numObjects {
		return Plist{}, NewError("binary plist object reference out of range")
	}
	if r.visiting[index] {
		return Plist{}, NewError("circular reference in binary plist")
	}
	r.visiting[index] = true
	defer delete(r.visiting, index)

	offPos := r.offsetTable + index*uint64(r.offsetSize)
	if offPos+uint64(r.offsetSize) > uint64(len(r.data)) {
		return Plist{}, NewError("binary plist offset table out of range")
	}
	objOff, err := readBEUint(r.data, int(offPos), r.offsetSize)
	if err != nil {
		return Plist{}, err
	}
	if objOff >= uint64(len(r.data)) {
		return Plist{}, NewError("binary plist object offset out of range")
	}
	pos := int(objOff)
	marker := r.data[pos]
	pos++
	kind := marker & 0xf0
	info := marker & 0x0f

	switch kind {
	case 0x00:
		switch info {
		case 0x08:
			return PlistBoolValue(false), nil
		case 0x09:
			return PlistBoolValue(true), nil
		default:
			return Plist{}, Errorf("unsupported binary plist singleton 0x%02x", marker)
		}
	case 0x10:
		byteLen := 1 << info
		if byteLen > 16 || pos+byteLen > len(r.data) {
			return Plist{}, NewError("invalid binary plist integer")
		}
		if byteLen == 16 {
			v, err := readBEUint(r.data, pos+8, 8)
			return PlistIntValue(int64(v)), err
		}
		v, err := readBEUint(r.data, pos, byteLen)
		if err != nil {
			return Plist{}, err
		}
		return PlistIntValue(int64(v)), nil
	case 0x20:
		byteLen := 1 << info
		if byteLen == 4 && pos+4 <= len(r.data) {
			bits := binary.BigEndian.Uint32(r.data[pos : pos+4])
			return PlistRealValue(float64(math.Float32frombits(bits))), nil
		}
		if byteLen == 8 && pos+8 <= len(r.data) {
			bits := binary.BigEndian.Uint64(r.data[pos : pos+8])
			return PlistRealValue(math.Float64frombits(bits)), nil
		}
		return Plist{}, NewError("invalid binary plist real")
	case 0x30:
		if info != 0x03 || pos+8 > len(r.data) {
			return Plist{}, NewError("invalid binary plist date")
		}
		bits := binary.BigEndian.Uint64(r.data[pos : pos+8])
		return PlistDateFromApple(math.Float64frombits(bits)), nil
	case 0x40:
		length, start, err := r.readLength(pos, info)
		if err != nil || uint64(start)+length > uint64(len(r.data)) {
			return Plist{}, NewError("invalid binary plist data")
		}
		return PlistDataValue(r.data[start : start+int(length)]), nil
	case 0x50:
		length, start, err := r.readLength(pos, info)
		if err != nil || uint64(start)+length > uint64(len(r.data)) {
			return Plist{}, NewError("invalid binary plist ASCII string")
		}
		return PlistStringValue(string(r.data[start : start+int(length)])), nil
	case 0x60:
		charLen, start, err := r.readLength(pos, info)
		byteLen := charLen * 2
		if err != nil || uint64(start)+byteLen > uint64(len(r.data)) {
			return Plist{}, NewError("invalid binary plist UTF-16 string")
		}
		return PlistStringValue(decodeUTF16BE(r.data[start : start+int(byteLen)])), nil
	case 0x80:
		byteLen := int(info) + 1
		if byteLen > 8 || pos+byteLen > len(r.data) {
			return Plist{}, NewError("invalid binary plist UID")
		}
		v, err := readBEUint(r.data, pos, byteLen)
		return PlistUIDValue(v), err
	case 0xa0:
		count, start, err := r.readLength(pos, info)
		if err != nil || uint64(start)+count*uint64(r.refSize) > uint64(len(r.data)) {
			return Plist{}, NewError("invalid binary plist array")
		}
		arr := make(PlistArray, count)
		for i := range count {
			ref, err := readBEUint(r.data, start+int(i)*r.refSize, r.refSize)
			if err != nil {
				return Plist{}, err
			}
			item, err := r.readObject(ref, depth+1)
			if err != nil {
				return Plist{}, err
			}
			arr[i] = item
		}
		return Plist{typ: PlistArrayType, arr: arr}, nil
	case 0xd0:
		count, start, err := r.readLength(pos, info)
		if err != nil || uint64(start)+count*2*uint64(r.refSize) > uint64(len(r.data)) {
			return Plist{}, NewError("invalid binary plist dictionary")
		}
		dict := make(PlistDict, 0, count)
		valStart := start + int(count)*r.refSize
		for i := range count {
			kRef, err := readBEUint(r.data, start+int(i)*r.refSize, r.refSize)
			if err != nil {
				return Plist{}, err
			}
			vRef, err := readBEUint(r.data, valStart+int(i)*r.refSize, r.refSize)
			if err != nil {
				return Plist{}, err
			}
			kObj, err := r.readObject(kRef, depth+1)
			if err != nil {
				return Plist{}, err
			}
			if kObj.typ != PlistString {
				return Plist{}, NewError("binary plist dictionary key is not a string")
			}
			vObj, err := r.readObject(vRef, depth+1)
			if err != nil {
				return Plist{}, err
			}
			dict = append(dict, PlistMember{Key: kObj.s, Value: vObj})
		}
		return Plist{typ: PlistDictType, dict: dict}, nil
	default:
		return Plist{}, Errorf("unsupported binary plist object marker 0x%02x", marker)
	}
}

func decodeUTF16BE(b []byte) string {
	var out strings.Builder
	for i := 0; i+1 < len(b); i += 2 {
		u := uint16(b[i])<<8 | uint16(b[i+1])
		if u >= 0xD800 && u <= 0xDBFF && i+3 < len(b) {
			low := uint16(b[i+2])<<8 | uint16(b[i+3])
			if low >= 0xDC00 && low <= 0xDFFF {
				cp := 0x10000 + ((uint32(u-0xD800) << 10) | uint32(low-0xDC00))
				out.WriteRune(rune(cp))
				i += 2
				continue
			}
		}
		out.WriteRune(rune(u))
	}
	return out.String()
}

func ParsePlistBinary(data []byte) (Plist, error) {
	if len(data) < 40 || !bytes.Equal(data[:8], bplistMagic) {
		return Plist{}, NewError("invalid binary plist header")
	}
	trailer := data[len(data)-32:]
	offsetSize := int(trailer[6])
	refSize := int(trailer[7])
	numObjects := binary.BigEndian.Uint64(trailer[8:16])
	topObject := binary.BigEndian.Uint64(trailer[16:24])
	offsetTable := binary.BigEndian.Uint64(trailer[24:32])
	if offsetSize == 0 || offsetSize > 8 || refSize == 0 || refSize > 8 {
		return Plist{}, NewError("invalid binary plist trailer sizes")
	}
	if numObjects == 0 || topObject >= numObjects || offsetTable >= uint64(len(data)-32) {
		return Plist{}, NewError("invalid binary plist trailer values")
	}
	r := &bplistReader{
		data:        data,
		offsetSize:  offsetSize,
		refSize:     refSize,
		numObjects:  numObjects,
		offsetTable: offsetTable,
		visiting:    make(map[uint64]bool),
	}
	return r.readObject(topObject, 0)
}

// --- Binary Plist (bplist00) 序列化 ---

func bytesNeeded(v uint64) int {
	switch {
	case v <= 0xff:
		return 1
	case v <= 0xffff:
		return 2
	case v <= 0xffffffff:
		return 4
	default:
		return 8
	}
}

func appendBEUint(out *[]byte, v uint64, size int) {
	for i := size - 1; i >= 0; i-- {
		*out = append(*out, byte(v>>(8*i)))
	}
}

func appendBplistLength(out *[]byte, kind byte, length uint64) {
	if length < 0x0f {
		*out = append(*out, kind|byte(length))
		return
	}
	*out = append(*out, kind|0x0f)
	n := bytesNeeded(length)
	var log2 byte
	switch n {
	case 1:
		log2 = 0
	case 2:
		log2 = 1
	case 4:
		log2 = 2
	case 8:
		log2 = 3
	}
	*out = append(*out, 0x10|log2)
	appendBEUint(out, length, n)
}

func isASCIIString(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}

func encodeUTF16BE(s string) []byte {
	var out []byte
	for _, r := range s {
		if r <= 0xFFFF {
			out = append(out, byte(r>>8), byte(r))
		} else {
			r -= 0x10000
			hi := uint16(0xD800 + (r >> 10))
			lo := uint16(0xDC00 + (r & 0x3FF))
			out = append(out, byte(hi>>8), byte(hi), byte(lo>>8), byte(lo))
		}
	}
	return out
}

type bplistNode struct {
	typ    PlistType
	b      bool
	i      int64
	f      float64
	s      string
	data   []byte
	uid    uint64
	refs   []uint64
	valOff int // for dict: value refs start at refs[valOff:]
}

func (p Plist) ToBinary() []byte {
	var nodes []bplistNode
	var add func(val Plist) uint64
	add = func(val Plist) uint64 {
		switch val.typ {
		case PlistBool:
			idx := uint64(len(nodes))
			nodes = append(nodes, bplistNode{typ: PlistBool, b: val.b})
			return idx
		case PlistInteger:
			idx := uint64(len(nodes))
			nodes = append(nodes, bplistNode{typ: PlistInteger, i: val.i})
			return idx
		case PlistReal:
			idx := uint64(len(nodes))
			nodes = append(nodes, bplistNode{typ: PlistReal, f: val.f})
			return idx
		case PlistString:
			idx := uint64(len(nodes))
			nodes = append(nodes, bplistNode{typ: PlistString, s: UTF8Lossy(val.s)})
			return idx
		case PlistData:
			idx := uint64(len(nodes))
			nodes = append(nodes, bplistNode{typ: PlistData, data: val.data})
			return idx
		case PlistDate:
			idx := uint64(len(nodes))
			nodes = append(nodes, bplistNode{typ: PlistDate, f: val.date.SecondsSince2001})
			return idx
		case PlistUID:
			idx := uint64(len(nodes))
			nodes = append(nodes, bplistNode{typ: PlistUID, uid: val.uid})
			return idx
		case PlistArrayType:
			idx := uint64(len(nodes))
			nodes = append(nodes, bplistNode{typ: PlistArrayType})
			refs := make([]uint64, len(val.arr))
			for i, item := range val.arr {
				refs[i] = add(item)
			}
			nodes[idx].refs = refs
			return idx
		case PlistDictType:
			idx := uint64(len(nodes))
			nodes = append(nodes, bplistNode{typ: PlistDictType})
			// bplist 键按字典序输出以确保稳定
			members := append(PlistDict(nil), val.dict...)
			sort.SliceStable(members, func(i, j int) bool { return members[i].Key < members[j].Key })
			n := len(members)
			refs := make([]uint64, n*2)
			for i, m := range members {
				refs[i] = add(PlistStringValue(m.Key))
			}
			for i, m := range members {
				refs[n+i] = add(m.Value)
			}
			nodes[idx].refs = refs
			nodes[idx].valOff = n
			return idx
		default:
			idx := uint64(len(nodes))
			nodes = append(nodes, bplistNode{typ: PlistString})
			return idx
		}
	}

	topRef := add(p)
	refSize := bytesNeeded(uint64(len(nodes)))

	out := make([]byte, 0, 64+len(nodes)*16)
	out = append(out, bplistMagic...)
	offsets := make([]uint64, len(nodes))
	for i, node := range nodes {
		offsets[i] = uint64(len(out))
		switch node.typ {
		case PlistBool:
			if node.b {
				out = append(out, 0x09)
			} else {
				out = append(out, 0x08)
			}
		case PlistInteger:
			v := node.i
			if v >= 0 {
				n := bytesNeeded(uint64(v))
				switch n {
				case 1:
					out = append(out, 0x10, byte(v))
				case 2:
					out = append(out, 0x11)
					appendBEUint(&out, uint64(v), 2)
				case 4:
					out = append(out, 0x12)
					appendBEUint(&out, uint64(v), 4)
				default:
					out = append(out, 0x13)
					appendBEUint(&out, uint64(v), 8)
				}
			} else {
				out = append(out, 0x13)
				appendBEUint(&out, uint64(v), 8)
			}
		case PlistReal:
			out = append(out, 0x23)
			out = binary.BigEndian.AppendUint64(out, math.Float64bits(node.f))
		case PlistDate:
			out = append(out, 0x33)
			out = binary.BigEndian.AppendUint64(out, math.Float64bits(node.f))
		case PlistData:
			appendBplistLength(&out, 0x40, uint64(len(node.data)))
			out = append(out, node.data...)
		case PlistString:
			if isASCIIString(node.s) {
				appendBplistLength(&out, 0x50, uint64(len(node.s)))
				out = append(out, node.s...)
			} else {
				u16 := encodeUTF16BE(node.s)
				appendBplistLength(&out, 0x60, uint64(len(u16)/2))
				out = append(out, u16...)
			}
		case PlistUID:
			n := bytesNeeded(node.uid)
			out = append(out, 0x80|byte(n-1))
			appendBEUint(&out, node.uid, n)
		case PlistArrayType:
			appendBplistLength(&out, 0xa0, uint64(len(node.refs)))
			for _, ref := range node.refs {
				appendBEUint(&out, ref, refSize)
			}
		case PlistDictType:
			appendBplistLength(&out, 0xd0, uint64(node.valOff))
			for _, ref := range node.refs {
				appendBEUint(&out, ref, refSize)
			}
		}
	}

	offsetTableOffset := uint64(len(out))
	offsetSize := bytesNeeded(offsetTableOffset)
	for _, off := range offsets {
		appendBEUint(&out, off, offsetSize)
	}

	var trailer [32]byte
	trailer[6] = byte(offsetSize)
	trailer[7] = byte(refSize)
	binary.BigEndian.PutUint64(trailer[8:16], uint64(len(nodes)))
	binary.BigEndian.PutUint64(trailer[16:24], topRef)
	binary.BigEndian.PutUint64(trailer[24:32], offsetTableOffset)
	out = append(out, trailer[:]...)
	return out
}

// 防止未使用的导入警告
var _ = fmt.Sprintf
