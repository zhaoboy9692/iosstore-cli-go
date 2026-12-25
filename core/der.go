package core

import (
	"fmt"
	"math"
	"strconv"
	"strings"
)

// ASN.1 DER 通用标签常量。
const (
	DERTagBoolean         byte = 0x01
	DERTagInteger         byte = 0x02
	DERTagBitString       byte = 0x03
	DERTagOctetString     byte = 0x04
	DERTagNull            byte = 0x05
	DERTagOID             byte = 0x06
	DERTagUTF8String      byte = 0x0c
	DERTagPrintableString byte = 0x13
	DERTagIA5String       byte = 0x16
	DERTagUTCTime         byte = 0x17
	DERTagGeneralizedTime byte = 0x18
	DERTagSequence        byte = 0x30
	DERTagSet             byte = 0x31
)

// DERElement 表示一个解析后的 ASN.1 DER TLV 元素。
type DERElement struct {
	Tag     byte
	Value   []byte
	Encoded []byte
}

func (e DERElement) Constructed() bool {
	return e.Tag&0x20 != 0
}

func (e DERElement) ContextNumber() int {
	if e.Tag&0xc0 == 0x80 {
		return int(e.Tag & 0x1f)
	}
	return -1
}

// DERReader 顺序读取拼接的规范 DER TLV 流（拒绝不定长与非最小长度编码）。
type DERReader struct {
	data []byte
	pos  int
}

func NewDERReader(data []byte) *DERReader {
	return &DERReader{data: data}
}

func (r *DERReader) Empty() bool {
	return r.pos >= len(r.data)
}

func parseDERElement(data []byte, pos int) (DERElement, int, error) {
	if pos >= len(data) {
		return DERElement{}, 0, NewError("DER: unexpected end of data")
	}
	tag := data[pos]
	if tag == 0x00 {
		return DERElement{}, 0, NewError("DER: unexpected end-of-contents marker")
	}
	if tag&0x1f == 0x1f {
		return DERElement{}, 0, Errorf("DER: unsupported high tag number form (tag 0x%02x)", tag)
	}
	cursor := pos + 1
	if cursor >= len(data) {
		return DERElement{}, 0, NewError("DER: truncated length")
	}
	first := data[cursor]
	cursor++
	var length int
	if first < 0x80 {
		length = int(first)
	} else if first == 0x80 {
		return DERElement{}, 0, NewError("DER: indefinite length encoding is not allowed")
	} else {
		count := int(first & 0x7f)
		if count > 4 {
			return DERElement{}, 0, Errorf("DER: length field of %d bytes is too large", count)
		}
		if len(data)-cursor < count {
			return DERElement{}, 0, NewError("DER: truncated length")
		}
		if data[cursor] == 0 {
			return DERElement{}, 0, NewError("DER: non-minimal length encoding")
		}
		for range count {
			length = length<<8 | int(data[cursor])
			cursor++
		}
		if length < 0x80 {
			return DERElement{}, 0, NewError("DER: non-minimal length encoding")
		}
	}
	if len(data)-cursor < length {
		return DERElement{}, 0, Errorf("DER: value of tag 0x%02x (%d bytes) extends past the end of the data", tag, length)
	}
	end := cursor + length
	return DERElement{
		Tag:     tag,
		Value:   data[cursor:end],
		Encoded: data[pos:end],
	}, end, nil
}

func (r *DERReader) Next() (DERElement, error) {
	el, next, err := parseDERElement(r.data, r.pos)
	if err != nil {
		return DERElement{}, err
	}
	r.pos = next
	return el, nil
}

func (r *DERReader) Expect(tag byte) (DERElement, error) {
	el, next, err := parseDERElement(r.data, r.pos)
	if err != nil {
		return DERElement{}, err
	}
	if el.Tag != tag {
		return DERElement{}, Errorf("DER: unexpected tag 0x%02x (expected 0x%02x)", el.Tag, tag)
	}
	r.pos = next
	return el, nil
}

func (r *DERReader) Peek() (*DERElement, error) {
	if r.Empty() {
		return nil, nil
	}
	el, _, err := parseDERElement(r.data, r.pos)
	if err != nil {
		return nil, err
	}
	return &el, nil
}

func (r *DERReader) Optional(tag byte) (*DERElement, error) {
	if r.Empty() {
		return nil, nil
	}
	el, next, err := parseDERElement(r.data, r.pos)
	if err != nil {
		return nil, err
	}
	if el.Tag != tag {
		return nil, nil
	}
	r.pos = next
	return &el, nil
}

func (r *DERReader) Finish() error {
	if !r.Empty() {
		return Errorf("DER: %d bytes of trailing data", len(r.data)-r.pos)
	}
	return nil
}

// DEROIDToString 将 DER OBJECT IDENTIFIER 内容转为点分十进制字符串。
func DEROIDToString(oid []byte) (string, error) {
	if len(oid) == 0 {
		return "", NewError("DER: empty OBJECT IDENTIFIER")
	}
	if oid[len(oid)-1]&0x80 != 0 {
		return "", NewError("DER: truncated OBJECT IDENTIFIER")
	}
	var out strings.Builder
	var value uint64
	arcStart := true
	firstArc := true
	for _, b := range oid {
		if arcStart && b == 0x80 {
			return "", NewError("DER: non-minimal OBJECT IDENTIFIER arc")
		}
		if value > (math.MaxUint64 >> 7) {
			return "", NewError("DER: OBJECT IDENTIFIER arc is too large")
		}
		value = value<<7 | uint64(b&0x7f)
		arcStart = false
		if b&0x80 != 0 {
			continue
		}
		if firstArc {
			switch {
			case value < 40:
				fmt.Fprintf(&out, "0.%d", value)
			case value < 80:
				fmt.Fprintf(&out, "1.%d", value-40)
			default:
				fmt.Fprintf(&out, "2.%d", value-80)
			}
			firstArc = false
		} else {
			out.WriteByte('.')
			out.WriteString(strconv.FormatUint(value, 10))
		}
		value = 0
		arcStart = true
	}
	return out.String(), nil
}

// DERUnsignedInteger 返回去除符号位前导 0 后的无符号大端整数内容（拒绝负数与非最小编码）。
func DERUnsignedInteger(el DERElement) ([]byte, error) {
	if el.Tag != DERTagInteger && el.ContextNumber() < 0 {
		return nil, Errorf("DER: expected INTEGER, found tag 0x%02x", el.Tag)
	}
	v := el.Value
	if len(v) == 0 {
		return nil, NewError("DER: empty INTEGER")
	}
	if v[0]&0x80 != 0 {
		return nil, NewError("DER: negative INTEGER where an unsigned value is required")
	}
	if len(v) > 1 && v[0] == 0 {
		if v[1]&0x80 == 0 {
			return nil, NewError("DER: non-minimal INTEGER encoding")
		}
		return v[1:], nil
	}
	return v, nil
}

// DERBitString 返回 BIT STRING 载荷（要求 0 个 unused bits）。
func DERBitString(el DERElement) ([]byte, error) {
	if len(el.Value) == 0 {
		return nil, NewError("DER: empty BIT STRING")
	}
	if el.Value[0] != 0 {
		return nil, NewError("DER: BIT STRING has unused bits")
	}
	return el.Value[1:], nil
}

// --- 基础 DER 编码辅助 ---

func EncodeDERLength(length int) []byte {
	if length < 0x80 {
		return []byte{byte(length)}
	}
	var tmp [8]byte
	n := 0
	for v := length; v > 0; v >>= 8 {
		tmp[n] = byte(v)
		n++
	}
	out := make([]byte, 1+n)
	out[0] = 0x80 | byte(n)
	for i := range n {
		out[1+i] = tmp[n-1-i]
	}
	return out
}

func EncodeDERElement(tag byte, value []byte) []byte {
	lenBytes := EncodeDERLength(len(value))
	out := make([]byte, 0, 1+len(lenBytes)+len(value))
	out = append(out, tag)
	out = append(out, lenBytes...)
	out = append(out, value...)
	return out
}
