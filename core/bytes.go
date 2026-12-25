package core

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"runtime"
	"strings"
)

// --- 大小端无检查读取 ---

func LE16(p []byte) uint16 { return binary.LittleEndian.Uint16(p) }
func LE32(p []byte) uint32 { return binary.LittleEndian.Uint32(p) }
func LE64(p []byte) uint64 { return binary.LittleEndian.Uint64(p) }
func BE16(p []byte) uint16 { return binary.BigEndian.Uint16(p) }
func BE32(p []byte) uint32 { return binary.BigEndian.Uint32(p) }
func BE64(p []byte) uint64 { return binary.BigEndian.Uint64(p) }

// --- 大小端写入 ---

func PutLE16(out *[]byte, v uint16) { *out = binary.LittleEndian.AppendUint16(*out, v) }
func PutLE32(out *[]byte, v uint32) { *out = binary.LittleEndian.AppendUint32(*out, v) }
func PutLE64(out *[]byte, v uint64) { *out = binary.LittleEndian.AppendUint64(*out, v) }
func PutBE16(out *[]byte, v uint16) { *out = binary.BigEndian.AppendUint16(*out, v) }
func PutBE32(out *[]byte, v uint32) { *out = binary.BigEndian.AppendUint32(*out, v) }
func PutBE64(out *[]byte, v uint64) { *out = binary.BigEndian.AppendUint64(*out, v) }

// --- 带边界检查读取 ---

func requireBytes(data []byte, offset, length int) error {
	if offset < 0 || length < 0 || offset > len(data) || length > len(data)-offset {
		return Errorf("truncated data: need %d bytes at offset %d, have %d", length, offset, len(data))
	}
	return nil
}

func ReadLE16(data []byte, offset int) (uint16, error) {
	if err := requireBytes(data, offset, 2); err != nil {
		return 0, err
	}
	return binary.LittleEndian.Uint16(data[offset:]), nil
}

func ReadLE32(data []byte, offset int) (uint32, error) {
	if err := requireBytes(data, offset, 4); err != nil {
		return 0, err
	}
	return binary.LittleEndian.Uint32(data[offset:]), nil
}

func ReadLE64(data []byte, offset int) (uint64, error) {
	if err := requireBytes(data, offset, 8); err != nil {
		return 0, err
	}
	return binary.LittleEndian.Uint64(data[offset:]), nil
}

func ReadBE16(data []byte, offset int) (uint16, error) {
	if err := requireBytes(data, offset, 2); err != nil {
		return 0, err
	}
	return binary.BigEndian.Uint16(data[offset:]), nil
}

func ReadBE32(data []byte, offset int) (uint32, error) {
	if err := requireBytes(data, offset, 4); err != nil {
		return 0, err
	}
	return binary.BigEndian.Uint32(data[offset:]), nil
}

func ReadBE64(data []byte, offset int) (uint64, error) {
	if err := requireBytes(data, offset, 8); err != nil {
		return 0, err
	}
	return binary.BigEndian.Uint64(data[offset:]), nil
}

func Slice(data []byte, offset, length int) ([]byte, error) {
	if err := requireBytes(data, offset, length); err != nil {
		return nil, err
	}
	return data[offset : offset+length], nil
}

func BytesEqual(a, b []byte) bool {
	return bytes.Equal(a, b)
}

// --- 十六进制编码 ---

func HexLower(data []byte) string {
	return hex.EncodeToString(data)
}

func HexUpper(data []byte) string {
	return strings.ToUpper(hex.EncodeToString(data))
}

func FromHex(text string) ([]byte, error) {
	if len(text)%2 != 0 {
		return nil, NewError("invalid hex: odd length")
	}
	out := make([]byte, len(text)/2)
	for i := range out {
		hi := hexValue(text[2*i])
		lo := hexValue(text[2*i+1])
		if hi < 0 || lo < 0 {
			return nil, NewError("invalid hex digit")
		}
		out[i] = byte(hi<<4 | lo)
	}
	return out, nil
}

func hexValue(c byte) int {
	switch {
	case c >= '0' && c <= '9':
		return int(c - '0')
	case c >= 'a' && c <= 'f':
		return int(c-'a') + 10
	case c >= 'A' && c <= 'F':
		return int(c-'A') + 10
	default:
		return -1
	}
}

// --- Base64 编码---

const base64Alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"

func Base64Encode(data []byte) string {
	if len(data) == 0 {
		return ""
	}
	out := make([]byte, 0, (len(data)+2)/3*4)
	i := 0
	for ; i+3 <= len(data); i += 3 {
		v := uint32(data[i])<<16 | uint32(data[i+1])<<8 | uint32(data[i+2])
		out = append(out,
			base64Alphabet[v>>18&63],
			base64Alphabet[v>>12&63],
			base64Alphabet[v>>6&63],
			base64Alphabet[v&63],
		)
	}
	switch len(data) - i {
	case 1:
		v := uint32(data[i]) << 16
		out = append(out, base64Alphabet[v>>18&63], base64Alphabet[v>>12&63], '=', '=')
	case 2:
		v := uint32(data[i])<<16 | uint32(data[i+1])<<8
		out = append(out, base64Alphabet[v>>18&63], base64Alphabet[v>>12&63], base64Alphabet[v>>6&63], '=')
	}
	return string(out)
}

// Base64Decode 接受标准字母表，忽略 ASCII 空白，容忍缺少 padding，拒绝非规范尾位或非法字符。
func Base64Decode(text string) ([]byte, error) {
	out := make([]byte, 0, len(text)/4*3+3)
	var acc uint32
	bits := 0
	padding := 0
	symbols := 0
	for i := 0; i < len(text); i++ {
		c := text[i]
		if c == ' ' || c == '\n' || c == '\r' || c == '\t' {
			continue
		}
		if c == '=' {
			padding++
			continue
		}
		if padding > 0 {
			return nil, NewError("invalid base64: data after padding")
		}
		var val int
		switch {
		case c >= 'A' && c <= 'Z':
			val = int(c - 'A')
		case c >= 'a' && c <= 'z':
			val = int(c-'a') + 26
		case c >= '0' && c <= '9':
			val = int(c-'0') + 52
		case c == '+':
			val = 62
		case c == '/':
			val = 63
		default:
			return nil, NewError(fmt.Sprintf("invalid base64 character 0x%02x", c))
		}
		acc = acc<<6 | uint32(val)
		bits += 6
		symbols++
		if bits >= 8 {
			bits -= 8
			out = append(out, byte(acc>>bits))
		}
	}
	if symbols%4 == 1 {
		return nil, NewError("invalid base64 length")
	}
	if padding > 2 {
		return nil, NewError("invalid base64 padding")
	}
	if bits > 0 && (acc&((1<<bits)-1)) != 0 {
		return nil, NewError("invalid base64 trailing bits")
	}
	return out, nil
}

// --- 敏感内存清理 ---

// SecureZero 尽力清零字节切片并阻止编译器优化掉清零动作。
func SecureZero(data []byte) {
	clear(data)
	runtime.KeepAlive(data)
}

// SecretBytes 封装敏感字节，提供显式 Wipe 方法。
type SecretBytes struct {
	data []byte
}

func NewSecretBytes(data []byte) *SecretBytes {
	cp := make([]byte, len(data))
	copy(cp, data)
	return &SecretBytes{data: cp}
}

func NewSecretBytesSize(size int) *SecretBytes {
	return &SecretBytes{data: make([]byte, size)}
}

func (s *SecretBytes) Bytes() []byte {
	if s == nil {
		return nil
	}
	return s.data
}

func (s *SecretBytes) Len() int {
	if s == nil {
		return 0
	}
	return len(s.data)
}

func (s *SecretBytes) Empty() bool {
	return s.Len() == 0
}

func (s *SecretBytes) Wipe() {
	if s == nil {
		return
	}
	SecureZero(s.data)
	s.data = nil
}

func (s *SecretBytes) Replace(next []byte) {
	if s == nil {
		return
	}
	SecureZero(s.data)
	cp := make([]byte, len(next))
	copy(cp, next)
	s.data = cp
}
