package core

import (
	"strconv"
	"strings"
)

func isASCIISpace(c byte) bool {
	return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f' || c == '\v'
}

func lowerASCIIChar(c byte) byte {
	if c >= 'A' && c <= 'Z' {
		return c - 'A' + 'a'
	}
	return c
}

func upperASCIIChar(c byte) byte {
	if c >= 'a' && c <= 'z' {
		return c - 'a' + 'A'
	}
	return c
}

// TrimASCII 去除首尾 ASCII 空白字符。
func TrimASCII(text string) string {
	start := 0
	end := len(text)
	for start < end && isASCIISpace(text[start]) {
		start++
	}
	for end > start && isASCIISpace(text[end-1]) {
		end--
	}
	return text[start:end]
}

// LowerASCII 仅转换 ASCII 大写字母为小写。
func LowerASCII(text string) string {
	b := []byte(text)
	for i := range b {
		b[i] = lowerASCIIChar(b[i])
	}
	return string(b)
}

// UpperASCII 仅转换 ASCII 小写字母为大写。
func UpperASCII(text string) string {
	b := []byte(text)
	for i := range b {
		b[i] = upperASCIIChar(b[i])
	}
	return string(b)
}

// IEquals 判断两个字符串在 ASCII 意义下是否忽略大小写相等。
func IEquals(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := 0; i < len(a); i++ {
		if lowerASCIIChar(a[i]) != lowerASCIIChar(b[i]) {
			return false
		}
	}
	return true
}

// IContains 判断 haystack 是否在 ASCII 意义下忽略大小写包含 needle。
func IContains(haystack, needle string) bool {
	if len(needle) == 0 {
		return true
	}
	if len(needle) > len(haystack) {
		return false
	}
	limit := len(haystack) - len(needle)
	first := lowerASCIIChar(needle[0])
	for i := 0; i <= limit; i++ {
		if lowerASCIIChar(haystack[i]) != first {
			continue
		}
		j := 1
		for j < len(needle) && lowerASCIIChar(haystack[i+j]) == lowerASCIIChar(needle[j]) {
			j++
		}
		if j == len(needle) {
			return true
		}
	}
	return false
}

// IStartsWith 判断 text 是否在 ASCII 意义下忽略大小写以 prefix 开头。
func IStartsWith(text, prefix string) bool {
	return len(text) >= len(prefix) && IEquals(text[:len(prefix)], prefix)
}

// Split 按单字节分隔符分割字符串。
func Split(text string, sep byte) []string {
	return strings.Split(text, string(sep))
}

// SplitN 按单字节分隔符最多分割为 limit 部分（最后一部分包含剩余内容）。
func SplitN(text string, sep byte, limit int) []string {
	if limit <= 0 {
		return nil
	}
	return strings.SplitN(text, string(sep), limit)
}

// ParseI64 严格解析整个字符串为 int64（允许前导 '+' 或 '-'，不允许空白）。
func ParseI64(text string) (int64, bool) {
	if len(text) == 0 {
		return 0, false
	}
	s := text
	if s[0] == '+' {
		s = s[1:]
		if len(s) == 0 || s[0] == '+' || s[0] == '-' {
			return 0, false
		}
	}
	v, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		return 0, false
	}
	return v, true
}

// ParseU64 严格解析整个字符串为 uint64（允许前导 '+'，拒绝 '-' 和空白）。
func ParseU64(text string) (uint64, bool) {
	if len(text) == 0 {
		return 0, false
	}
	s := text
	if s[0] == '+' {
		s = s[1:]
		if len(s) == 0 || s[0] == '+' || s[0] == '-' {
			return 0, false
		}
	}
	if s[0] == '-' {
		return 0, false
	}
	v, err := strconv.ParseUint(s, 10, 64)
	if err != nil {
		return 0, false
	}
	return v, true
}

// utf8SequenceLen 返回位置 i 处合法 UTF-8 序列的长度；非法返回 0。
func utf8SequenceLen(s string, i int) int {
	c := s[i]
	if c < 0x80 {
		return 1
	}
	var n int
	var minCP, cp uint32
	switch {
	case c&0xe0 == 0xc0:
		n, minCP, cp = 2, 0x80, uint32(c&0x1f)
	case c&0xf0 == 0xe0:
		n, minCP, cp = 3, 0x800, uint32(c&0x0f)
	case c&0xf8 == 0xf0:
		n, minCP, cp = 4, 0x10000, uint32(c&0x07)
	default:
		return 0
	}
	if i+n > len(s) {
		return 0
	}
	for k := 1; k < n; k++ {
		if s[i+k]&0xc0 != 0x80 {
			return 0
		}
		cp = cp<<6 | uint32(s[i+k]&0x3f)
	}
	if cp < minCP || cp > 0x10ffff || (cp >= 0xd800 && cp <= 0xdfff) {
		return 0
	}
	return n
}

// UTF8Lossy 将非法 UTF-8 字节子序列替换为 U+FFFD。
func UTF8Lossy(data string) string {
	var out strings.Builder
	out.Grow(len(data))
	for i := 0; i < len(data); {
		n := utf8SequenceLen(data, i)
		if n > 0 {
			out.WriteString(data[i : i+n])
			i += n
		} else {
			out.WriteString("\xEF\xBF\xBD")
			i++
			for i < len(data) && data[i]&0xc0 == 0x80 {
				i++
			}
		}
	}
	return out.String()
}

// IsValidUTF8 严格校验 UTF-8 序列。
func IsValidUTF8(data string) bool {
	for i := 0; i < len(data); {
		n := utf8SequenceLen(data, i)
		if n == 0 {
			return false
		}
		i += n
	}
	return true
}

// AllDigits 判断是否为非空纯 ASCII 数字字符串。
func AllDigits(text string) bool {
	if len(text) == 0 {
		return false
	}
	for i := 0; i < len(text); i++ {
		if text[i] < '0' || text[i] > '9' {
			return false
		}
	}
	return true
}
