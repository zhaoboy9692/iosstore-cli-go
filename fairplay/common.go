package fairplay

import (
	"errors"
	"fmt"
	"os"
	"strings"
	"syscall"

	"iosstore/core"
)

// Key16 is a 16-byte FairPlay key.
type Key16 [16]byte

// SecretKey16 is a 16-byte key that is wiped on destruction.
type SecretKey16 struct {
	Bytes Key16
}

func NewSecretKey16(value Key16) *SecretKey16 { return &SecretKey16{Bytes: value} }

func (s *SecretKey16) Data() []byte {
	if s == nil {
		return nil
	}
	return s.Bytes[:]
}

func (s *SecretKey16) Slice() []byte { return s.Data() }

func (s *SecretKey16) Wipe() {
	if s != nil {
		core.SecureZero(s.Bytes[:])
	}
}

func checkedAdd(a, b int) (int, bool) {
	if a < 0 || b < 0 || a > int(^uint(0)>>1)-b {
		return 0, false
	}
	return a + b, true
}

func checkedMul(a, b int) (int, bool) {
	if a < 0 || b < 0 {
		return 0, false
	}
	if a == 0 || b == 0 {
		return 0, true
	}
	maxInt := int(^uint(0) >> 1)
	if a > maxInt/b {
		return 0, false
	}
	return a * b, true
}

func checkedAdd64(a, b uint64) (uint64, bool) {
	if a > ^uint64(0)-b {
		return 0, false
	}
	return a + b, true
}

func checkedMul64(a, b uint64) (uint64, bool) {
	if a == 0 || b == 0 {
		return 0, true
	}
	if a > ^uint64(0)/b {
		return 0, false
	}
	return a * b, true
}

func requireOK[T any](value T, ok bool, message string) (T, error) {
	if !ok {
		var zero T
		return zero, core.NewError(message)
	}
	return value, nil
}

// RustIOError mirrors Rust std::io::Error Display as an Io error.
func RustIOError(err error) error {
	var errno syscall.Errno
	if errors.As(err, &errno) {
		text := fmt.Sprintf("%s (os error %d)", errnoString(errno), int(errno))
		e := core.NewErrorKind(core.ErrorKindIo, text)
		e.SetOSError(int(errno))
		return e
	}
	if err == nil {
		return core.NewError("unknown I/O error (os error 0)")
	}
	e := core.NewErrorKind(core.ErrorKindIo, err.Error())
	return e
}

func errnoString(errno syscall.Errno) string {
	s := errno.Error()
	if len(s) > 0 {
		return strings.ToUpper(s[:1]) + s[1:]
	}
	return s
}

// ThrowRustIOError returns a Rust-style IO error for errno.
func ThrowRustIOError(errno syscall.Errno) error {
	e := core.NewErrorKind(core.ErrorKindIo, fmt.Sprintf("%s (os error %d)", errnoString(errno), int(errno)))
	e.SetOSError(int(errno))
	return e
}

// Lossy decodes bytes as UTF-8 replacing invalid sequences with U+FFFD.
func Lossy(bytes []byte) string { return core.UTF8Lossy(string(bytes)) }

// DebugString renders the Rust `{:?}` representation of a string.
func DebugString(text string) string {
	var out strings.Builder
	out.WriteByte('"')
	for i := 0; i < len(text); i++ {
		c := text[i]
		switch c {
		case '"':
			out.WriteString("\\\"")
		case '\\':
			out.WriteString("\\\\")
		case '\n':
			out.WriteString("\\n")
		case '\r':
			out.WriteString("\\r")
		case '\t':
			out.WriteString("\\t")
		case 0:
			out.WriteString("\\0")
		default:
			if c < 0x20 || c == 0x7f {
				out.WriteString(fmt.Sprintf("\\u{%x}", c))
			} else {
				out.WriteByte(c)
			}
		}
	}
	out.WriteByte('"')
	return out.String()
}

func SHA256Hex(bytes []byte) string { return core.SHA256Hex(bytes) }
func Hex(bytes []byte) string       { return core.HexLower(bytes) }

type pathComponents struct {
	absolute   bool
	parts      []string
	leadingDot bool
}

func splitPathComponents(path string) pathComponents {
	result := pathComponents{absolute: len(path) > 0 && path[0] == '/'}
	start := 0
	first := true
	for start <= len(path) {
		end := strings.IndexByte(path[start:], '/')
		if end < 0 {
			end = len(path)
		} else {
			end += start
		}
		part := path[start:end]
		if part == "." {
			if first && !result.absolute {
				result.leadingDot = true
			}
		} else if part != "" {
			result.parts = append(result.parts, part)
		}
		if part != "" {
			first = false
		}
		if end == len(path) {
			break
		}
		start = end + 1
	}
	return result
}

// PathFileName mirrors Rust Path::file_name.
func PathFileName(path string) (string, bool) {
	parts := splitPathComponents(path)
	if len(parts.parts) == 0 || parts.parts[len(parts.parts)-1] == ".." {
		return "", false
	}
	return parts.parts[len(parts.parts)-1], true
}

// PathParentOrDot mirrors destination_parent (empty -> ".").
func PathParentOrDot(path string) string {
	parts := splitPathComponents(path)
	if len(parts.parts) == 0 {
		return "."
	}
	parts.parts = parts.parts[:len(parts.parts)-1]
	var result string
	if parts.absolute {
		result = "/"
	} else if parts.leadingDot {
		result = "."
	}
	for _, p := range parts.parts {
		if len(result) > 0 && result[len(result)-1] != '/' {
			result += "/"
		}
		result += p
	}
	if result == "" {
		return "."
	}
	return result
}

// PathAbsolute mirrors std::path::absolute (lexical, keeps "..").
func PathAbsolute(path string) (string, error) {
	if len(path) > 0 && path[0] == '/' {
		return path, nil
	}
	base, err := os.Getwd()
	if err != nil {
		return "", RustIOError(err)
	}
	parts := splitPathComponents(path)
	result := base
	for _, p := range parts.parts {
		if result == "" || result[len(result)-1] != '/' {
			result += "/"
		}
		result += p
	}
	if len(path) > 0 && path[len(path)-1] == '/' && result[len(result)-1] != '/' {
		result += "/"
	}
	return result, nil
}
