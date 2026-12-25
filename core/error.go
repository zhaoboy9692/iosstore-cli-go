package core

import (
	"errors"
	"fmt"
	"maps"
	"strings"
	"syscall"
)

// ErrorKind 表示结构化错误分类枚举。
// 任意一层附加的 kind 都会作用于整条错误链。
type ErrorKind int

const (
	ErrorKindCancelled ErrorKind = iota + 1
	ErrorKindAuthCodeRequired
	ErrorKindPasswordTokenExpired
	ErrorKindLicenseRequired
	ErrorKindLicenseAlreadyExists
	ErrorKindPaidAppUnsupported
	ErrorKindSubscriptionRequired
	ErrorKindStorePurchaseError
	ErrorKindStoreDownloadError
	ErrorKindAccountRegionUnavailable
	ErrorKindAppNotFound
	ErrorKindAccountChanged
	ErrorKindAccountNotFound
	ErrorKindCredentialUnlockRequired
	ErrorKindDeviceProvisioningRequired
	ErrorKindAuthorizationMissing
	ErrorKindAuthorizationInvalid
	ErrorKindAuthorizationNoMatch
	ErrorKindAuthorizationAmbiguous
	ErrorKindAuthorizationExists
	ErrorKindAuthorizationUnsupported
	ErrorKindNetwork
	ErrorKindIo
)

// Error 是 anyhow 风格的链式错误：外层上下文在前，附带类型标记集合、字符串字段和可选的底层错误/errno。
type Error struct {
	chain   []string
	kinds   map[ErrorKind]struct{}
	fields  map[string]string
	osError int
	wrapped error
	full    string
}

func NewError(message string) *Error {
	e := &Error{
		chain:  []string{message},
		kinds:  make(map[ErrorKind]struct{}),
		fields: make(map[string]string),
	}
	e.refresh()
	return e
}

func NewErrorKind(kind ErrorKind, message string) *Error {
	e := NewError(message)
	e.kinds[kind] = struct{}{}
	return e
}

func Errorf(format string, args ...any) *Error {
	return NewError(fmt.Sprintf(format, args...))
}

func ErrorKindf(kind ErrorKind, format string, args ...any) *Error {
	return NewErrorKind(kind, fmt.Sprintf(format, args...))
}

// IOError 构造 I/O 错误："<message>: <err> (os error <errno>)"。
func IOError(message string, err error) *Error {
	errno := extractErrno(err)
	text := message
	if err != nil {
		text += ": " + err.Error()
		if errno != 0 {
			text += fmt.Sprintf(" (os error %d)", errno)
		}
	}
	e := NewErrorKind(ErrorKindIo, text)
	e.osError = errno
	e.wrapped = err
	return e
}

// IOErrorCode 构造带指定 syscall.Errno 的 I/O 错误。
func IOErrorCode(message string, errno syscall.Errno) *Error {
	text := fmt.Sprintf("%s: %s (os error %d)", message, errno.Error(), int(errno))
	e := NewErrorKind(ErrorKindIo, text)
	e.osError = int(errno)
	e.wrapped = errno
	return e
}

func extractErrno(err error) int {
	if err == nil {
		return 0
	}
	var e syscall.Errno
	if errors.As(err, &e) {
		return int(e)
	}
	return 0
}

// ToError 将任意 Go error 规范化为 *Error。若 err 为 nil 返回 nil。
func ToError(err error) *Error {
	if err == nil {
		return nil
	}
	var coreErr *Error
	if errors.As(err, &coreErr) {
		return coreErr.Clone()
	}
	if errno := extractErrno(err); errno != 0 {
		e := NewErrorKind(ErrorKindIo, err.Error())
		e.osError = errno
		e.wrapped = err
		return e
	}
	e := NewError(err.Error())
	e.wrapped = err
	return e
}

// WithContext 给错误添加外层上下文；若 err 为 nil 返回 nil。
func WithContext(message string, err error) error {
	if err == nil {
		return nil
	}
	e := ToError(err)
	e.Context(message)
	return e
}

// WithContextLazy 惰性构建上下文消息。
func WithContextLazy(makeMessage func() string, err error) error {
	if err == nil {
		return nil
	}
	return WithContext(makeMessage(), err)
}

// Ensure 条件为假时返回 *Error。
func Ensure(condition bool, message string) error {
	if !condition {
		return NewError(message)
	}
	return nil
}

// Clone 深拷贝 Error。
func (e *Error) Clone() *Error {
	if e == nil {
		return nil
	}
	c := &Error{
		chain:   append([]string(nil), e.chain...),
		kinds:   make(map[ErrorKind]struct{}, len(e.kinds)),
		fields:  make(map[string]string, len(e.fields)),
		osError: e.osError,
		wrapped: e.wrapped,
		full:    e.full,
	}
	maps.Copy(c.kinds, e.kinds)
	maps.Copy(c.fields, e.fields)
	return c
}

// Context 在错误链头部插入一层上下文消息。
func (e *Error) Context(message string) *Error {
	e.chain = append([]string{message}, e.chain...)
	e.refresh()
	return e
}

// With 为错误链添加 ErrorKind 标记。
func (e *Error) With(kind ErrorKind) *Error {
	if e.kinds == nil {
		e.kinds = make(map[ErrorKind]struct{})
	}
	e.kinds[kind] = struct{}{}
	return e
}

// Set 设置附加字段。
func (e *Error) Set(key, value string) *Error {
	if e.fields == nil {
		e.fields = make(map[string]string)
	}
	e.fields[key] = value
	return e
}

// HasKind 判断错误链是否包含指定 ErrorKind。
func (e *Error) HasKind(kind ErrorKind) bool {
	if e == nil {
		return false
	}
	_, ok := e.kinds[kind]
	return ok
}

// HasErrorKind 是包级辅助函数，方便判断任意 error。
func HasErrorKind(err error, kind ErrorKind) bool {
	var e *Error
	return errors.As(err, &e) && e.HasKind(kind)
}

func (e *Error) Field(key string) string {
	if e == nil {
		return ""
	}
	return e.fields[key]
}

func (e *Error) OSError() int {
	if e == nil {
		return 0
	}
	return e.osError
}

func (e *Error) SetOSError(errno int) *Error {
	e.osError = errno
	return e
}

func (e *Error) Chain() []string {
	if e == nil {
		return nil
	}
	return append([]string(nil), e.chain...)
}

func (e *Error) Message() string {
	if e == nil || len(e.chain) == 0 {
		return ""
	}
	return e.chain[0]
}

func (e *Error) Full() string {
	if e == nil {
		return ""
	}
	return e.full
}

func (e *Error) Root() string {
	if e == nil || len(e.chain) == 0 {
		return ""
	}
	return e.chain[len(e.chain)-1]
}

func (e *Error) ChainContains(needle string) bool {
	if e == nil {
		return false
	}
	for _, layer := range e.chain {
		if strings.Contains(layer, needle) {
			return true
		}
	}
	return false
}

func (e *Error) ChainStartsWith(prefix string) bool {
	if e == nil {
		return false
	}
	for _, layer := range e.chain {
		if strings.HasPrefix(layer, prefix) {
			return true
		}
	}
	return false
}

func (e *Error) ChainEquals(text string) bool {
	if e == nil {
		return false
	}
	for _, layer := range e.chain {
		if layer == text {
			return true
		}
	}
	return false
}

func (e *Error) Error() string {
	return e.Full()
}

func (e *Error) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.wrapped
}

func (e *Error) refresh() {
	e.full = strings.Join(e.chain, ": ")
}
