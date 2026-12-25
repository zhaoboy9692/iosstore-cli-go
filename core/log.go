package core

import (
	"fmt"
	"io"
	"os"
	"sync"
	"sync/atomic"
)

// LogLevel 表示引擎日志级别。
type LogLevel int

const (
	LogDebug LogLevel = iota
	LogInfo
	LogWarn
	LogError
)

func (l LogLevel) String() string {
	switch l {
	case LogDebug:
		return "debug"
	case LogInfo:
		return "info"
	case LogWarn:
		return "warn"
	case LogError:
		return "error"
	default:
		return "info"
	}
}

var (
	logMu        sync.Mutex
	logOutput    io.Writer = os.Stderr
	debugFlag    atomic.Bool
	debugInitOne sync.Once
)

// SetLogOutput 自定义日志输出目标（默认 os.Stderr）。
func SetLogOutput(w io.Writer) {
	logMu.Lock()
	defer logMu.Unlock()
	if w == nil {
		logOutput = os.Stderr
	} else {
		logOutput = w
	}
}

// SetDebugEnabled 显式覆盖调试日志开关。
func SetDebugEnabled(enabled bool) {
	debugInitOne.Do(func() {})
	debugFlag.Store(enabled)
}

// DebugEnabled 根据 IPA_ENGINE_DEBUG 环境变量判断是否启用调试日志。
func DebugEnabled() bool {
	debugInitOne.Do(func() {
		v := os.Getenv("IPA_ENGINE_DEBUG")
		debugFlag.Store(v != "" && v != "0")
	})
	return debugFlag.Load()
}

// LogWrite 输出一条日志（切勿记录密码、token、cookie、密钥或签名 URL）。
func LogWrite(level LogLevel, message string) {
	logMu.Lock()
	w := logOutput
	logMu.Unlock()
	fmt.Fprintf(w, "[ipaengine %s] %s\n", level.String(), message)
}

func LogDebugf(format string, args ...any) {
	if DebugEnabled() {
		LogWrite(LogDebug, fmt.Sprintf(format, args...))
	}
}

func LogInfof(format string, args ...any) {
	LogWrite(LogInfo, fmt.Sprintf(format, args...))
}

func LogWarnf(format string, args ...any) {
	LogWrite(LogWarn, fmt.Sprintf(format, args...))
}

func LogErrorf(format string, args ...any) {
	LogWrite(LogError, fmt.Sprintf(format, args...))
}
