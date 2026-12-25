package store

import (
	"sync"

	"iosstore/core"
)

// SapSession 抽象纯 Go SAP 签名会话生命周期。
type SapSession interface {
	Sign(body []byte) ([]byte, error)
	Close() error
}

// SapSessionOpener 打开一个 SAP 签名会话。
type SapSessionOpener func(cfg core.SapConfig, hardwareID HardwareID) (SapSession, error)

var (
	sapOpenerMu sync.Mutex
	sapOpener   SapSessionOpener
)

// SetSapSessionOpener 注入或清除全局 SAP 会话打开器。
func SetSapSessionOpener(opener SapSessionOpener) {
	sapOpenerMu.Lock()
	defer sapOpenerMu.Unlock()
	sapOpener = opener
}

// WithSapSigner 打开 SAP 会话执行回调并在结束后关闭，出错时按 anyhow 风格合并关闭错误。
func WithSapSigner[T any](cfg core.SapConfig, hardwareID HardwareID, openContext, closeContext string, work func(ActionSigner) (T, error)) (T, error) {
	var zero T
	sapOpenerMu.Lock()
	opener := sapOpener
	sapOpenerMu.Unlock()
	if opener == nil {
		return zero, core.NewError("no SAP session opener configured in pure-Go store module").Context(openContext)
	}
	session, err := opener(cfg, hardwareID)
	if err != nil {
		return zero, core.ToError(err).Context(openContext)
	}
	sign := func(body []byte) ([]byte, error) {
		return session.Sign(body)
	}
	res, workErr := work(sign)
	closeErr := session.Close()
	if closeErr != nil {
		closeErr = core.ToError(closeErr).Context(closeContext)
	}
	if workErr != nil && closeErr != nil {
		return zero, core.ToError(workErr).Context(core.ToError(closeErr).Full())
	}
	if workErr != nil {
		return zero, workErr
	}
	if closeErr != nil {
		return zero, closeErr
	}
	return res, nil
}
