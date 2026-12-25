package store

import (
	"time"

	"iosstore/core"
)

// CookieJarFileName 是 state_dir 下保存 cookie jar 的文件名。
const CookieJarFileName = "cookies"

// DefaultUserAgent 与 PurchaseUserAgent 为 App Store 请求使用的默认 User-Agent。
const (
	DefaultUserAgent  = "Configurator/2.21 (Macintosh; OS X 27.0.1; 26A434) AppleWebKit/0625.2.5.11.6"
	PurchaseUserAgent = "Configurator/2.21 (Macintosh; OS X 27.0.1; 26A434) AppleWebKit/0625.2.5.11.6"
)

// HardwareID 表示 6 字节设备 MAC 硬件标识。
type HardwareID = [6]byte

// ActionSigner 为请求体生成 X-Apple-ActionSignature 字节。
type ActionSigner func(body []byte) ([]byte, error)

// BackendRequest 表示后端 HTTP 请求描述。
type BackendRequest struct {
	Method         string
	URL            string
	Headers        core.Headers
	Parameters     *core.JSON
	Body           []byte
	HasBody        bool
	Raw            bool
	ResponseFormat string
	NoRedirects    bool
	Timeout        time.Duration
	HasTimeout     bool
}

// StoreHardwareID 读取本机硬件 MAC 地址并附加 Store 上下文。
func StoreHardwareID() (HardwareID, error) {
	mac, err := core.HardwareMACAddress()
	if err != nil {
		return HardwareID{}, core.ToError(err).Context("read Store hardware identity")
	}
	return mac, nil
}
