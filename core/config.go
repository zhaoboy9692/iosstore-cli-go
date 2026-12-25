package core

import (
	"path/filepath"
	"strings"
	"sync"
)

// EngineConfig 表示引擎运行目录与硬件/凭据配置。
type EngineConfig struct {
	StateDir    string `json:"stateDir"`
	CacheDir    string `json:"cacheDir"`
	HardwareMAC string `json:"hardwareMac"`
	Passphrase  string `json:"passphrase"`
}

func (c EngineConfig) TempDir() string {
	if c.CacheDir == "" {
		return "tmp"
	}
	return filepath.Join(c.CacheDir, "tmp")
}

var (
	configMu  sync.RWMutex
	globalCfg *EngineConfig
)

// SetConfig 安装或替换全局引擎配置（线程安全）。
func SetConfig(cfg EngineConfig) {
	configMu.Lock()
	cp := cfg
	globalCfg = &cp
	configMu.Unlock()
}

// Config 返回全局引擎配置；未初始化时返回错误。
func Config() (EngineConfig, error) {
	configMu.RLock()
	defer configMu.RUnlock()
	if globalCfg == nil {
		return EngineConfig{}, NewError("the engine has not been initialized")
	}
	return *globalCfg, nil
}

// HasConfig 判断全局引擎配置是否已设置。
func HasConfig() bool {
	configMu.RLock()
	defer configMu.RUnlock()
	return globalCfg != nil
}

// HardwareMACAddress 解析 EngineConfig.HardwareMAC 为 6 字节单播非零 MAC 地址。
func HardwareMACAddress() ([6]byte, error) {
	var mac [6]byte
	cfg, err := Config()
	if err != nil {
		return mac, err
	}
	if cfg.HardwareMAC == "" {
		return mac, NewError("the host did not provide a hardware MAC address")
	}
	var digits strings.Builder
	for i := 0; i < len(cfg.HardwareMAC); i++ {
		c := cfg.HardwareMAC[i]
		if c != ':' && c != '-' {
			digits.WriteByte(c)
		}
	}
	s := digits.String()
	if len(s) != 12 {
		return mac, NewError("the hardware MAC address must contain six hexadecimal bytes")
	}
	b, err := FromHex(s)
	if err != nil {
		return mac, NewError("the hardware MAC address must contain six hexadecimal bytes")
	}
	copy(mac[:], b)
	if mac == ([6]byte{}) || mac[0]&1 != 0 {
		return [6]byte{}, NewError("the hardware MAC address must be a nonzero unicast address")
	}
	return mac, nil
}

// HardwareGUID 返回大写十六进制 Store 请求 GUID（如 "021122334455"）。
func HardwareGUID() (string, error) {
	mac, err := HardwareMACAddress()
	if err != nil {
		return "", err
	}
	return HexUpper(mac[:]), nil
}
