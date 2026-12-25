package store

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"iosstore/adi"
	"iosstore/core"
)

const (
	// AMDHeader 与 AMDMHeader 是 Store ADI HTTP 请求头名。
	AMDHeader  = "X-Apple-AMD"
	AMDMHeader = "X-Apple-AMD-M"
	// AMDActionHeader 与 AMDDataHeader 是服务端响应挑战头名。
	AMDActionHeader = "x-apple-amd-action"
	AMDDataHeader   = "x-apple-amd-data"
	// DefaultFinishProvisioningURL 默认 otp/1.5/finish 端点。
	DefaultFinishProvisioningURL = "https://auth.itunes.apple.com/auth/v1/otp/1.5/finish"
	// DefaultSyncProvisioningURL 默认 otp/1.5/sync 端点。
	DefaultSyncProvisioningURL = "https://auth.itunes.apple.com/auth/v1/otp/1.5/sync"
	// ADIDumpEnv 是可选 Store ADI 握手样本抓取目录环境变量名（默认关闭）。
	ADIDumpEnv = "IOSSTORE_DUMP_ADI_DIR"

	maxAMDChallengeLen   = 64 << 10
	maxProvisioningSteps = 5
)

// AmdProvider 复用 iosstore/adi 的 AmdProvider 接口。
type AmdProvider = adi.AmdProvider

// AmdProviderFactory 创建指定状态目录下的 AmdProvider。
type AmdProviderFactory func(stateDir string) (adi.AmdProvider, error)

var (
	adiStateMu         sync.Mutex
	amdFactoryMu       sync.Mutex
	amdProviderFactory AmdProviderFactory
)

// ADIStateLock 返回进程级 Store ADI 状态锁。
func ADIStateLock() *sync.Mutex { return &adiStateMu }

// SetAmdProviderFactory 注入或清除自定义 AmdProvider 工厂（测试使用）。
func SetAmdProviderFactory(factory AmdProviderFactory) {
	amdFactoryMu.Lock()
	defer amdFactoryMu.Unlock()
	amdProviderFactory = factory
}

// OpenAmdProvider 打开指定状态目录下的 AmdProvider。
func OpenAmdProvider(stateDir string) (adi.AmdProvider, error) {
	amdFactoryMu.Lock()
	factory := amdProviderFactory
	amdFactoryMu.Unlock()
	if factory != nil {
		return factory(stateDir)
	}
	return nil, core.NewError("no AMD provider factory configured in pure-Go store module")
}

// NewDeviceProvisioningRequiredError 构造 DeviceProvisioningRequired 类型错误。
func NewDeviceProvisioningRequiredError(action string) *core.Error {
	e := core.ErrorKindf(
		core.ErrorKindDeviceProvisioningRequired,
		"Apple requested an unhandled or repeated Store AMD action (X-Apple-AMD-Action: %s)",
		action,
	)
	e.Set("action", action)
	return e
}

// ValidateFinishURL 校验 otp/1.5/finish URL 合法性。
func ValidateFinishURL(u *core.URL) error {
	return validateADIServiceURL(u)
}

// ValidateSyncURL 校验 otp/1.5/sync URL 合法性。
func ValidateSyncURL(u *core.URL) error {
	return validateADIServiceURL(u)
}

func validateADIServiceURL(u *core.URL) error {
	if u == nil || u.Scheme() != "https" || u.Username() != "" || urlHasPassword(u) || urlHasFragment(u) ||
		urlHasNonDefaultPort(u) {
		return core.NewError("unsupported ADI provisioning endpoint: invalid HTTPS URL")
	}
	if !core.IEquals(u.Host(), "auth.itunes.apple.com") {
		return core.Errorf("unsupported ADI provisioning host %s", u.Host())
	}
	return nil
}

// IsStoreAMDURL 判断 URL 是否属于需要携带 AMD 头的 Apple Store 域名。
func IsStoreAMDURL(u *core.URL) bool {
	if u == nil || u.Scheme() != "https" {
		return false
	}
	host := core.LowerASCII(u.Host())
	if host == "auth.itunes.apple.com" || host == "buy.itunes.apple.com" ||
		host == "downloaddispatch.itunes.apple.com" {
		return true
	}
	const podSuffix = "-buy.itunes.apple.com"
	if strings.HasSuffix(host, podSuffix) {
		pod := host[:len(host)-len(podSuffix)]
		if len(pod) < 2 || pod[0] != 'p' {
			return false
		}
		return core.AllDigits(pod[1:])
	}
	return false
}

// AMDActionFromCustomerMessage 从 customerMessage 提取 AMD-Action 指令。
func AMDActionFromCustomerMessage(message string) (string, bool) {
	rest := TrimUnicode(message)
	if !strings.HasPrefix(rest, "AMD-Action:") {
		return "", false
	}
	rest = rest[len("AMD-Action:"):]
	if idx := strings.LastIndexByte(rest, ':'); idx >= 0 {
		rest = rest[idx+1:]
	}
	action := TrimUnicode(rest)
	if action == "" {
		return "", false
	}
	return action, true
}

func decodePlistBase64OrData(dict core.Plist, key string) ([]byte, error) {
	val, ok := plistGet(dict, key)
	if ok {
		if text, isStr := val.AsString(); isStr {
			b, err := core.Base64Decode(core.TrimASCII(text))
			if err != nil {
				return nil, core.ToError(err).Context("decode " + key)
			}
			if len(b) == 0 {
				return nil, core.Errorf("%s decoded to empty bytes", key)
			}
			return b, nil
		}
		if data, isData := val.AsData(); isData && len(data) > 0 {
			return data, nil
		}
	}
	return nil, core.Errorf("Store provisioning response missing %s", key)
}

// adiSampleDump 是可选、默认关闭的 Store ADI 握手样本抓取器，仅在环境变量
// ADIDumpEnv 非空时启用。它只落盘纯二进制协议握手字节与长度元数据，绝不记录
// 账号、密码、2FA 验证码或 Cookie。抓取失败不阻断握手流程。
type adiSampleDump struct {
	dir     string
	session uint32
	spimLen int
	cpimLen int
	ptmLen  int
	tkLen   int
}

// openADISampleDump 在 ADIDumpEnv 非空时以 0700 权限创建目录并返回抓取器；
// 未设置或创建失败时返回 nil，保证默认零额外行为。
func openADISampleDump() *adiSampleDump {
	dir := strings.TrimSpace(os.Getenv(ADIDumpEnv))
	if dir == "" {
		return nil
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		core.LogWarnf("adi sample dump: create dir %s: %v", dir, err)
		return nil
	}
	return &adiSampleDump{dir: dir}
}

func (d *adiSampleDump) writeRaw(name string, data []byte) {
	if d == nil {
		return
	}
	if err := os.WriteFile(filepath.Join(d.dir, name), data, 0o600); err != nil {
		core.LogWarnf("adi sample dump: write %s: %v", name, err)
	}
}

func (d *adiSampleDump) writeJSON(name string, value any) {
	if d == nil {
		return
	}
	data, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		core.LogWarnf("adi sample dump: encode %s: %v", name, err)
		return
	}
	if err := os.WriteFile(filepath.Join(d.dir, name), data, 0o600); err != nil {
		core.LogWarnf("adi sample dump: write %s: %v", name, err)
	}
}

// writeMeta 落盘仅含 session、各字段长度与时间戳的元数据，不含任何敏感字段。
func (d *adiSampleDump) writeMeta(headersLen int) {
	if d == nil {
		return
	}
	d.writeJSON("meta.json", struct {
		Session    uint32 `json:"session"`
		SPIMLen    int    `json:"spim_len"`
		CPIMLen    int    `json:"cpim_len"`
		PTMLen     int    `json:"ptm_len"`
		TKLen      int    `json:"tk_len"`
		HeadersLen int    `json:"headers_len"`
		Timestamp  int64  `json:"timestamp"`
	}{
		Session:    d.session,
		SPIMLen:    d.spimLen,
		CPIMLen:    d.cpimLen,
		PTMLen:     d.ptmLen,
		TKLen:      d.tkLen,
		HeadersLen: headersLen,
		Timestamp:  core.Now().Seconds,
	})
}

// ProvisionStore 执行 otp/1.5/finish 握手并返回最新 AMD 请求头。
func ProvisionStore(sender Sender, guid string, provider adi.AmdProvider, finishURL *core.URL, challengeB64 string) (adi.AmdHeaders, error) {
	if err := ValidateFinishURL(finishURL); err != nil {
		return adi.AmdHeaders{}, err
	}
	trimmed := TrimUnicode(challengeB64)
	if trimmed == "" || len(trimmed) > maxAMDChallengeLen {
		return adi.AmdHeaders{}, core.NewError("invalid Store provisioning challenge length")
	}
	spim, err := core.Base64Decode(trimmed)
	if err != nil {
		return adi.AmdHeaders{}, core.ToError(err).Context("decode X-Apple-AMD-Data provisioning challenge")
	}
	dump := openADISampleDump()
	if dump != nil {
		dump.spimLen = len(spim)
		dump.writeRaw("spim.bin", spim)
	}
	cpim, session, err := provider.StartProvisioning(spim)
	if err != nil {
		return adi.AmdHeaders{}, err
	}
	if dump != nil {
		dump.session = session
		dump.cpimLen = len(cpim)
		dump.writeRaw("cpim.bin", cpim)
	}
	destroy := true
	defer func() {
		if destroy {
			_ = provider.DestroyProvisioning(session)
		}
	}()

	body := core.PlistDictValue(
		core.PlistMember{Key: "clientData", Value: core.PlistStringValue(core.Base64Encode(cpim))},
		core.PlistMember{Key: "guid", Value: core.PlistStringValue(guid)},
	)
	bodyBytes, err := body.ToXML()
	if err != nil {
		return adi.AmdHeaders{}, core.ToError(err).Context("serialize otp/1.5/finish plist")
	}
	var hdrs core.Headers
	hdrs.Set("Accept", "*/*")
	hdrs.Set("Content-Type", "application/x-apple-plist")
	hdrs.Set("User-Agent", DefaultUserAgent)
	req := Request{
		Method:      "POST",
		URL:         finishURL,
		Headers:     hdrs,
		Body:        bodyBytes,
		HasBody:     true,
		NoRedirects: true,
		Timeout:     DefaultAuthenticationTimeout,
		HasTimeout:  true,
	}
	resp, err := sender(req)
	if err != nil {
		return adi.AmdHeaders{}, core.ToError(err).Context("send Store ADI finish provisioning request")
	}
	if resp.Status < 200 || resp.Status >= 300 {
		return adi.AmdHeaders{}, core.Errorf("Store ADI provisioning endpoint returned HTTP %d", resp.Status)
	}
	dict, err := PlistAs(&resp, false, func(v core.Plist) (core.Plist, error) {
		if _, err := PlistMap(v); err != nil {
			return core.Plist{}, err
		}
		return v, nil
	})
	if err != nil {
		return adi.AmdHeaders{}, core.ToError(err).Context("parse Store ADI finish provisioning plist")
	}
	ptm, err := decodePlistBase64OrData(dict, "settingInfo")
	if err != nil {
		return adi.AmdHeaders{}, err
	}
	tk, err := decodePlistBase64OrData(dict, "transportKey")
	if err != nil {
		return adi.AmdHeaders{}, err
	}
	if dump != nil {
		dump.ptmLen = len(ptm)
		dump.tkLen = len(tk)
		dump.writeRaw("ptm.bin", ptm)
		dump.writeRaw("tk.bin", tk)
	}
	if err := provider.EndProvisioning(session, ptm, tk); err != nil {
		return adi.AmdHeaders{}, err
	}
	destroy = false
	headers, err := provider.Headers()
	if err != nil {
		return adi.AmdHeaders{}, err
	}
	if headers == nil {
		return adi.AmdHeaders{}, core.NewError("Store ADI remained unprovisioned after finish handshake")
	}
	if dump != nil {
		dump.writeJSON("headers_after.json", struct {
			AMD  string `json:"amd"`
			AMDM string `json:"amdm"`
		}{AMD: headers.AMD, AMDM: headers.AMDM})
		dump.writeMeta(len(headers.AMD) + len(headers.AMDM))
	}
	return *headers, nil
}

// SyncStore 执行 otp/1.5/sync 握手：将服务端 X-Apple-AMD-Data 挑战交给
// provider.Synchronize，并把 (machineId, clientData) 提交到 sync 端点。
// 若响应声明 syncState=RP，则擦除本地 provisioning 记录。返回原始 syncState。
func SyncStore(sender Sender, guid string, provider adi.AmdProvider, syncURL *core.URL, challengeB64 string) (string, error) {
	if err := ValidateSyncURL(syncURL); err != nil {
		return "", err
	}
	trimmed := TrimUnicode(challengeB64)
	if trimmed == "" || len(trimmed) > maxAMDChallengeLen {
		return "", core.NewError("invalid Store sync challenge length")
	}
	sim, err := core.Base64Decode(trimmed)
	if err != nil {
		return "", core.ToError(err).Context("decode X-Apple-AMD-Data sync challenge")
	}
	if len(sim) != 32 {
		return "", core.Errorf("invalid Store sync challenge length %d", len(sim))
	}
	machineID, clientData, err := provider.Synchronize(sim)
	if err != nil {
		return "", core.ToError(err).Context("synchronize Store ADI machine")
	}
	if len(machineID) == 0 || len(clientData) == 0 ||
		len(machineID) > maxAMDChallengeLen || len(clientData) > maxAMDChallengeLen {
		return "", core.NewError("Store ADI synchronizer returned invalid data")
	}
	body := core.PlistDictValue(
		core.PlistMember{Key: "clientData", Value: core.PlistStringValue(core.Base64Encode(clientData))},
		core.PlistMember{Key: "machineId", Value: core.PlistStringValue(core.Base64Encode(machineID))},
	)
	bodyBytes, err := body.ToXML()
	if err != nil {
		return "", core.ToError(err).Context("serialize otp/1.5/sync plist")
	}
	var hdrs core.Headers
	hdrs.Set("Accept", "*/*")
	hdrs.Set("Content-Type", "application/x-apple-plist")
	hdrs.Set("User-Agent", DefaultUserAgent)
	req := Request{
		Method:      "POST",
		URL:         syncURL,
		Headers:     hdrs,
		Body:        bodyBytes,
		HasBody:     true,
		NoRedirects: true,
		Timeout:     DefaultAuthenticationTimeout,
		HasTimeout:  true,
	}
	resp, err := sender(req)
	if err != nil {
		return "", core.ToError(err).Context("send Store ADI sync request")
	}
	if resp.Status < 200 || resp.Status >= 300 {
		return "", core.Errorf("Store ADI sync endpoint returned HTTP %d", resp.Status)
	}
	dict, err := PlistAs(&resp, false, func(v core.Plist) (core.Plist, error) {
		if _, err := PlistMap(v); err != nil {
			return core.Plist{}, err
		}
		return v, nil
	})
	if err != nil {
		return "", core.ToError(err).Context("parse Store ADI sync response plist")
	}
	syncState := ""
	if stateVal, ok := plistGet(dict, "syncState"); ok {
		if text, isStr := stateVal.AsString(); isStr {
			syncState = TrimUnicode(text)
		}
	}
	if syncState == "RP" {
		if err := provider.EraseProvisioning(); err != nil {
			return "", core.ToError(err).Context("erase Store ADI provisioning after sync RP")
		}
	}
	return syncState, nil
}

// AmdActionOutcome 描述处理 AMD-Action 挑战后的重试策略。
type AmdActionOutcome struct {
	Retry       bool
	OmitAMDOnce bool
}

// HandleAMDAction 处理 RP / SP / SM 等服务端 AMD-Action 指令，sync 端点使用默认值。
func HandleAMDAction(sender Sender, guid string, provider adi.AmdProvider, finishURL *core.URL, action string, challenge string, hasChallenge bool, steps *uint32) (AmdActionOutcome, error) {
	syncURL, err := core.ParseURL(DefaultSyncProvisioningURL)
	if err != nil {
		return AmdActionOutcome{}, core.ToError(err)
	}
	return HandleAMDActionWithSyncURL(sender, guid, provider, finishURL, syncURL, action, challenge, hasChallenge, steps)
}

// HandleAMDActionWithSyncURL 处理 RP / SP / SM 等服务端 AMD-Action 指令。
func HandleAMDActionWithSyncURL(sender Sender, guid string, provider adi.AmdProvider, finishURL, syncURL *core.URL, action string, challenge string, hasChallenge bool, steps *uint32) (AmdActionOutcome, error) {
	norm := strings.TrimLeft(TrimUnicode(action), ":")
	if idx := strings.LastIndexByte(norm, ':'); idx >= 0 {
		norm = norm[idx+1:]
	}
	norm = TrimUnicode(norm)
	if norm == "" {
		return AmdActionOutcome{}, nil
	}
	*steps++
	if *steps > maxProvisioningSteps {
		return AmdActionOutcome{}, NewDeviceProvisioningRequiredError(norm)
	}
	usable := ""
	hasUsable := hasChallenge && TrimUnicode(challenge) != ""
	if hasUsable {
		usable = challenge
	}
	if core.IEquals(norm, "RP") {
		if err := provider.EraseProvisioning(); err != nil {
			return AmdActionOutcome{}, err
		}
		if hasUsable {
			if _, err := ProvisionStore(sender, guid, provider, finishURL, usable); err != nil {
				return AmdActionOutcome{}, err
			}
			return AmdActionOutcome{Retry: true, OmitAMDOnce: false}, nil
		}
		return AmdActionOutcome{Retry: true, OmitAMDOnce: true}, nil
	}
	if core.IEquals(norm, "SP") {
		if !hasUsable {
			return AmdActionOutcome{}, NewDeviceProvisioningRequiredError(norm)
		}
		if _, err := ProvisionStore(sender, guid, provider, finishURL, usable); err != nil {
			return AmdActionOutcome{}, err
		}
		return AmdActionOutcome{Retry: true, OmitAMDOnce: false}, nil
	}
	if core.IEquals(norm, "SM") {
		if !hasUsable {
			return AmdActionOutcome{}, NewDeviceProvisioningRequiredError(norm)
		}
		if _, err := SyncStore(sender, guid, provider, syncURL, usable); err != nil {
			return AmdActionOutcome{}, err
		}
		return AmdActionOutcome{Retry: true, OmitAMDOnce: false}, nil
	}
	return AmdActionOutcome{}, NewDeviceProvisioningRequiredError(norm)
}

// SendStoreRequestWithAMD 在需要时附加 AMD 头并自动处理 RP/SP/SM 挑战重试，
// sync 端点使用默认值。
func SendStoreRequestWithAMD(stateDir string, hasStateDir bool, hardwareID HardwareID, sender Sender, req Request, finishURLOverride *core.URL) (Response, error) {
	return SendStoreRequestWithAMDAndSyncURL(stateDir, hasStateDir, hardwareID, sender, req, finishURLOverride, nil)
}

// SendStoreRequestWithAMDAndSyncURL 在需要时附加 AMD 头并自动处理 RP/SP/SM
// 挑战重试。syncURLOverride 为 nil 时使用默认 otp/1.5/sync 端点。
func SendStoreRequestWithAMDAndSyncURL(stateDir string, hasStateDir bool, hardwareID HardwareID, sender Sender, req Request, finishURLOverride, syncURLOverride *core.URL) (Response, error) {
	if !hasStateDir {
		return sender(req)
	}
	if _, skip := os.LookupEnv("IOSSTORE_NO_AMD"); skip {
		return sender(req)
	}
	if !IsStoreAMDURL(req.URL) {
		return sender(req)
	}
	guid := GuidFor(hardwareID)
	finishURL := finishURLOverride
	if finishURL == nil {
		finishURL, _ = core.ParseURL(DefaultFinishProvisioningURL)
	} else if err := ValidateFinishURL(finishURL); err != nil {
		return Response{}, err
	}
	syncURL := syncURLOverride
	if syncURL == nil {
		syncURL, _ = core.ParseURL(DefaultSyncProvisioningURL)
	} else if err := ValidateSyncURL(syncURL); err != nil {
		return Response{}, err
	}

	adiStateMu.Lock()
	defer adiStateMu.Unlock()

	provider, err := OpenAmdProvider(stateDir)
	if err != nil {
		return Response{}, core.ToError(err).Context("initialize Store ADI device proof")
	}

	var steps uint32
	omitOnce := false
	for {
		attempt := req
		attempt.Headers = cloneHeaders(req.Headers)
		attempt.Headers.Remove(AMDHeader)
		attempt.Headers.Remove(AMDMHeader)
		omit := omitOnce
		omitOnce = false
		if !omit {
			amd, err := provider.Headers()
			if err != nil {
				return Response{}, core.ToError(err).Context("generate Store ADI proof")
			}
			if amd != nil {
				if !ValidHeaderValue(amd.AMD) || !ValidHeaderValue(amd.AMDM) {
					return Response{}, core.NewError("failed to parse header value")
				}
				attempt.Headers.Set(AMDHeader, amd.AMD)
				attempt.Headers.Set(AMDMHeader, amd.AMDM)
			}
		}
		resp, err := sender(attempt)
		if err != nil {
			return Response{}, err
		}

		challenge := ""
		hasChallenge := false
		if v, ok := resp.Header(AMDDataHeader); ok && TrimUnicode(v) != "" {
			challenge = TrimUnicode(v)
			hasChallenge = true
		}
		if v, ok := resp.Header(AMDActionHeader); ok && TrimUnicode(v) != "" {
			outcome, err := HandleAMDActionWithSyncURL(sender, guid, provider, finishURL, syncURL, TrimUnicode(v), challenge, hasChallenge, &steps)
			if err != nil {
				return Response{}, err
			}
			if outcome.Retry {
				omitOnce = outcome.OmitAMDOnce
				continue
			}
		}
		msgAction := ""
		hasMsgAction := false
		if dict, err := PlistAs(&resp, false, func(v core.Plist) (core.Plist, error) {
			if _, err := PlistMap(v); err != nil {
				return core.Plist{}, err
			}
			return v, nil
		}); err == nil {
			if msgVal, ok := plistGet(dict, "customerMessage"); ok {
				if text, isStr := msgVal.AsString(); isStr {
					if act, ok := AMDActionFromCustomerMessage(text); ok {
						msgAction = act
						hasMsgAction = true
					}
				}
			}
		}
		if hasMsgAction {
			outcome, err := HandleAMDActionWithSyncURL(sender, guid, provider, finishURL, syncURL, msgAction, challenge, hasChallenge, &steps)
			if err != nil {
				return Response{}, err
			}
			if outcome.Retry {
				omitOnce = outcome.OmitAMDOnce
				continue
			}
		}
		return resp, nil
	}
}
