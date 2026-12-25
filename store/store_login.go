package store

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"syscall"
	"time"

	"iosstore/adi"
	"iosstore/core"
)

const (
	badLoginMarker     = "MZFinance.BadLogin.Configurator_message"
	accountDisabledMsg = "Your account is disabled."
	loginMaxRedirects  = 4
	loginMaxAttempts   = 3
)

// LoginInput 封装登录凭证。
type LoginInput struct {
	Email    string
	Password string
	AuthCode string
}

// Wipe 清零密码与验证码。
func (in *LoginInput) Wipe() {
	if in == nil {
		return
	}
	for _, s := range []*string{&in.Password, &in.AuthCode} {
		b := []byte(*s)
		core.SecureZero(b)
		*s = ""
	}
}

// SleepFunc 抽象重试延迟函数。
type SleepFunc func(time.Duration)

// AuthenticationBackend 抽象原生登录后端。
type AuthenticationBackend interface {
	HardwareID() HardwareID
	SapConfig() (core.SapConfig, error)
	SendAuthentication(req BackendRequest, signer ActionSigner) (Response, error)
	OpenAmdProvider() (adi.AmdProvider, error)
	SendAmdRequest(req Request) (Response, error)
}

// NativeAuthenticationBackend 实现基于 Store Transport + AMD 的原生登录后端。
type NativeAuthenticationBackend struct {
	hardwareID HardwareID
	sender     Sender
	stateDir   string
	hasState   bool
}

// OpenNativeAuthenticationBackend 打开绑定指定状态目录的原生登录后端。
func OpenNativeAuthenticationBackend(stateDir string) (*NativeAuthenticationBackend, error) {
	hw, err := StoreHardwareID()
	if err != nil {
		return nil, err
	}
	transport := NewTransportWithCookies(stateDir)
	return &NativeAuthenticationBackend{
		hardwareID: hw,
		sender:     transport.SendStore,
		stateDir:   stateDir,
		hasState:   true,
	}, nil
}

// NewNativeAuthenticationBackendWithSender 创建注入自定义 Sender 的登录后端。
func NewNativeAuthenticationBackendWithSender(hw HardwareID, sender Sender) *NativeAuthenticationBackend {
	return &NativeAuthenticationBackend{hardwareID: hw, sender: sender}
}

// HardwareID 返回设备硬件 ID。
func (b *NativeAuthenticationBackend) HardwareID() HardwareID { return b.hardwareID }

// SapConfig 拉取并解析 Apple URL bag 中的 SAP 配置。
func (b *NativeAuthenticationBackend) SapConfig() (core.SapConfig, error) {
	u, err := core.ParseURL(fmt.Sprintf("https://init.itunes.apple.com/bag.xml?ix=6&guid=%s", GuidFor(b.hardwareID)))
	if err != nil {
		return core.SapConfig{}, err
	}
	req := NewGetRequest(u)
	req.Headers.Set("Accept", "application/xml")
	req.Headers.Set("User-Agent", DefaultUserAgent)
	req.NoRedirects = true
	req.Timeout = DefaultAuthenticationTimeout
	req.HasTimeout = true
	resp, err := b.sender(req)
	if err != nil {
		return core.SapConfig{}, core.ToError(err).Context("request Apple URL bag")
	}
	if err := resp.EnsureSuccess(); err != nil {
		return core.SapConfig{}, err
	}
	return SapConfigFromBagResponse(&resp)
}

// SendAuthentication 编码、签名并发送原生认证请求。
func (b *NativeAuthenticationBackend) SendAuthentication(req BackendRequest, signer ActionSigner) (Response, error) {
	if req.Method != "POST" || req.HasBody || req.Raw || req.ResponseFormat != "plist" {
		return Response{}, core.NewError("invalid native authentication request")
	}
	u, err := core.ParseURL(req.URL)
	if err != nil {
		return Response{}, core.ToError(err).Context("invalid authentication URL")
	}
	if err := ValidateAuthEndpoint(u); err != nil {
		return Response{}, err
	}
	if req.Parameters == nil {
		return Response{}, core.NewError("authentication parameters are missing")
	}
	params := req.Parameters.Clone()
	if !params.IsObject() {
		return Response{}, core.NewError("authentication parameters must be a dictionary")
	}
	guid := GuidFor(b.hardwareID)
	guidVal, ok := jsonGet(params, "guid")
	guidStr, isStr := guidVal.AsString()
	if !ok || !isStr || guidStr != guid {
		return Response{}, core.NewError("authentication hardware identity mismatch")
	}
	_ = params.Set("createSession", core.JSONBoolValue(true))
	_ = params.Set("credentialSource", core.JSONIntValue(0))
	_ = params.Set("deviceOffersCheck", core.JSONStringValue("true"))
	_ = params.Set("isSilentAuthentication", core.JSONBoolValue(false))
	_ = params.Set("passwordSettings", core.JSONObjectValue(
		core.JSONMember{Key: "free", Value: core.JSONStringValue("always")},
		core.JSONMember{Key: "paid", Value: core.JSONStringValue("always")},
	))
	body, err := EncodeStorePlist(params)
	if err != nil {
		return Response{}, core.ToError(err).Context("encode authentication plist")
	}
	defer core.SecureZero(body)
	sig, err := signer(body)
	if err != nil {
		return Response{}, core.ToError(err).Context("sign authentication request")
	}
	if len(sig) == 0 {
		return Response{}, core.NewError("authentication signer returned an empty signature")
	}
	headers := cloneHeaders(req.Headers)
	headers.Set("User-Agent", DefaultUserAgent)
	headers.Set("Accept-Encoding", "br, gzip, deflate")
	headers.Set("Accept-Language", "en")
	headers.Set("X-Apple-Client-Application", "me.majd.ipatool")
	headers.Set("X-Apple-TZ", "0")
	headers.Set("X-Apple-ActionSignature", core.Base64Encode(sig))
	headers.Set("Content-Length", strconv.Itoa(len(body)))
	outgoing := Request{
		Method:      "POST",
		URL:         u,
		Headers:     headers,
		Body:        body,
		HasBody:     true,
		NoRedirects: req.NoRedirects,
		Timeout:     req.Timeout,
		HasTimeout:  req.HasTimeout,
	}
	return b.sender(outgoing)
}

// OpenAmdProvider 在绑定状态目录时打开 AMD 提供者。
func (b *NativeAuthenticationBackend) OpenAmdProvider() (adi.AmdProvider, error) {
	if !b.hasState {
		return nil, nil
	}
	return OpenAmdProvider(b.stateDir)
}

// SendAmdRequest 直接透传 AMD 请求到后端 sender。
func (b *NativeAuthenticationBackend) SendAmdRequest(req Request) (Response, error) {
	return b.sender(req)
}

// RetryDelayAt 计算重试等待时长（解析 Retry-After 秒数或 HTTP 日期，上限 30s）。
func RetryDelayAt(resp Response, retry int, now core.Timestamp) (time.Duration, error) {
	fallbackMS := int64(10000) << uint(retry)
	if fallbackMS > 30000 {
		fallbackMS = 30000
	}
	fallback := time.Duration(fallbackMS) * time.Millisecond
	val, ok := resp.Header("retry-after")
	if !ok {
		return fallback, nil
	}
	trimmed := TrimUnicode(val)
	if sec, ok := ParseRustU64(trimmed); ok {
		if sec > 30 {
			return 0, core.NewError("Apple requested a wait longer than 30 seconds; try again later")
		}
		if sec < 1 {
			sec = 1
		}
		return time.Duration(sec) * time.Second, nil
	}
	if dateSec, ok := core.ParseHTTPDate(trimmed); ok {
		reqMS := (dateSec-now.Seconds)*1000 - int64(now.Nanos)/1_000_000
		if reqMS < 0 {
			reqMS = 0
		}
		if reqMS > 30000 {
			return 0, core.NewError("Apple requested a wait longer than 30 seconds; try again later")
		}
		if reqMS < 1000 {
			reqMS = 1000
		}
		return time.Duration(reqMS) * time.Millisecond, nil
	}
	return fallback, nil
}

// DSIDFromSetCookies 从 mz_at0-<dsid> / mz_at_ssl-<dsid> Set-Cookie 头中提取 DSID。
func DSIDFromSetCookies(setCookies []string) (string, bool) {
	for _, cookie := range setCookies {
		eq := strings.IndexByte(cookie, '=')
		if eq < 0 {
			continue
		}
		name := TrimUnicode(cookie[:eq])
		var dsid string
		switch {
		case strings.HasPrefix(name, "mz_at0-"):
			dsid = name[7:]
		case strings.HasPrefix(name, "mz_at_ssl-"):
			dsid = name[10:]
		default:
			continue
		}
		if core.AllDigits(dsid) {
			return dsid, true
		}
	}
	return "", false
}

type loginDialog struct {
	message     string
	explanation string
}

type loginResponseData struct {
	failureType         string
	customerMessage     string
	dialog              *loginDialog
	accountEmail        string
	firstName           string
	lastName            string
	directoryServicesID string
	passwordToken       string
}

func (r *loginResponseData) dialogMessage() (string, bool) {
	if r.dialog == nil {
		return "", false
	}
	msg := TrimUnicode(r.dialog.message)
	expl := TrimUnicode(r.dialog.explanation)
	if msg != "" && expl != "" && msg != expl {
		return fmt.Sprintf("%s: %s", msg, expl), true
	}
	if msg != "" {
		return msg, true
	}
	if expl != "" {
		return expl, true
	}
	return "", false
}

func decodeLoginResponse(value core.Plist) (loginResponseData, error) {
	if _, err := PlistMap(value); err != nil {
		return loginResponseData{}, err
	}
	var res loginResponseData
	var err error
	if res.failureType, err = PlistStringOrIntField(value, "failureType"); err != nil {
		return res, err
	}
	if res.customerMessage, err = PlistStringField(value, "customerMessage"); err != nil {
		return res, err
	}
	if dialogVal, ok := plistGet(value, "dialog"); ok {
		if _, err := PlistMap(dialogVal); err != nil {
			return res, err
		}
		msg, err := PlistStringField(dialogVal, "message")
		if err != nil {
			return res, err
		}
		expl, err := PlistStringField(dialogVal, "explanation")
		if err != nil {
			return res, err
		}
		res.dialog = &loginDialog{message: msg, explanation: expl}
	}
	if accVal, ok := plistGet(value, "accountInfo"); ok {
		if _, err := PlistMap(accVal); err != nil {
			return res, err
		}
		if res.accountEmail, err = PlistStringField(accVal, "appleId"); err != nil {
			return res, err
		}
		if addrVal, ok := plistGet(accVal, "address"); ok {
			if _, err := PlistMap(addrVal); err != nil {
				return res, err
			}
			if res.firstName, err = PlistStringField(addrVal, "firstName"); err != nil {
				return res, err
			}
			if res.lastName, err = PlistStringField(addrVal, "lastName"); err != nil {
				return res, err
			}
		}
	}
	if res.directoryServicesID, err = PlistStringOrIntField(value, "dsPersonId"); err != nil {
		return res, err
	}
	if res.passwordToken, err = PlistStringField(value, "passwordToken"); err != nil {
		return res, err
	}
	return res, nil
}

func isRetryableAuthStatus(status int) bool {
	return status == 204 || status == 403 || status == 404 || status == 429 || status >= 500
}

func isRetryableAuthTransportError(err error) bool {
	ce := core.ToError(err)
	if ce == nil {
		return false
	}
	if ce.HasKind(core.ErrorKindNetwork) {
		switch ce.Field("network") {
		case "timeout", "eof", "reset", "broken_pipe":
			return true
		}
	}
	if ce.HasKind(core.ErrorKindIo) {
		errno := syscall.Errno(ce.OSError())
		if errno == syscall.ETIMEDOUT || errno == syscall.ECONNRESET || errno == syscall.EPIPE {
			return true
		}
	}
	return false
}

func sendLoginWithRetries(ctx context.Context, backend AuthenticationBackend, req BackendRequest, signer ActionSigner, sleep SleepFunc) (Response, error) {
	var outcomes []string
	for retry := 0; retry < loginMaxAttempts; retry++ {
		if err := core.CheckOp(ctx); err != nil {
			return Response{}, err
		}
		resp, err := backend.SendAuthentication(req, signer)
		if err == nil {
			_, hasAMDAction := resp.Header(AMDActionHeader)
			accepted := hasAMDAction || !isRetryableAuthStatus(resp.Status)
			if !accepted {
				if _, decErr := PlistAs(&resp, true, decodeLoginResponse); decErr == nil {
					accepted = true
				}
			}
			if accepted {
				return resp, nil
			}
			outcomes = append(outcomes, fmt.Sprintf("HTTP %d", resp.Status))
			if retry+1 == loginMaxAttempts {
				return Response{}, core.Errorf("authentication request failed after %d attempts (%s)", loginMaxAttempts, strings.Join(outcomes, ", "))
			}
			delay, dErr := RetryDelayAt(resp, retry, core.Now())
			if dErr != nil {
				return Response{}, dErr
			}
			sleep(delay)
			continue
		}
		if !isRetryableAuthTransportError(err) {
			return Response{}, core.ToError(err).Context("authentication request failed")
		}
		outcomes = append(outcomes, "transport error")
		if retry+1 == loginMaxAttempts {
			return Response{}, core.ToError(err).Context(fmt.Sprintf("authentication request failed after %d attempts (%s)", loginMaxAttempts, strings.Join(outcomes, ", ")))
		}
		sleep(time.Duration(int64(10000)<<uint(retry)) * time.Millisecond)
	}
	return Response{}, core.NewError("authentication retries have a fixed positive limit")
}

// LoginWithBackend 使用后端提供的 SAP 配置与全局 SapSessionOpener 登录并保存账户。
func LoginWithBackend(ctx context.Context, backend AuthenticationBackend, accounts *AccountStore, input LoginInput) (Account, error) {
	cfg, err := backend.SapConfig()
	if err != nil {
		return Account{}, core.ToError(err).Context("load Store SAP configuration")
	}
	return WithSapSigner(cfg, backend.HardwareID(), "initialize SAP action signer", "close SAP action signer",
		func(sign ActionSigner) (Account, error) {
			return LoginWithConfig(ctx, backend, accounts, input, cfg, sign, func(d time.Duration) {
				core.Sleep(ctx, d)
			})
		})
}

// LoginWithSigner 使用注入的 ActionSigner 登录并保存账户。
func LoginWithSigner(ctx context.Context, backend AuthenticationBackend, accounts *AccountStore, input LoginInput, signer ActionSigner) (Account, error) {
	cfg, err := backend.SapConfig()
	if err != nil {
		return Account{}, core.ToError(err).Context("load Store SAP configuration")
	}
	return LoginWithConfig(ctx, backend, accounts, input, cfg, signer, func(d time.Duration) {
		core.Sleep(ctx, d)
	})
}

// LoginWithConfig 使用显式 SapConfig / ActionSigner / SleepFunc 执行完整登录状态机。
func LoginWithConfig(ctx context.Context, backend AuthenticationBackend, accounts *AccountStore, input LoginInput, cfg core.SapConfig, signer ActionSigner, sleep SleepFunc) (Account, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	defer input.Wipe()
	if TrimUnicode(input.Email) == "" || input.Password == "" {
		return Account{}, core.NewError("Apple ID and password are required")
	}
	authCode, err := NormalizeAuthCode(input.AuthCode)
	if err != nil {
		return Account{}, err
	}
	endpoint := cfg.AuthEndpoint
	redirects := 0
	attempt := 1
	var provisioningSteps uint32
	omitAMDOnce := false

	var (
		amdProvider adi.AmdProvider
		lockedADI   bool
	)
	if IsStoreAMDURL(endpoint) {
		adiStateMu.Lock()
		lockedADI = true
		amdProvider, err = backend.OpenAmdProvider()
		if err != nil {
			adiStateMu.Unlock()
			return Account{}, core.ToError(err).Context("initialize Store ADI device proof")
		}
		if amdProvider == nil {
			adiStateMu.Unlock()
			lockedADI = false
		}
	}
	if lockedADI {
		defer adiStateMu.Unlock()
	}

	guid := GuidFor(backend.HardwareID())
	amdSender := func(req Request) (Response, error) { return backend.SendAmdRequest(req) }

	for {
		var headers core.Headers
		if IsNativeAuthEndpoint(endpoint) {
			headers.Set("Content-Type", "application/x-apple-plist")
		} else {
			headers.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		if sf, ok := PhoneNumberStorefront(input.Email); ok {
			headers.Set("X-Apple-Store-Front", sf)
		}
		if !omitAMDOnce && IsStoreAMDURL(endpoint) && amdProvider != nil {
			amd, err := amdProvider.Headers()
			if err != nil {
				return Account{}, core.ToError(err).Context("generate Store ADI proof")
			}
			if amd != nil {
				if !ValidHeaderValue(amd.AMD) || !ValidHeaderValue(amd.AMDM) {
					return Account{}, core.NewError("failed to parse header value")
				}
				headers.Set(AMDHeader, amd.AMD)
				headers.Set(AMDMHeader, amd.AMDM)
			}
		}
		omitAMDOnce = false

		password := input.Password + authCode
		params := core.JSONObjectValue(
			core.JSONMember{Key: "appleId", Value: core.JSONStringValue(input.Email)},
			core.JSONMember{Key: "attempt", Value: core.JSONStringValue(strconv.Itoa(attempt))},
			core.JSONMember{Key: "guid", Value: core.JSONStringValue(guid)},
			core.JSONMember{Key: "password", Value: core.JSONStringValue(password)},
			core.JSONMember{Key: "rmp", Value: core.JSONStringValue("0")},
			core.JSONMember{Key: "why", Value: core.JSONStringValue("signIn")},
		)
		req := BackendRequest{
			Method:         "POST",
			URL:            endpoint.String(),
			Headers:        headers,
			Parameters:     &params,
			ResponseFormat: "plist",
			NoRedirects:    true,
			Timeout:        DefaultAuthenticationTimeout,
			HasTimeout:     true,
		}
		resp, err := sendLoginWithRetries(ctx, backend, req, signer, sleep)
		if err != nil {
			return Account{}, err
		}
		if resp.Status >= 300 && resp.Status < 400 {
			if !IsAuthenticationRedirect(resp.Status) {
				return Account{}, core.Errorf("unsupported authentication redirect status %d", resp.Status)
			}
			loc, ok := resp.Header("location")
			if !ok {
				return Account{}, core.NewError("authentication redirect is missing Location")
			}
			if redirects == loginMaxRedirects {
				return Account{}, core.NewError("too many authentication redirects")
			}
			endpoint, err = ResolveAuthRedirect(endpoint, loc)
			if err != nil {
				return Account{}, err
			}
			redirects++
			continue
		}

		challenge, hasChallenge := "", false
		if v, ok := resp.Header(AMDDataHeader); ok && TrimUnicode(v) != "" {
			challenge = TrimUnicode(v)
			hasChallenge = true
		}
		if v, ok := resp.Header(AMDActionHeader); ok && amdProvider != nil && TrimUnicode(v) != "" {
			outcome, err := HandleAMDActionWithSyncURL(amdSender, guid, amdProvider, cfg.AMDFinishURL, cfg.AMDSyncURL, TrimUnicode(v), challenge, hasChallenge, &provisioningSteps)
			if err != nil {
				return Account{}, err
			}
			if outcome.Retry {
				omitAMDOnce = outcome.OmitAMDOnce
				continue
			}
		}

		result, err := PlistAs(&resp, true, decodeLoginResponse)
		if err != nil {
			return Account{}, err
		}
		if action, ok := AMDActionFromCustomerMessage(result.customerMessage); ok && amdProvider != nil {
			outcome, err := HandleAMDActionWithSyncURL(amdSender, guid, amdProvider, cfg.AMDFinishURL, cfg.AMDSyncURL, action, challenge, hasChallenge, &provisioningSteps)
			if err != nil {
				return Account{}, err
			}
			if outcome.Retry {
				omitAMDOnce = outcome.OmitAMDOnce
				continue
			}
		}
		if attempt == 1 && result.failureType == "-5000" {
			attempt++
			continue
		}
		if result.failureType == "" && (result.customerMessage == badLoginMarker || strings.Contains(result.customerMessage, "MZFinance.BadLogin")) {
			if authCode == "" {
				return Account{}, core.NewErrorKind(core.ErrorKindAuthCodeRequired, "2FA code is required")
			}
			return Account{}, core.NewError("Apple did not complete sign-in; check your Apple ID/password or try a fresh 2FA code")
		}
		if result.failureType == "" && (result.customerMessage == accountDisabledMsg || strings.Contains(result.customerMessage, "disabled")) {
			return Account{}, core.NewError("account is disabled")
		}
		dialogMsg, hasDialog := result.dialogMessage()
		if result.failureType != "" {
			detail := result.failureType
			if hasDialog && dialogMsg != "" {
				detail = dialogMsg
			} else if result.customerMessage != "" {
				detail = result.customerMessage
			}
			return Account{}, core.Errorf("Apple authentication failed: %s", detail)
		}
		if result.passwordToken == "" && hasDialog {
			return Account{}, core.Errorf("Apple authentication failed: %s", dialogMsg)
		}
		dsid := result.directoryServicesID
		if dsid == "" {
			if hdrDSID, ok := resp.Header("x-dsid"); ok && TrimUnicode(hdrDSID) != "" {
				dsid = TrimUnicode(hdrDSID)
			} else if fromCookie, ok := DSIDFromSetCookies(resp.SetCookieHeaders); ok {
				dsid = fromCookie
			}
		}
		if resp.Status != 200 || result.passwordToken == "" || dsid == "" {
			return Account{}, core.Errorf("Apple returned no usable authentication response (HTTP %d): missing account credentials or unexpected status", resp.Status)
		}
		storefront, ok := resp.Header("x-set-apple-store-front")
		if !ok {
			storefront, ok = resp.Header("x-apple-request-store-front")
		}
		if !ok {
			return Account{}, core.NewError("authentication response has no storefront header")
		}
		email := result.accountEmail
		if email == "" {
			email = input.Email
		}
		pod, _ := resp.Header("pod")
		account := Account{
			Email:               email,
			PasswordToken:       result.passwordToken,
			DirectoryServicesID: dsid,
			Name:                TrimUnicode(fmt.Sprintf("%s %s", TrimUnicode(result.firstName), TrimUnicode(result.lastName))),
			StoreFront:          storefront,
			Password:            input.Password,
			Pod:                 pod,
		}
		if err := core.CheckOp(ctx); err != nil {
			WipeAccount(&account)
			return Account{}, err
		}
		if err := accounts.Save(account); err != nil {
			WipeAccount(&account)
			return Account{}, core.ToError(err).Context("save App Store account")
		}
		return account, nil
	}
}
