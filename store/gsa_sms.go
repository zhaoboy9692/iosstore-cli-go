package store

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/cookiejar"
	"strconv"
	"strings"
	"sync"
	"time"

	"iosstore/adi"
	"iosstore/core"
)

const (
	// RFC 5054 2048-bit MODP Group prime N (g = 2), used by Apple GrandSlam SRP-6a.
	gsaSRP2048NHex = "" +
		"AC6BDB41324A9A9BF166DE5E1389582FAF72B6651987EE07FC3192943DB56050" +
		"A37329CBB4A099ED8193E0757767A13DD52312AB4B03310DCD7F48A9DA04FD50" +
		"E8083969EDB767B0CF6095179A163AB3661A05FBD5FAAAE82918A9962F0B93B8" +
		"55F97993EC975EEAA80D740ADBF4FF747359D041D5C33EA71D281E446B14773B" +
		"CA97B43A23FB801676BD207A436C6481F1D2B9078717461A5B9D32E688F87748" +
		"544523B524B0D57D5EA77A2775D2ECFA032CFBDBF52FB3786160279004E57AE6" +
		"AF874E7303CE53299CCC041C7BC308D82A5698F3A8D0C38271AE35F8E9DBFBB6" +
		"94B5C803D89F7AE435DE236D525F54759B65E372FCD68EF20FA7111F9E4AFF73"

	gsaStartProvisioningURL  = "https://gsa.apple.com/grandslam/MidService/startMachineProvisioning"
	gsaFinishProvisioningURL = "https://gsa.apple.com/grandslam/MidService/finishMachineProvisioning"
	gsaServiceURL            = "https://gsa.apple.com/grandslam/GsService2"
	gsaAuthMethodsURL        = "https://gsa.apple.com/auth"
	gsaVerifyPhoneURL        = "https://gsa.apple.com/auth/verify/phone"
	gsaVerifyPhoneCodeURL    = "https://gsa.apple.com/auth/verify/phone/securitycode"

	gsaDefaultClientInfo = "<MacBookPro18,3> <Mac OS X;13.4.1;22F8> <com.apple.AOSKit/282 (com.apple.accountsd/113)>"
	gsaDefaultUserAgent  = "akd/1.0 CFNetwork/1408.0.4 Darwin/22.5.0"
	gsaAuthUserAgent     = "Xcode"
	gsaHTTPTimeout       = 25 * time.Second
	gsaMaxHTTPRetries    = 3
)

// GSATrustedPhone 描述 Apple ID 绑定的受信任短信/语音 2FA 手机号（脱敏）。
type GSATrustedPhone struct {
	ID                 int    `json:"id"`
	NumberWithDialCode string `json:"numberWithDialCode"`
	ObfuscatedNumber   string `json:"obfuscatedNumber"`
	LastTwoDigits      string `json:"lastTwoDigits"`
	PushMode           string `json:"pushMode"`
	NonFTEU            bool   `json:"nonFTEU"`
}

// GSASMSDispatchResult 表示 GSA 2FA 手机号查询或短信发送结果。
type GSASMSDispatchResult struct {
	SessionID     string            `json:"sessionId,omitempty"`
	Email         string            `json:"email"`
	Requires2FA   bool              `json:"requires2fa"`
	Sent          bool              `json:"sent"`
	Mode          string            `json:"mode,omitempty"`
	Phone         *GSATrustedPhone  `json:"phone,omitempty"`
	TrustedPhones []GSATrustedPhone `json:"trustedPhones"`
}

// GSASession 保存一次纯 Go GrandSlam (GSA) 认证及 2FA 会话状态。
type GSASession struct {
	Email         string
	DeviceID      [16]byte
	DeviceUUID    string
	LUHex         string
	RInfo         int64
	ADSID         string
	IDMSToken     string
	PETToken      string
	HBToken       string
	StatusCode    int64
	AuthAction    string
	Requires2FA   bool
	TrustedPhones []GSATrustedPhone

	provider   *adi.PureADIHeadersProvider
	client     *http.Client
	clientInfo string
	userAgent  string
	baseURL    string // 测试用覆写，空表示默认 https://gsa.apple.com
}

func gsaSHA256(b []byte) []byte {
	s := sha256.Sum256(b)
	return s[:]
}

func gsaHMACSHA256(key, msg []byte) []byte {
	m := hmac.New(sha256.New, key)
	m.Write(msg)
	return m.Sum(nil)
}

// gsaPBKDF2SHA256 实现标准 RFC 2898 PBKDF2-HMAC-SHA256（仅依赖 Go 标准库）。
func gsaPBKDF2SHA256(password, salt []byte, iter, keyLen int) []byte {
	if iter <= 0 || keyLen <= 0 {
		return nil
	}
	const hashLen = 32
	numBlocks := (keyLen + hashLen - 1) / hashLen
	out := make([]byte, 0, numBlocks*hashLen)
	for block := 1; block <= numBlocks; block++ {
		mac := hmac.New(sha256.New, password)
		mac.Write(salt)
		mac.Write([]byte{
			byte(block >> 24),
			byte(block >> 16),
			byte(block >> 8),
			byte(block),
		})
		u := mac.Sum(nil)
		t := make([]byte, len(u))
		copy(t, u)
		for i := 1; i < iter; i++ {
			mac.Reset()
			mac.Write(u)
			u = mac.Sum(u[:0])
			for j := range t {
				t[j] ^= u[j]
			}
		}
		out = append(out, t...)
	}
	return out[:keyLen]
}

func gsaPad256(v *big.Int) []byte {
	out := make([]byte, 256)
	b := v.Bytes()
	if len(b) >= 256 {
		copy(out, b[len(b)-256:])
		return out
	}
	copy(out[256-len(b):], b)
	return out
}

// gsaDeriveS2KKey 按 Apple GSA s2k / s2k_fo 规范派生 32 字节密码密钥。
func gsaDeriveS2KKey(password string, salt []byte, iterations int, protocol string) ([]byte, error) {
	pwSHA := gsaSHA256([]byte(password))
	var pwIn []byte
	switch protocol {
	case "s2k":
		pwIn = pwSHA
	case "s2k_fo":
		pwIn = []byte(hex.EncodeToString(pwSHA))
	default:
		return nil, core.Errorf("unsupported Apple GSA password protocol %q", protocol)
	}
	return gsaPBKDF2SHA256(pwIn, salt, iterations, 32), nil
}

// gsaComputeSRPProof 计算 RFC 5054 2048-bit + Apple no_username_in_x 变体的 (M1, M2, K)。
func gsaComputeSRPProof(email string, dk, salt []byte, a, A, B *big.Int) (m1, m2, sessionKey []byte, err error) {
	N, ok := new(big.Int).SetString(gsaSRP2048NHex, 16)
	if !ok {
		return nil, nil, nil, core.NewError("invalid RFC 5054 prime")
	}
	if new(big.Int).Mod(B, N).Sign() == 0 {
		return nil, nil, nil, core.NewError("invalid SRP server ephemeral key B")
	}
	g := big.NewInt(2)
	nBytes := gsaPad256(N)
	gPad := gsaPad256(g)

	k := new(big.Int).SetBytes(gsaSHA256(append(append([]byte{}, nBytes...), gPad...)))
	u := new(big.Int).SetBytes(gsaSHA256(append(append([]byte{}, gsaPad256(A)...), gsaPad256(B)...)))
	if u.Sign() == 0 {
		return nil, nil, nil, core.NewError("invalid SRP scrambling parameter u")
	}

	// Apple GSA omits username in x: x = H(salt || H(":" || dk)).
	xInner := gsaSHA256(append([]byte(":"), dk...))
	x := new(big.Int).SetBytes(gsaSHA256(append(append([]byte{}, salt...), xInner...)))

	gx := new(big.Int).Exp(g, x, N)
	kgx := new(big.Int).Mod(new(big.Int).Mul(k, gx), N)
	base := new(big.Int).Mod(new(big.Int).Sub(B, kgx), N)
	exp := new(big.Int).Add(a, new(big.Int).Mul(u, x))
	S := new(big.Int).Exp(base, exp, N)
	sessionKey = gsaSHA256(S.Bytes())

	hN := gsaSHA256(nBytes)
	hG := gsaSHA256(gPad)
	hNG := make([]byte, 32)
	for i := 0; i < 32; i++ {
		hNG[i] = hN[i] ^ hG[i]
	}

	var m1Buf bytes.Buffer
	m1Buf.Write(hNG)
	m1Buf.Write(gsaSHA256([]byte(email)))
	m1Buf.Write(salt)
	m1Buf.Write(A.Bytes())
	m1Buf.Write(B.Bytes())
	m1Buf.Write(sessionKey)
	m1 = gsaSHA256(m1Buf.Bytes())

	var m2Buf bytes.Buffer
	m2Buf.Write(A.Bytes())
	m2Buf.Write(m1)
	m2Buf.Write(sessionKey)
	m2 = gsaSHA256(m2Buf.Bytes())
	return m1, m2, sessionKey, nil
}

// gsaDecryptSPD 使用 SRP 会话密钥 K 解密 Apple GSA 返回的 spd（AES-256-CBC + PKCS7）。
func gsaDecryptSPD(sessionKey, spd []byte) ([]byte, error) {
	if len(spd) == 0 || len(spd)%aes.BlockSize != 0 {
		return nil, core.Errorf("invalid GSA spd length %d", len(spd))
	}
	aesKey := gsaHMACSHA256(sessionKey, []byte("extra data key:"))
	iv := gsaHMACSHA256(sessionKey, []byte("extra data iv:"))[:aes.BlockSize]
	block, err := aes.NewCipher(aesKey)
	if err != nil {
		return nil, err
	}
	plain := make([]byte, len(spd))
	cipher.NewCBCDecrypter(block, iv).CryptBlocks(plain, spd)
	padLen := int(plain[len(plain)-1])
	if padLen == 0 || padLen > aes.BlockSize || padLen > len(plain) {
		return nil, core.Errorf("invalid GSA spd PKCS7 padding %d", padLen)
	}
	for i := len(plain) - padLen; i < len(plain); i++ {
		if int(plain[i]) != padLen {
			return nil, core.NewError("corrupt GSA spd PKCS7 padding")
		}
	}
	return plain[:len(plain)-padLen], nil
}

func gsaFormatDeviceUUID(id [16]byte) string {
	return strings.ToUpper(fmt.Sprintf("%x-%x-%x-%x-%x", id[0:4], id[4:6], id[6:8], id[8:10], id[10:16]))
}

func gsaEndpoint(baseURL, defaultURL string) string {
	if baseURL == "" {
		return defaultURL
	}
	const prefix = "https://gsa.apple.com"
	return strings.TrimRight(baseURL, "/") + strings.TrimPrefix(defaultURL, prefix)
}

func gsaDoWithRetry(ctx context.Context, client *http.Client, buildReq func() (*http.Request, error)) (int, http.Header, []byte, error) {
	var lastErr error
	for attempt := 0; attempt < gsaMaxHTTPRetries; attempt++ {
		if ctx != nil && ctx.Err() != nil {
			return 0, nil, nil, ctx.Err()
		}
		req, err := buildReq()
		if err != nil {
			return 0, nil, nil, err
		}
		if ctx != nil {
			req = req.WithContext(ctx)
		}
		resp, err := client.Do(req)
		if err != nil {
			lastErr = err
			if attempt+1 < gsaMaxHTTPRetries {
				time.Sleep(time.Duration(attempt+1) * 250 * time.Millisecond)
				continue
			}
			return 0, nil, nil, err
		}
		raw, rerr := io.ReadAll(resp.Body)
		resp.Body.Close()
		if rerr != nil {
			lastErr = rerr
			if attempt+1 < gsaMaxHTTPRetries {
				time.Sleep(time.Duration(attempt+1) * 250 * time.Millisecond)
				continue
			}
			return 0, nil, nil, rerr
		}
		return resp.StatusCode, resp.Header, raw, nil
	}
	return 0, nil, nil, lastErr
}

func (s *GSASession) postGSAPlist(ctx context.Context, endpoint string, reqDict core.Plist, extra map[string]string) (core.Plist, error) {
	body := core.PlistDictValue(
		core.PlistMember{Key: "Header", Value: core.PlistDictValue(
			core.PlistMember{Key: "Version", Value: core.PlistStringValue("1.0.1")},
		)},
		core.PlistMember{Key: "Request", Value: reqDict},
	)
	xmlBytes, err := body.ToXML()
	if err != nil {
		return core.Plist{}, err
	}
	status, _, raw, err := gsaDoWithRetry(ctx, s.client, func() (*http.Request, error) {
		req, err := http.NewRequest("POST", endpoint, bytes.NewReader(xmlBytes))
		if err != nil {
			return nil, err
		}
		req.Header.Set("Content-Type", "text/x-xml-plist")
		req.Header.Set("Accept", "*/*")
		req.Header.Set("User-Agent", s.userAgent)
		req.Header.Set("X-MMe-Client-Info", s.clientInfo)
		for k, v := range extra {
			req.Header.Set(k, v)
		}
		return req, nil
	})
	if err != nil {
		return core.Plist{}, core.ToError(err).Context("send GSA plist request")
	}
	if status != http.StatusOK {
		return core.Plist{}, core.Errorf("Apple GSA returned HTTP %d", status)
	}
	parsed, err := core.ParsePlist(raw)
	if err != nil {
		return core.Plist{}, core.ToError(err).Context("decode GSA plist response")
	}
	return parsed, nil
}

func (s *GSASession) provisionGSAADI(ctx context.Context) error {
	if _, err := io.ReadFull(rand.Reader, s.DeviceID[:]); err != nil {
		return core.ToError(err).Context("generate GSA device id")
	}
	s.DeviceUUID = gsaFormatDeviceUUID(s.DeviceID)
	s.LUHex = strings.ToUpper(hex.EncodeToString(gsaSHA256([]byte(s.DeviceUUID))))
	provHeaders := map[string]string{
		"X-Mme-Device-Id":       s.DeviceUUID,
		"X-Apple-I-Client-Time": time.Now().UTC().Format("2006-01-02T15:04:05Z"),
		"X-Apple-I-MD-LU":       s.LUHex,
		"X-Apple-I-SRL-NO":      "0",
		"X-Apple-I-TimeZone":    "UTC",
		"X-Apple-Locale":        "en_US",
	}

	startPlist, err := s.postGSAPlist(ctx, gsaEndpoint(s.baseURL, gsaStartProvisioningURL), core.PlistDictValue(), provHeaders)
	if err != nil {
		return core.ToError(err).Context("GSA startMachineProvisioning")
	}
	sr := startPlist.Get("Response")
	if sr == nil {
		return core.NewError("GSA startMachineProvisioning response missing Response dict")
	}
	spimVal := sr.Get("spim")
	if spimVal == nil {
		return core.NewError("GSA startMachineProvisioning response missing spim")
	}
	spimB64, _ := spimVal.AsString()
	spim, err := base64.StdEncoding.DecodeString(core.TrimASCII(spimB64))
	if err != nil {
		return core.ToError(err).Context("decode GSA spim")
	}

	sessID, cpim, provSess, err := adi.StartProvisioningRandomWithDSIDAndSessionPure(spim, s.DeviceID, adi.GSADSIDArg)
	if err != nil {
		return core.ToError(err).Context("pure-Go CoreADI StartProvisioning (GSA DSID=-2)")
	}

	finishReq := core.PlistDictValue(
		core.PlistMember{Key: "cpim", Value: core.PlistStringValue(base64.StdEncoding.EncodeToString(cpim))},
	)
	finishPlist, err := s.postGSAPlist(ctx, gsaEndpoint(s.baseURL, gsaFinishProvisioningURL), finishReq, provHeaders)
	if err != nil {
		return core.ToError(err).Context("GSA finishMachineProvisioning")
	}
	fr := finishPlist.Get("Response")
	if fr == nil {
		return core.NewError("GSA finishMachineProvisioning response missing Response dict")
	}
	if st := fr.Get("Status"); st != nil {
		if ecVal := st.Get("ec"); ecVal != nil {
			if ec, ok := ecVal.AsInteger(); ok && ec != 0 {
				em := ""
				if emVal := st.Get("em"); emVal != nil {
					em, _ = emVal.AsString()
				}
				return core.Errorf("GSA finishMachineProvisioning failed (ec=%d): %s", ec, em)
			}
		}
	}
	ptmVal := fr.Get("ptm")
	tkVal := fr.Get("tk")
	if ptmVal == nil || tkVal == nil {
		return core.NewError("GSA finishMachineProvisioning missing ptm/tk")
	}
	ptmB64, _ := ptmVal.AsString()
	tkB64, _ := tkVal.AsString()
	ptm, err := base64.StdEncoding.DecodeString(core.TrimASCII(ptmB64))
	if err != nil {
		return core.ToError(err).Context("decode GSA ptm")
	}
	tkBytes, err := base64.StdEncoding.DecodeString(core.TrimASCII(tkB64))
	if err != nil || len(tkBytes) != 16 {
		return core.NewError("invalid GSA tk")
	}
	var tk16 [16]byte
	copy(tk16[:], tkBytes)

	s.RInfo = 17106176
	if rinfoVal := fr.Get("X-Apple-I-MD-RINFO"); rinfoVal != nil {
		if rs, ok := rinfoVal.AsString(); ok {
			if parsed, perr := strconv.ParseInt(core.TrimASCII(rs), 10, 64); perr == nil {
				s.RInfo = parsed
			}
		} else if ri, ok := rinfoVal.AsInteger(); ok {
			s.RInfo = ri
		}
	}

	now := time.Now()
	ret32, _, n1, n2, n3, err := adi.EndProvisioningWithSessionAndSecretsPure(
		sessID, ptm, tk16, s.DeviceID, provSess, now.Unix(), int64(now.Nanosecond()/1000),
	)
	if err != nil || ret32 != 0 {
		return core.Errorf("pure-Go CoreADI EndProvisioning failed (ret=%d): %v", ret32, err)
	}
	prov, err := adi.NewPureADIHeadersProviderFromN123(n1, n2, n3)
	if err != nil {
		return core.ToError(err).Context("initialize GSA PureADIHeadersProvider")
	}
	s.provider = prov
	return nil
}

func (s *GSASession) buildCPD() (core.Plist, error) {
	if s.provider == nil {
		return core.Plist{}, core.NewError("GSA ADI provider is not initialized")
	}
	otpB64, midB64, err := s.provider.Headers()
	if err != nil {
		return core.Plist{}, err
	}
	return core.PlistDictValue(
		core.PlistMember{Key: "X-Apple-I-Client-Time", Value: core.PlistStringValue(time.Now().UTC().Format("2006-01-02T15:04:05Z"))},
		core.PlistMember{Key: "X-Apple-I-MD", Value: core.PlistStringValue(otpB64)},
		core.PlistMember{Key: "X-Apple-I-MD-LU", Value: core.PlistStringValue(s.LUHex)},
		core.PlistMember{Key: "X-Apple-I-MD-M", Value: core.PlistStringValue(midB64)},
		core.PlistMember{Key: "X-Apple-I-MD-RINFO", Value: core.PlistStringValue(strconv.FormatInt(s.RInfo, 10))},
		core.PlistMember{Key: "X-Apple-I-SRL-NO", Value: core.PlistStringValue("0")},
		core.PlistMember{Key: "X-Apple-I-TimeZone", Value: core.PlistStringValue("UTC")},
		core.PlistMember{Key: "X-Apple-Locale", Value: core.PlistStringValue("en_US")},
		core.PlistMember{Key: "X-Mme-Device-Id", Value: core.PlistStringValue(s.DeviceUUID)},
		core.PlistMember{Key: "bootstrap", Value: core.PlistBoolValue(true)},
		core.PlistMember{Key: "icscrec", Value: core.PlistBoolValue(true)},
		core.PlistMember{Key: "loc", Value: core.PlistStringValue("en_US")},
		core.PlistMember{Key: "pbe", Value: core.PlistBoolValue(false)},
		core.PlistMember{Key: "prkgen", Value: core.PlistBoolValue(true)},
		core.PlistMember{Key: "svct", Value: core.PlistStringValue("iCloud")},
	), nil
}

// GSAAuthenticate 使用纯 Go CoreADI (DSID=-2) 与 RFC 5054 SRP-6a 完成 Apple GSA 登录握手；
// 若账号需要 2FA，会自动拉取受信任手机号列表供短信/语音验证码使用。
func GSAAuthenticate(ctx context.Context, email, password string) (*GSASession, error) {
	return gsaAuthenticateWithOptions(ctx, email, password, "", nil)
}

func gsaAuthenticateWithOptions(ctx context.Context, email, password, baseURL string, client *http.Client) (*GSASession, error) {
	email = TrimUnicode(email)
	if email == "" || password == "" {
		return nil, core.NewError("Apple ID and password are required")
	}
	if client == nil {
		jar, _ := cookiejar.New(nil)
		client = &http.Client{Timeout: gsaHTTPTimeout, Jar: jar}
	}
	s := &GSASession{
		Email:      email,
		client:     client,
		clientInfo: gsaDefaultClientInfo,
		userAgent:  gsaDefaultUserAgent,
		baseURL:    baseURL,
	}
	if err := s.provisionGSAADI(ctx); err != nil {
		return nil, err
	}
	if err := s.Reauthenticate(ctx, password); err != nil {
		return nil, err
	}
	return s, nil
}

// Reauthenticate 在已有 GSA 会话（同一 ADI 设备与 CookieJar）上重新执行 GsService2 SRP-6a 握手；
// 在 VerifySMSCode 通过后调用即可换取完整的、已过 2FA 的 PET 令牌。
func (s *GSASession) Reauthenticate(ctx context.Context, password string) error {
	if s == nil || s.provider == nil {
		return core.NewError("GSA session is not provisioned")
	}
	email := s.Email
	cpd, err := s.buildCPD()
	if err != nil {
		return err
	}

	N, _ := new(big.Int).SetString(gsaSRP2048NHex, 16)
	g := big.NewInt(2)
	aBytes := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, aBytes); err != nil {
		return core.ToError(err).Context("generate SRP ephemeral secret")
	}
	a := new(big.Int).SetBytes(aBytes)
	A := new(big.Int).Exp(g, a, N)

	initReq := core.PlistDictValue(
		core.PlistMember{Key: "A2k", Value: core.PlistDataValue(A.Bytes())},
		core.PlistMember{Key: "cpd", Value: cpd},
		core.PlistMember{Key: "o", Value: core.PlistStringValue("init")},
		core.PlistMember{Key: "ps", Value: core.PlistArrayValue(core.PlistStringValue("s2k"), core.PlistStringValue("s2k_fo"))},
		core.PlistMember{Key: "u", Value: core.PlistStringValue(email)},
	)
	initPlist, err := s.postGSAPlist(ctx, gsaEndpoint(s.baseURL, gsaServiceURL), initReq, nil)
	if err != nil {
		return core.ToError(err).Context("GSA SRP init")
	}
	ir := initPlist.Get("Response")
	if ir == nil {
		return core.NewError("GSA SRP init missing Response")
	}
	if st := ir.Get("Status"); st != nil {
		if ecVal := st.Get("ec"); ecVal != nil {
			if ec, ok := ecVal.AsInteger(); ok && ec != 0 {
				em := ""
				if emVal := st.Get("em"); emVal != nil {
					em, _ = emVal.AsString()
				}
				return core.Errorf("GSA init rejected (ec=%d): %s", ec, em)
			}
		}
	}

	spVal := ir.Get("sp")
	saltVal := ir.Get("s")
	iterVal := ir.Get("i")
	bVal := ir.Get("B")
	cVal := ir.Get("c")
	if spVal == nil || saltVal == nil || iterVal == nil || bVal == nil || cVal == nil {
		return core.NewError("GSA SRP init response missing challenge parameters")
	}
	proto, _ := spVal.AsString()
	salt, _ := saltVal.AsData()
	iter, _ := iterVal.AsInteger()
	BBytes, _ := bVal.AsData()
	cStr, _ := cVal.AsString()

	dk, err := gsaDeriveS2KKey(password, salt, int(iter), proto)
	if err != nil {
		return err
	}
	defer core.SecureZero(dk)

	B := new(big.Int).SetBytes(BBytes)
	m1, wantM2, sessionKey, err := gsaComputeSRPProof(email, dk, salt, a, A, B)
	if err != nil {
		return err
	}
	defer core.SecureZero(sessionKey)

	compReq := core.PlistDictValue(
		core.PlistMember{Key: "M1", Value: core.PlistDataValue(m1)},
		core.PlistMember{Key: "c", Value: core.PlistStringValue(cStr)},
		core.PlistMember{Key: "cpd", Value: cpd},
		core.PlistMember{Key: "o", Value: core.PlistStringValue("complete")},
		core.PlistMember{Key: "u", Value: core.PlistStringValue(email)},
	)
	compPlist, err := s.postGSAPlist(ctx, gsaEndpoint(s.baseURL, gsaServiceURL), compReq, nil)
	if err != nil {
		return core.ToError(err).Context("GSA SRP complete")
	}
	cr := compPlist.Get("Response")
	if cr == nil {
		return core.NewError("GSA SRP complete missing Response")
	}
	st := cr.Get("Status")
	if st == nil {
		return core.NewError("GSA SRP complete missing Status")
	}
	if ecVal := st.Get("ec"); ecVal != nil {
		if ec, ok := ecVal.AsInteger(); ok && ec != 0 {
			em := ""
			if emVal := st.Get("em"); emVal != nil {
				em, _ = emVal.AsString()
			}
			return core.Errorf("Apple GSA rejected credentials (ec=%d): %s", ec, em)
		}
	}
	if m2Val := cr.Get("M2"); m2Val != nil {
		if gotM2, ok := m2Val.AsData(); ok && len(gotM2) > 0 && !bytes.Equal(gotM2, wantM2) {
			return core.NewError("GSA server SRP M2 proof mismatch")
		}
	}
	s.AuthAction = ""
	if auVal := st.Get("au"); auVal != nil {
		s.AuthAction, _ = auVal.AsString()
	}
	var hsc int64
	if hscVal := st.Get("hsc"); hscVal != nil {
		hsc, _ = hscVal.AsInteger()
	}
	s.StatusCode = hsc

	spdVal := cr.Get("spd")
	if spdVal == nil {
		return core.NewError("GSA SRP complete missing spd")
	}
	spdEnc, _ := spdVal.AsData()
	spdPlain, err := gsaDecryptSPD(sessionKey, spdEnc)
	if err != nil {
		return err
	}
	spdWrapped := spdPlain
	if bytes.HasPrefix(bytes.TrimSpace(spdPlain), []byte("<dict>")) {
		spdWrapped = append(append([]byte(`<?xml version="1.0" encoding="UTF-8"?><plist version="1.0">`), spdPlain...), []byte(`</plist>`)...)
	}
	spdPlist, err := core.ParsePlist(spdWrapped)
	if err != nil {
		return core.ToError(err).Context("parse decrypted GSA spd")
	}
	if v := spdPlist.Get("adsid"); v != nil {
		s.ADSID, _ = v.AsString()
	}
	if v := spdPlist.Get("GsIdmsToken"); v != nil {
		s.IDMSToken, _ = v.AsString()
	}
	if v := spdPlist.Get("status-code"); v != nil {
		if sc, ok := v.AsInteger(); ok && sc != 0 {
			s.StatusCode = sc
		}
	}
	s.PETToken = ""
	s.HBToken = ""
	if tDict := spdPlist.Get("t"); tDict != nil {
		if petDict := tDict.Get("com.apple.gs.idms.pet"); petDict != nil {
			if tok := petDict.Get("token"); tok != nil {
				s.PETToken, _ = tok.AsString()
			}
		}
		if hbDict := tDict.Get("com.apple.gs.idms.hb"); hbDict != nil {
			if tok := hbDict.Get("token"); tok != nil {
				s.HBToken, _ = tok.AsString()
			}
		}
	}

	if s.AuthAction == "trustedDeviceSecondaryAuth" || s.AuthAction == "secondaryAuth" || hsc == http.StatusConflict {
		s.Requires2FA = true
		if s.ADSID != "" && s.IDMSToken != "" {
			phones, err := s.FetchTrustedPhones(ctx)
			if err == nil {
				s.TrustedPhones = phones
			}
		}
	} else {
		s.Requires2FA = false
	}
	return nil
}

// Headers 返回当前 GSA 会话的实时 Anisette (otp, mid) Base64 头。
func (s *GSASession) Headers() (string, string, error) {
	if s == nil || s.provider == nil {
		return "", "", core.NewError("GSA ADI provider is not initialized")
	}
	return s.provider.Headers()
}

func (s *GSASession) doGSAAuthJSON(ctx context.Context, method, endpoint string, payload any) (int, []byte, error) {
	if s.ADSID == "" || s.IDMSToken == "" {
		return 0, nil, core.NewError("GSA session missing adsid or GsIdmsToken")
	}
	if s.provider == nil {
		return 0, nil, core.NewError("GSA ADI provider is not initialized")
	}
	var bodyBytes []byte
	if payload != nil {
		var err error
		bodyBytes, err = json.Marshal(payload)
		if err != nil {
			return 0, nil, err
		}
	}
	identityToken := base64.StdEncoding.EncodeToString([]byte(s.ADSID + ":" + s.IDMSToken))
	otpB64, midB64, err := s.provider.Headers()
	if err != nil {
		return 0, nil, err
	}
	status, _, raw, err := gsaDoWithRetry(ctx, s.client, func() (*http.Request, error) {
		var r io.Reader
		if len(bodyBytes) > 0 {
			r = bytes.NewReader(bodyBytes)
		}
		req, err := http.NewRequest(method, endpoint, r)
		if err != nil {
			return nil, err
		}
		req.Header.Set("User-Agent", gsaAuthUserAgent)
		req.Header.Set("Accept", "application/json")
		if len(bodyBytes) > 0 {
			req.Header.Set("Content-Type", "application/json")
		}
		req.Header.Set("Accept-Language", "en-us")
		req.Header.Set("X-Apple-Identity-Token", identityToken)
		req.Header.Set("X-MMe-Client-Info", s.clientInfo)
		req.Header.Set("X-Mme-Device-Id", s.DeviceUUID)
		req.Header.Set("X-Apple-I-Client-Time", time.Now().UTC().Format("2006-01-02T15:04:05Z"))
		req.Header.Set("X-Apple-I-MD", otpB64)
		req.Header.Set("X-Apple-I-MD-M", midB64)
		req.Header.Set("X-Apple-I-MD-RINFO", strconv.FormatInt(s.RInfo, 10))
		req.Header.Set("X-Apple-I-MD-LU", s.LUHex)
		req.Header.Set("X-Apple-I-SRL-NO", "0")
		req.Header.Set("X-Apple-I-TimeZone", "UTC")
		req.Header.Set("X-Apple-Locale", "en_US")
		return req, nil
	})
	return status, raw, err
}

type gsaPhoneAuthResponse struct {
	TrustedPhoneNumbers []GSATrustedPhone `json:"trustedPhoneNumbers"`
	PhoneNumber         *GSATrustedPhone  `json:"phoneNumber"`
	TrustedPhoneNumber  *GSATrustedPhone  `json:"trustedPhoneNumber"`
	Mode                string            `json:"mode"`
	ServiceErrors       []struct {
		Code    string `json:"code"`
		Title   string `json:"title"`
		Message string `json:"message"`
	} `json:"serviceErrors"`
}

func formatGSAServiceError(prefix string, status int, parsed gsaPhoneAuthResponse) error {
	if len(parsed.ServiceErrors) > 0 {
		se := parsed.ServiceErrors[0]
		msg := TrimUnicode(se.Message)
		if msg == "" {
			msg = TrimUnicode(se.Title)
		}
		if se.Code != "" {
			return core.Errorf("%s (HTTP %d, code %s): %s", prefix, status, se.Code, msg)
		}
		return core.Errorf("%s (HTTP %d): %s", prefix, status, msg)
	}
	return core.Errorf("%s (HTTP %d)", prefix, status)
}

// FetchTrustedPhones 调用 GET https://gsa.apple.com/auth 获取账号绑定的受信任手机号列表。
func (s *GSASession) FetchTrustedPhones(ctx context.Context) ([]GSATrustedPhone, error) {
	status, raw, err := s.doGSAAuthJSON(ctx, "GET", gsaEndpoint(s.baseURL, gsaAuthMethodsURL), nil)
	if err != nil {
		return nil, core.ToError(err).Context("fetch GSA trusted phone numbers")
	}
	var parsed gsaPhoneAuthResponse
	if jerr := json.Unmarshal(raw, &parsed); jerr != nil {
		return nil, core.Errorf("decode GSA trusted phone response (HTTP %d): %v", status, jerr)
	}
	if status < 200 || status >= 300 {
		return nil, formatGSAServiceError("Apple rejected trusted phone query", status, parsed)
	}
	s.TrustedPhones = parsed.TrustedPhoneNumbers
	return parsed.TrustedPhoneNumbers, nil
}

// SendSMSCode 调用 PUT https://gsa.apple.com/auth/verify/phone 向指定受信任手机号发送 2FA 短信或语音验证码。
func (s *GSASession) SendSMSCode(ctx context.Context, phoneID int, mode string) (*GSATrustedPhone, error) {
	mode = strings.ToLower(TrimUnicode(mode))
	if mode == "" {
		mode = "sms"
	}
	if mode != "sms" && mode != "voice" {
		return nil, core.Errorf("unsupported verification mode %q (expected sms or voice)", mode)
	}
	if phoneID <= 0 {
		if len(s.TrustedPhones) == 0 {
			phones, err := s.FetchTrustedPhones(ctx)
			if err != nil {
				return nil, err
			}
			s.TrustedPhones = phones
		}
		if len(s.TrustedPhones) == 0 {
			return nil, core.NewError("this Apple Account has no trusted phone numbers configured for SMS 2FA")
		}
		phoneID = s.TrustedPhones[0].ID
	}

	payload := map[string]any{
		"phoneNumber": map[string]any{"id": phoneID},
		"mode":        mode,
	}
	status, raw, err := s.doGSAAuthJSON(ctx, "PUT", gsaEndpoint(s.baseURL, gsaVerifyPhoneURL), payload)
	if err != nil {
		return nil, core.ToError(err).Context("request GSA SMS verification code")
	}
	var parsed gsaPhoneAuthResponse
	_ = json.Unmarshal(raw, &parsed)
	if len(parsed.TrustedPhoneNumbers) > 0 {
		s.TrustedPhones = parsed.TrustedPhoneNumbers
	}
	if status < 200 || status >= 300 {
		return nil, formatGSAServiceError("Apple rejected SMS verification code request", status, parsed)
	}
	if parsed.TrustedPhoneNumber != nil {
		return parsed.TrustedPhoneNumber, nil
	}
	if parsed.PhoneNumber != nil {
		return parsed.PhoneNumber, nil
	}
	for i := range s.TrustedPhones {
		if s.TrustedPhones[i].ID == phoneID {
			p := s.TrustedPhones[i]
			return &p, nil
		}
	}
	return &GSATrustedPhone{ID: phoneID, PushMode: mode}, nil
}

// VerifySMSCode 调用 POST https://gsa.apple.com/auth/verify/phone/securitycode 验证 6 位短信验证码。
func (s *GSASession) VerifySMSCode(ctx context.Context, phoneID int, code, mode string) error {
	normalized, err := NormalizeAuthCode(code)
	if err != nil {
		return err
	}
	if normalized == "" {
		return core.NewError("6-digit verification code is required")
	}
	mode = strings.ToLower(TrimUnicode(mode))
	if mode == "" {
		mode = "sms"
	}
	if phoneID <= 0 {
		if len(s.TrustedPhones) > 0 {
			phoneID = s.TrustedPhones[0].ID
		} else {
			phoneID = 1
		}
	}
	payload := map[string]any{
		"phoneNumber":  map[string]any{"id": phoneID},
		"securityCode": map[string]any{"code": normalized},
		"mode":         mode,
	}
	status, raw, err := s.doGSAAuthJSON(ctx, "POST", gsaEndpoint(s.baseURL, gsaVerifyPhoneCodeURL), payload)
	if err != nil {
		return core.ToError(err).Context("verify GSA SMS code")
	}
	if status < 200 || status >= 300 {
		var parsed gsaPhoneAuthResponse
		_ = json.Unmarshal(raw, &parsed)
		if errors.Is(err, context.Canceled) {
			return err
		}
		return formatGSAServiceError("Apple rejected SMS verification code", status, parsed)
	}
	return nil
}

type cachedGSASession struct {
	sess      *GSASession
	phoneID   int
	mode      string
	createdAt time.Time
}

var (
	gsaSessionMu    sync.Mutex
	gsaSessionCache = map[string]cachedGSASession{}
)

func putCachedGSASession(sess *GSASession, phoneID int, mode string) string {
	var raw [16]byte
	_, _ = io.ReadFull(rand.Reader, raw[:])
	id := hex.EncodeToString(raw[:])
	now := time.Now()
	gsaSessionMu.Lock()
	defer gsaSessionMu.Unlock()
	for k, v := range gsaSessionCache {
		if now.Sub(v.createdAt) > 10*time.Minute {
			delete(gsaSessionCache, k)
		}
	}
	gsaSessionCache[id] = cachedGSASession{
		sess:      sess,
		phoneID:   phoneID,
		mode:      mode,
		createdAt: now,
	}
	return id
}

func takeCachedGSASession(id string) (cachedGSASession, bool) {
	gsaSessionMu.Lock()
	defer gsaSessionMu.Unlock()
	v, ok := gsaSessionCache[id]
	if ok {
		delete(gsaSessionCache, id)
	}
	return v, ok
}

// SendLoginSMSCode 执行纯 Go GSA 认证并列出受信任手机号（listOnly=true）或主动下发 2FA 短信/语音验证码。
// 当下发成功时会缓存 GSA 会话并返回 SessionID，供 CompleteLoginWithSMSCode 在同一会话内完成验码与 App Store 登录。
func SendLoginSMSCode(ctx context.Context, email, password string, phoneID int, mode string, listOnly bool) (GSASMSDispatchResult, error) {
	mode = strings.ToLower(TrimUnicode(mode))
	if mode == "" {
		mode = "sms"
	}
	sess, err := GSAAuthenticate(ctx, email, password)
	if err != nil {
		return GSASMSDispatchResult{}, err
	}
	res := GSASMSDispatchResult{
		Email:         sess.Email,
		Requires2FA:   sess.Requires2FA,
		Mode:          mode,
		TrustedPhones: sess.TrustedPhones,
	}
	if listOnly || !sess.Requires2FA {
		return res, nil
	}
	sentPhone, err := sess.SendSMSCode(ctx, phoneID, mode)
	if err != nil {
		return res, err
	}
	resolvedID := phoneID
	if resolvedID <= 0 && sentPhone != nil {
		resolvedID = sentPhone.ID
	}
	res.SessionID = putCachedGSASession(sess, resolvedID, mode)
	res.Sent = true
	res.Phone = sentPhone
	res.TrustedPhones = sess.TrustedPhones
	return res, nil
}

// CompleteLoginWithSMSCode 在同一 GSA 会话内验证 6 位短信验证码、换取已过 2FA 的完整 PET，
// 再直接使用该 PET 完成 App Store 原生登录并持久化账号与 Cookie。
func CompleteLoginWithSMSCode(ctx context.Context, sessionID, email, password string, phoneID int, code, mode string) (Account, error) {
	cached, ok := takeCachedGSASession(TrimUnicode(sessionID))
	if !ok || cached.sess == nil {
		return Account{}, core.NewError("GSA SMS session expired or not found; please request a new SMS code")
	}
	sess := cached.sess
	if phoneID <= 0 {
		phoneID = cached.phoneID
	}
	if TrimUnicode(mode) == "" {
		mode = cached.mode
	}
	if err := sess.VerifySMSCode(ctx, phoneID, code, mode); err != nil {
		// Re-store session so user can retry on a typo without requesting another SMS.
		gsaSessionMu.Lock()
		gsaSessionCache[TrimUnicode(sessionID)] = cached
		gsaSessionMu.Unlock()
		return Account{}, err
	}
	if err := sess.Reauthenticate(ctx, password); err != nil {
		return Account{}, core.ToError(err).Context("GSA reauthenticate after SMS verification")
	}
	if sess.PETToken == "" {
		return Account{}, core.NewError("Apple GSA did not issue a PET token after SMS verification")
	}
	pet := sess.PETToken
	sess.PETToken = ""
	if TrimUnicode(email) == "" {
		email = sess.Email
	}
	return Login(ctx, email, pet, "")
}
