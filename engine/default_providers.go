package engine

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"iosstore/adi"
	"iosstore/core"
	"iosstore/fairplay"
	"iosstore/sap"
	"iosstore/store"
)

const (
	sapUserAgent         = "Configurator/2.21 (Macintosh; OS X 27.0.1; 26A434) AppleWebKit/0625.2.5.11.6"
	sapCertificateKey    = "sign-sap-setup-cert"
	sapSetupBufferKey    = "sign-sap-setup-buffer"
	sapAuthPath          = "/WebObjects/MZFinance.woa/wa/authenticate"
	sapNativeAuthHost    = "auth.itunes.apple.com"
	sapNativeAuthPath    = "/auth/v1/native"
	sapNativeFastPath    = "/auth/v1/native/fast"
	sapMaxSetupBodyBytes = int64(1 << 20) // 1 MiB max setup request/response size
	sapHTTPTimeout       = 30 * time.Second
)

func init() {
	if !core.HasHTTPClient() {
		core.SetHTTPClient(core.NewGoHTTPClient())
	}
	store.SetSapSessionOpener(defaultSapSessionOpener)
	store.SetAmdProviderFactory(defaultAmdProviderFactory)
	store.SetDefaultKbsyncGenerator(defaultKbsyncGenerator)
}

func defaultKbsyncGenerator(hw store.HardwareID, dsid uint64) ([]byte, error) {
	return fairplay.GenerateKBSync(hw[:], dsid)
}

// DefaultProviders 返回纯 Go 零 CGO 默认运行时提供方集合。
func DefaultProviders() Providers {
	return Providers{
		RuntimeProbe: func() (RuntimeInfo, error) {
			return defaultRuntimeInfo(), nil
		},
		SapOpener: defaultSapSessionOpener,
		AdiOpener: defaultAdiProviderOpener,
	}
}

// validateSapEndpoint 校验 SAP 证书或 setup HTTPS 端点。
func validateSapEndpoint(u *core.URL) error {
	if u == nil || u.Scheme() != "https" || u.Host() == "" || u.Username() != "" {
		return core.NewError("SAP endpoint must be an absolute HTTPS URL")
	}
	if _, hasPass := u.Password(); hasPass {
		return core.NewError("SAP endpoint must be an absolute HTTPS URL")
	}
	return nil
}

// validateSapAuthEndpoint 校验 App Store 认证 HTTPS 端点。
func validateSapAuthEndpoint(u *core.URL) error {
	if u == nil || u.Scheme() != "https" || u.Host() == "" || u.Username() != "" {
		return core.NewError("invalid authentication endpoint")
	}
	if _, hasPass := u.Password(); hasPass {
		return core.NewError("invalid authentication endpoint")
	}
	if _, hasFrag := u.Fragment(); hasFrag {
		return core.NewError("invalid authentication endpoint")
	}
	if port, hasPort := u.Port(); hasPort && port != 443 {
		return core.NewError("invalid authentication endpoint")
	}
	if strings.Contains(u.Path(), "%") {
		return core.NewError("invalid authentication endpoint")
	}
	host := core.LowerASCII(u.Host())
	path := strings.TrimRight(u.Path(), "/")
	var valid bool
	switch {
	case host == sapNativeAuthHost:
		valid = path == sapNativeAuthPath || path == sapNativeFastPath
	case host == "buy.itunes.apple.com" || strings.HasSuffix(host, "-buy.itunes.apple.com"):
		valid = path == sapAuthPath
	default:
		valid = false
	}
	if !valid {
		return core.NewError("unsupported authentication endpoint")
	}
	return nil
}

// validateSapFinishURL 校验 ADI 配置完成/同步 HTTPS 端点。
func validateSapFinishURL(u *core.URL) error {
	if u == nil || u.Scheme() != "https" || u.Username() != "" {
		return core.NewError("unsupported ADI provisioning endpoint: invalid HTTPS URL")
	}
	if _, hasPass := u.Password(); hasPass {
		return core.NewError("unsupported ADI provisioning endpoint: invalid HTTPS URL")
	}
	if _, hasFrag := u.Fragment(); hasFrag {
		return core.NewError("unsupported ADI provisioning endpoint: invalid HTTPS URL")
	}
	if port, hasPort := u.Port(); hasPort && port != 443 {
		return core.NewError("unsupported ADI provisioning endpoint: invalid HTTPS URL")
	}
	if core.LowerASCII(u.Host()) != sapNativeAuthHost {
		return core.Errorf("unsupported ADI provisioning host %s", u.Host())
	}
	return nil
}

// validateSapConfig 校验来自 Apple bag 的 SAP 配置。
func validateSapConfig(cfg core.SapConfig) error {
	if err := validateSapAuthEndpoint(cfg.AuthEndpoint); err != nil {
		return err
	}
	if err := validateSapFinishURL(cfg.AMDFinishURL); err != nil {
		return err
	}
	if err := validateSapFinishURL(cfg.AMDSyncURL); err != nil {
		return core.ToError(err).Context("invalid AMD sync endpoint in bag")
	}
	if err := validateSapEndpoint(cfg.SetupURL); err != nil {
		return core.NewError("invalid SAP setup endpoint in bag")
	}
	if err := validateSapEndpoint(cfg.CertificateURL); err != nil {
		return core.NewError("invalid SAP setup certificate endpoint in bag")
	}
	if cfg.Version != SapVersion {
		return core.Errorf("unsupported SAP version %d in bag", cfg.Version)
	}
	return nil
}

func sapHTTPDo(ctx context.Context, method string, endpoint *core.URL, contentType string, body []byte) ([]byte, int, error) {
	if len(body) > int(sapMaxSetupBodyBytes) {
		return nil, 0, core.Errorf("Store request body exceeds %d bytes", sapMaxSetupBodyBytes)
	}
	req := core.HTTPRequest{
		Method:          method,
		URL:             endpoint.String(),
		FollowRedirects: true,
		Timeout:         sapHTTPTimeout,
		ConnectTimeout:  15 * time.Second,
		ReadTimeout:     sapHTTPTimeout,
		Decompress:      true,
	}
	req.Headers.Set("User-Agent", sapUserAgent)
	if contentType != "" {
		req.Headers.Set("Content-Type", contentType)
	}
	if len(body) > 0 {
		req.Body = body
		req.HasBody = true
	}
	resp, err := core.HTTPSend(ctx, req, sapMaxSetupBodyBytes)
	if err != nil {
		return nil, 0, core.WithContext("send SAP request", err)
	}
	if resp.Status != 200 {
		return nil, resp.Status, nil
	}
	return resp.Body, resp.Status, nil
}

func parseSapPlistData(body []byte, key string) ([]byte, error) {
	doc, err := core.ParsePlist(body)
	if err != nil {
		return nil, core.WithContext("decode Apple plist", err)
	}
	if _, ok := doc.AsDict(); !ok {
		return nil, core.Errorf("Apple plist is missing %s", key)
	}
	val := doc.Get(key)
	if val == nil {
		return nil, core.Errorf("Apple plist is missing %s", key)
	}
	data, ok := val.AsData()
	if !ok || len(data) == 0 {
		return nil, core.Errorf("Apple plist is missing %s", key)
	}
	return data, nil
}

func fetchSapCertificate(ctx context.Context, endpoint *core.URL) ([]byte, error) {
	if err := validateSapEndpoint(endpoint); err != nil {
		return nil, core.WithContext("fetch SAP certificate", err)
	}
	body, status, err := sapHTTPDo(ctx, "GET", endpoint, "", nil)
	if err != nil {
		return nil, core.WithContext("fetch SAP certificate", err)
	}
	if status != 200 {
		return nil, core.WithContext("fetch SAP certificate", core.Errorf("apple returned HTTP %d", status))
	}
	data, err := parseSapPlistData(body, sapCertificateKey)
	if err != nil {
		return nil, core.WithContext("fetch SAP certificate", err)
	}
	return data, nil
}

func exchangeSapSetup(ctx context.Context, endpoint *core.URL, request []byte) ([]byte, error) {
	if err := validateSapEndpoint(endpoint); err != nil {
		return nil, core.WithContext("exchange SAP setup message", err)
	}
	envelope := core.PlistDictValue(
		core.PlistMember{Key: sapSetupBufferKey, Value: core.PlistDataValue(request)},
	)
	encoded, err := envelope.ToXML()
	if err != nil {
		return nil, core.WithContext("encode SAP setup message", err)
	}
	body, status, err := sapHTTPDo(ctx, "POST", endpoint, "application/x-plist", encoded)
	if err != nil {
		return nil, core.WithContext("exchange SAP setup message", err)
	}
	if status != 200 {
		return nil, core.WithContext("exchange SAP setup message", core.Errorf("apple returned HTTP %d", status))
	}
	data, err := parseSapPlistData(body, sapSetupBufferKey)
	if err != nil {
		return nil, core.WithContext("exchange SAP setup message", err)
	}
	return data, nil
}

// pureSapSession 将纯 Go 零模拟 *sap.PureSAPSession 适配为线程安全的 store.SapSession。
type pureSapSession struct {
	mu   sync.Mutex
	sess *sap.PureSAPSession
}

func (s *pureSapSession) Sign(body []byte) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.sess == nil {
		return nil, core.NewError("SAP signer is closed")
	}
	sig, err := s.sess.SignMessagePure(body)
	if err != nil {
		return nil, core.WithContext("sign Apple request", err)
	}
	return sig, nil
}

func (s *pureSapSession) Close() error {
	s.mu.Lock()
	s.sess = nil
	s.mu.Unlock()
	return nil
}

// defaultSapSessionOpener 使用 100% 纯 Go 零模拟算法执行真实在线 Apple SAP 握手（零模拟器、零闭源二进制缓存）。
func defaultSapSessionOpener(cfg core.SapConfig, _ [6]byte) (store.SapSession, error) {
	if err := validateSapConfig(cfg); err != nil {
		return nil, err
	}
	ctx := context.Background()
	cert, err := fetchSapCertificate(ctx, cfg.CertificateURL)
	if err != nil {
		return nil, err
	}
	parsedCert, err := sap.ParseSetupCertBundle(cert)
	if err != nil {
		return nil, core.WithContext("parse SAP setup certificate bundle", err)
	}
	if err := sap.VerifySetupCertChain(parsedCert); err != nil {
		return nil, core.WithContext("verify SAP setup certificate chain", err)
	}
	var rnd [12]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return nil, core.WithContext("generate SAP session entropy", err)
	}
	r1 := binary.LittleEndian.Uint32(rnd[0:4])
	r2 := binary.LittleEndian.Uint32(rnd[4:8])
	r3 := binary.LittleEndian.Uint32(rnd[8:12])
	now := time.Now()
	tvSec := uint32(now.Unix())
	tvUsec := uint32(now.Nanosecond() / 1000)

	hs, err := sap.NewPureSAPHandshake(r1, r2, r3, tvSec, tvUsec)
	if err != nil {
		return nil, core.WithContext("create SAP setup message", err)
	}
	replyBuf, err := exchangeSapSetup(ctx, cfg.SetupURL, hs.Req354[:])
	if err != nil {
		return nil, err
	}
	sess, err := sap.NewPureSAPSession(r1, r2, r3, tvSec, tvUsec, replyBuf)
	if err != nil {
		return nil, core.WithContext("complete SAP setup", err)
	}
	return &pureSapSession{sess: sess}, nil
}

func loadOrCreatePureDeviceID(stateDir string) ([16]byte, error) {
	var id [16]byte
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		return id, err
	}
	for _, candidate := range []string{
		filepath.Join(stateDir, "adi", "device_id"),
		filepath.Join(stateDir, "device_id"),
	} {
		if raw, err := os.ReadFile(candidate); err == nil {
			if len(raw) == 16 {
				copy(id[:], raw)
				return id, nil
			}
			trimmed := strings.TrimSpace(string(raw))
			if len(trimmed) == 16 {
				copy(id[:], trimmed)
				return id, nil
			}
		}
	}
	var rawRand [8]byte
	if _, err := rand.Read(rawRand[:]); err != nil {
		return id, err
	}
	copy(id[:], hex.EncodeToString(rawRand[:]))
	adiDir := filepath.Join(stateDir, "adi")
	if err := os.MkdirAll(adiDir, 0o700); err != nil {
		return id, err
	}
	if err := os.WriteFile(filepath.Join(adiDir, "device_id"), id[:], 0o600); err != nil {
		return id, err
	}
	return id, nil
}

func adiPBPathCandidates(stateDir string) []string {
	return []string{
		filepath.Join(stateDir, "adi", "vfs", "adi.pb"),
		filepath.Join(stateDir, "adi.pb"),
		filepath.Join(stateDir, "adi", "adi.pb"),
	}
}

func adiProvisionedOnDisk(stateDir string) bool {
	for _, candidate := range adiPBPathCandidates(stateDir) {
		if info, err := os.Stat(candidate); err == nil && !info.IsDir() && info.Size() > 0 {
			return true
		}
	}
	return false
}

func defaultAmdProviderFactory(stateDir string) (adi.AmdProvider, error) {
	adiPBPath := filepath.Join(stateDir, "adi", "vfs", "adi.pb")
	for _, candidate := range adiPBPathCandidates(stateDir) {
		if _, err := os.Stat(candidate); err == nil {
			adiPBPath = candidate
			break
		}
	}
	deviceID, err := loadOrCreatePureDeviceID(stateDir)
	if err != nil {
		return nil, core.WithContext("prepare ADI device identifier", err)
	}
	client, err := adi.NewPureADIStoreClientLazy(adiPBPath, deviceID)
	if err != nil {
		return nil, core.WithContext("initialize pure-Go ADI provider", err)
	}
	var sessMu sync.Mutex
	provSessions := make(map[uint32]*adi.ADIProvisionSession)
	_ = client.SetHooks(
		func(spim []byte, devID [16]byte) (uint32, []byte, error) {
			sess, cpim, provSess, err := adi.StartProvisioningRandomWithSessionPure(spim, devID)
			if err != nil {
				return 0, nil, err
			}
			sessMu.Lock()
			provSessions[sess] = provSess
			sessMu.Unlock()
			return sess, cpim, nil
		},
		func(session uint32, ptm, tk []byte) error {
			if len(tk) != 16 {
				return core.Errorf("ADI transport key must be 16 bytes, got %d", len(tk))
			}
			sessMu.Lock()
			provSess := provSessions[session]
			delete(provSessions, session)
			sessMu.Unlock()
			var tk16 [16]byte
			copy(tk16[:], tk)
			now := time.Now()
			ret32, pb, n1, n2, n3, err := adi.EndProvisioningWithSessionAndSecretsPure(session, ptm, tk16, deviceID, provSess, now.Unix(), int64(now.Nanosecond()/1000))
			if err != nil {
				return err
			}
			if ret32 != 0 {
				return core.Errorf("pure-Go ADI EndProvisioning returned %d", ret32)
			}
			if len(pb) > 0 {
				if err := os.MkdirAll(filepath.Dir(adiPBPath), 0o700); err != nil {
					return err
				}
				if err := os.WriteFile(adiPBPath, pb, 0o600); err != nil {
					return err
				}
				var n123 [60 + 32 + 272]byte
				copy(n123[0:60], n1[:])
				copy(n123[60:92], n2[:])
				copy(n123[92:364], n3[:])
				_ = os.WriteFile(adiPBPath+".n123", n123[:], 0o600)
				return client.SetUnpackedN123(n1, n2, n3)
			}
			return nil
		},
	)
	return client, nil
}

func defaultAdiProviderOpener(stateDir string) (adi.AmdProvider, error) {
	return defaultAmdProviderFactory(stateDir)
}
