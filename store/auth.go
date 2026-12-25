package store

import (
	"math"
	"strings"
	"unicode/utf8"

	"iosstore/core"
)

const (
	storeAuthPath        = "/WebObjects/MZFinance.woa/wa/authenticate"
	nativeAuthHost       = "auth.itunes.apple.com"
	nativeAuthPath       = "/auth/v1/native"
	nativeFastAuthPath   = "/auth/v1/native/fast"
	fallbackAuthEndpoint = "https://buy.itunes.apple.com/WebObjects/MZFinance.woa/wa/authenticate"
	fallbackSapSetup     = "https://fpinit.itunes.apple.com/v1/signSapSetup/legacy"
	fallbackSapCert      = "https://s.mzstatic.com/sap/setupCert.plist"
)

type urlBag struct {
	authEndpoint *string
	amdFinishURL *string
	amdSyncURL   *string
	setupURL     *string
	certURL      *string
	version      *string
}

func decodeBagFields(dict core.Plist) (urlBag, error) {
	var bag urlBag
	var err error
	if bag.authEndpoint, err = PlistOptionalStringField(dict, "authenticateAccount"); err != nil {
		return bag, err
	}
	if bag.amdFinishURL, err = PlistOptionalStringField(dict, "amd-finish-provisioning"); err != nil {
		return bag, err
	}
	if bag.amdSyncURL, err = PlistOptionalStringField(dict, "amd-sync-machine"); err != nil {
		return bag, err
	}
	if bag.setupURL, err = PlistOptionalStringField(dict, "sign-sap-setup"); err != nil {
		return bag, err
	}
	if bag.certURL, err = PlistOptionalStringField(dict, "sign-sap-setup-cert"); err != nil {
		return bag, err
	}
	if bag.version, err = PlistOptionalStringField(dict, "sign-sap-version"); err != nil {
		return bag, err
	}
	return bag, nil
}

func decodeBag(value core.Plist) (urlBag, error) {
	if _, err := PlistMap(value); err != nil {
		return urlBag{}, err
	}
	outer, err := decodeBagFields(value)
	if err != nil {
		return urlBag{}, err
	}
	innerVal, ok := plistGet(value, "urlBag")
	if !ok {
		return outer, nil
	}
	if _, err := PlistMap(innerVal); err != nil {
		return urlBag{}, err
	}
	inner, err := decodeBagFields(innerVal)
	if err != nil {
		return urlBag{}, err
	}
	if inner.authEndpoint == nil {
		inner.authEndpoint = outer.authEndpoint
	}
	if inner.amdFinishURL == nil {
		inner.amdFinishURL = outer.amdFinishURL
	}
	if inner.amdSyncURL == nil {
		inner.amdSyncURL = outer.amdSyncURL
	}
	if inner.setupURL == nil {
		inner.setupURL = outer.setupURL
	}
	if inner.certURL == nil {
		inner.certURL = outer.certURL
	}
	if inner.version == nil {
		inner.version = outer.version
	}
	return inner, nil
}

func parseU32Strict(text string) (uint32, error) {
	digits := strings.TrimPrefix(text, "+")
	if digits == "" {
		return 0, core.NewError("cannot parse integer from empty string")
	}
	var val uint64
	for i := 0; i < len(digits); i++ {
		c := digits[i]
		if c < '0' || c > '9' {
			return 0, core.NewError("invalid digit found in string")
		}
		val = val*10 + uint64(c-'0')
		if val > math.MaxUint32 {
			return 0, core.NewError("number too large to fit in target type")
		}
	}
	return uint32(val), nil
}

func optOr(p *string, fallback string) string {
	if p != nil {
		return *p
	}
	return fallback
}

func configFromBag(bag urlBag) (core.SapConfig, error) {
	var cfg core.SapConfig
	var err error
	if cfg.AuthEndpoint, err = core.ParseURL(optOr(bag.authEndpoint, fallbackAuthEndpoint)); err != nil {
		return cfg, core.ToError(err).Context("invalid authentication endpoint in bag")
	}
	if cfg.AMDFinishURL, err = core.ParseURL(optOr(bag.amdFinishURL, DefaultFinishProvisioningURL)); err != nil {
		return cfg, core.ToError(err).Context("invalid AMD finish provisioning endpoint in bag")
	}
	if cfg.AMDSyncURL, err = core.ParseURL(optOr(bag.amdSyncURL, DefaultSyncProvisioningURL)); err != nil {
		return cfg, core.ToError(err).Context("invalid AMD sync provisioning endpoint in bag")
	}
	if cfg.SetupURL, err = core.ParseURL(optOr(bag.setupURL, fallbackSapSetup)); err != nil {
		return cfg, core.ToError(err).Context("invalid SAP setup endpoint in bag")
	}
	if cfg.CertificateURL, err = core.ParseURL(optOr(bag.certURL, fallbackSapCert)); err != nil {
		return cfg, core.ToError(err).Context("invalid SAP setup certificate endpoint in bag")
	}
	if cfg.Version, err = parseU32Strict(optOr(bag.version, "200")); err != nil {
		return cfg, core.ToError(err).Context("invalid SAP version in bag")
	}
	if err := validateSapConfig(cfg); err != nil {
		return cfg, err
	}
	if !IsNativeAuthEndpoint(cfg.AuthEndpoint) {
		cfg.AuthEndpoint.SetPath(storeAuthPath + "/")
	}
	return cfg, nil
}

// validateSapConfig 校验 SAP URL 配置（对齐 sap::validate_sap_config）。
func validateSapConfig(cfg core.SapConfig) error {
	for _, entry := range []struct {
		name string
		u    *core.URL
	}{
		{"authentication endpoint", cfg.AuthEndpoint},
		{"SAP setup endpoint", cfg.SetupURL},
		{"SAP setup certificate endpoint", cfg.CertificateURL},
	} {
		if entry.u == nil || entry.u.Scheme() != "https" || entry.u.Host() == "" ||
			entry.u.Username() != "" || urlHasPassword(entry.u) || urlHasFragment(entry.u) {
			return core.Errorf("invalid %s", entry.name)
		}
	}
	if cfg.AMDFinishURL != nil {
		if err := ValidateFinishURL(cfg.AMDFinishURL); err != nil {
			return err
		}
	}
	if cfg.AMDSyncURL != nil {
		if err := ValidateSyncURL(cfg.AMDSyncURL); err != nil {
			return err
		}
	}
	if err := ValidateAuthEndpoint(cfg.AuthEndpoint); err != nil {
		return err
	}
	return nil
}

// NormalizeAuthCode 规范化 2FA 验证码（空串保持空串，否则去空白/粘贴转义后必须为 6 位数字）。
func NormalizeAuthCode(code string) (string, error) {
	if code == "" {
		return "", nil
	}
	trimmed := TrimUnicode(code)
	if strings.HasPrefix(trimmed, "\x1b[200~") && strings.HasSuffix(trimmed[6:], "\x1b[201~") {
		trimmed = trimmed[6 : len(trimmed)-6]
	}
	var b strings.Builder
	for i := 0; i < len(trimmed); {
		r, size := utf8.DecodeRuneInString(trimmed[i:])
		if !isUnicodeWhitespace(r) {
			b.WriteString(trimmed[i : i+size])
		}
		i += size
	}
	normalized := b.String()
	if len(normalized) != 6 || !core.AllDigits(normalized) {
		return "", core.NewError("2FA code must contain exactly six digits")
	}
	return normalized, nil
}

// PhoneNumberStorefront 推断手机号 Apple ID 的默认 Storefront（CN=143465 / IN=143467）。
func PhoneNumberStorefront(appleID string) (string, bool) {
	var b strings.Builder
	for _, r := range TrimUnicode(appleID) {
		if r != ' ' && r != '-' {
			b.WriteRune(r)
		}
	}
	number := b.String()
	international := false
	if strings.HasPrefix(number, "+") {
		number = number[1:]
		international = true
	} else if strings.HasPrefix(number, "00") {
		number = number[2:]
		international = true
	}
	if !core.AllDigits(number) {
		return "", false
	}
	if len(number) == 13 && strings.HasPrefix(number, "861") {
		return "143465", true
	}
	if len(number) == 12 && strings.HasPrefix(number, "91") {
		number = number[2:]
	} else if international {
		return "", false
	}
	if len(number) == 11 && strings.HasPrefix(number, "1") {
		return "143465", true
	}
	if !international && len(number) == 11 && strings.HasPrefix(number, "0") {
		number = number[1:]
	}
	if len(number) == 10 && number[0] >= '6' && number[0] <= '9' {
		return "143467", true
	}
	return "", false
}

// IsNativeAuthEndpoint 判断 URL 是否为原生认证主机。
func IsNativeAuthEndpoint(u *core.URL) bool {
	return u != nil && core.IEquals(u.Host(), nativeAuthHost)
}

// ValidateAuthEndpoint 校验认证端点 URL 安全性与白名单。
func ValidateAuthEndpoint(u *core.URL) error {
	if u == nil || u.Scheme() != "https" || u.Host() == "" || u.Username() != "" || urlHasPassword(u) ||
		urlHasFragment(u) || urlHasNonDefaultPort(u) || strings.Contains(u.Path(), "%") {
		return core.NewError("invalid authentication endpoint")
	}
	host := core.LowerASCII(u.Host())
	p := strings.TrimRight(u.Path(), "/")
	valid := false
	if host == nativeAuthHost {
		valid = p == nativeAuthPath || p == nativeFastAuthPath
	} else if host == "buy.itunes.apple.com" || strings.HasSuffix(host, "-buy.itunes.apple.com") {
		valid = p == storeAuthPath
	}
	if !valid {
		return core.NewError("unsupported authentication endpoint")
	}
	return nil
}

// ResolveAuthRedirect 解析并校验认证重定向目标。
func ResolveAuthRedirect(endpoint *core.URL, location string) (*core.URL, error) {
	trimmed := core.TrimASCII(location)
	if trimmed == "" {
		return nil, core.NewError("invalid authentication redirect location")
	}
	dest, err := endpoint.Join(trimmed)
	if err != nil {
		return nil, core.ToError(err).Context("invalid authentication redirect location")
	}
	if err := ValidateAuthEndpoint(dest); err != nil {
		return nil, core.ToError(err).Context("invalid authentication redirect")
	}
	return dest, nil
}

// SapConfigFromBagResponse 从 bag HTTP 响应解析 SapConfig。
func SapConfigFromBagResponse(resp *Response) (core.SapConfig, error) {
	bag, err := PlistAs(resp, false, decodeBag)
	if err != nil {
		return core.SapConfig{}, err
	}
	return configFromBag(bag)
}

// SapConfigFromBagPlist 从 bag Plist 解析 SapConfig。
func SapConfigFromBagPlist(value core.Plist) (core.SapConfig, error) {
	bag, err := decodeBag(value)
	if err != nil {
		return core.SapConfig{}, core.ToError(err).Context("invalid Store URL bag")
	}
	return configFromBag(bag)
}
