package store

import (
	"encoding/hex"
	"fmt"
	"strings"

	"iosstore/core"
)

const storePurchasePath = "/WebObjects/MZFinance.woa/wa/buyProduct"

// PurchaseBackend 抽象购买请求发送后端。
type PurchaseBackend interface {
	HardwareID() HardwareID
	SendPurchase(req BackendRequest) (Response, error)
}

// NativePurchaseBackend 实现基于 Store Transport + AMD 协议的购买后端。
type NativePurchaseBackend struct {
	hardwareID HardwareID
	sender     Sender
	stateDir   string
	hasState   bool
}

// OpenNativePurchaseBackend 在指定状态目录打开购买后端。
func OpenNativePurchaseBackend(stateDir string) (*NativePurchaseBackend, error) {
	hw, err := StoreHardwareID()
	if err != nil {
		return nil, err
	}
	transport := NewTransportWithCookies(stateDir)
	return &NativePurchaseBackend{
		hardwareID: hw,
		sender:     transport.SendStore,
		stateDir:   stateDir,
		hasState:   true,
	}, nil
}

// NewNativePurchaseBackendWithSender 创建注入自定义 Sender 的购买后端。
func NewNativePurchaseBackendWithSender(hw HardwareID, sender Sender) *NativePurchaseBackend {
	return &NativePurchaseBackend{hardwareID: hw, sender: sender}
}

// HardwareID 返回设备硬件 ID。
func (b *NativePurchaseBackend) HardwareID() HardwareID { return b.hardwareID }

// SendPurchase 编码购买参数 plist 并发送请求。
func (b *NativePurchaseBackend) SendPurchase(req BackendRequest) (Response, error) {
	if req.Method != "POST" || req.HasBody {
		return Response{}, core.NewError("invalid native purchase request")
	}
	u, err := core.ParseURL(req.URL)
	if err != nil {
		return Response{}, core.ToError(err).Context("invalid purchase URL")
	}
	if u.Host() == "" {
		return Response{}, core.NewError("purchase URL has no host")
	}
	host := u.Host()
	const podSuffix = "-buy.itunes.apple.com"
	podOK := false
	if strings.HasPrefix(host, "p") && strings.HasSuffix(host, podSuffix) && len(host) >= 1+len(podSuffix) {
		pod := host[1 : len(host)-len(podSuffix)]
		podOK = core.AllDigits(pod)
	}
	if u.Scheme() != "https" || u.Path() != storePurchasePath || urlHasQuery(u) ||
		!(host == "buy.itunes.apple.com" || podOK) {
		return Response{}, core.NewError("unsupported native purchase URL")
	}
	if req.Parameters == nil {
		return Response{}, core.NewError("native purchase parameters are missing")
	}
	params := req.Parameters.Clone()
	if !params.IsObject() {
		return Response{}, core.NewError("native purchase parameters must be a dictionary")
	}
	corrKey, err := RandomCorrelationKey()
	if err != nil {
		return Response{}, err
	}
	_ = params.Set("hasBeenAuthedForBuy", core.JSONBoolValue(true))
	_ = params.Set("clientCorrelationKey", core.JSONStringValue(corrKey))
	body, err := EncodeStorePlist(params)
	if err != nil {
		return Response{}, core.ToError(err).Context("encode native purchase plist")
	}
	headers := cloneHeaders(req.Headers)
	headers.Set("User-Agent", PurchaseUserAgent)
	headers.Set("Accept-Encoding", "br, gzip, deflate")
	headers.Set("Accept-Language", "en")
	headers.Set("X-Apple-Client-Application", "me.majd.ipatool")
	headers.Set("X-Apple-TZ", "0")
	headers.Set("Content-Length", fmt.Sprintf("%d", len(body)))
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
	return SendStoreRequestWithAMD(b.stateDir, b.hasState, b.hardwareID, b.sender, outgoing, nil)
}

// NewPasswordTokenExpiredError 构造令牌过期错误。
func NewPasswordTokenExpiredError() *core.Error {
	return core.NewErrorKind(core.ErrorKindPasswordTokenExpired, "password token is expired")
}

// RandomCorrelationKey 生成大写 UUID v4 形式的 clientCorrelationKey。
func RandomCorrelationKey() (string, error) {
	b, err := core.RandomBytes(16)
	if err != nil {
		return "", core.ToError(err).Context("generate purchase correlation key")
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	h := strings.ToUpper(hex.EncodeToString(b))
	return fmt.Sprintf("%s-%s-%s-%s-%s", h[0:8], h[8:12], h[12:16], h[16:20], h[20:32]), nil
}

type purchaseResponseData struct {
	failureType     string
	customerMessage string
	jingleDocType   string
	status          int64
}

func decodePurchaseResponse(value core.Plist) (purchaseResponseData, error) {
	if _, err := PlistMap(value); err != nil {
		return purchaseResponseData{}, err
	}
	var res purchaseResponseData
	var err error
	if res.failureType, err = PlistStringField(value, "failureType"); err != nil {
		return res, err
	}
	if res.customerMessage, err = PlistStringField(value, "customerMessage"); err != nil {
		return res, err
	}
	if res.jingleDocType, err = PlistStringField(value, "jingleDocType"); err != nil {
		return res, err
	}
	if res.status, err = PlistI64Field(value, "status"); err != nil {
		return res, err
	}
	return res, nil
}

func purchaseWithPricing(backend PurchaseBackend, account Account, app App, pricing string) error {
	pod := ""
	if account.Pod != "" {
		if !core.AllDigits(account.Pod) {
			return core.NewError("invalid Store pod identifier")
		}
		pod = "p" + account.Pod + "-"
	}
	u := fmt.Sprintf("https://%sbuy.itunes.apple.com%s", pod, storePurchasePath)
	var headers core.Headers
	headers.Set("Content-Type", "application/x-apple-plist")
	for _, kv := range [][2]string{
		{"iCloud-DSID", account.DirectoryServicesID},
		{"X-Dsid", account.DirectoryServicesID},
		{"X-Apple-Store-Front", account.StoreFront},
		{"X-Token", account.PasswordToken},
	} {
		if !ValidHeaderValue(kv[1]) {
			return core.NewError("failed to parse header value").Context("invalid saved account header")
		}
		headers.Set(kv[0], kv[1])
	}
	params := core.JSONObjectValue(
		core.JSONMember{Key: "appExtVrsId", Value: core.JSONStringValue("0")},
		core.JSONMember{Key: "hasAskedToFulfillPreorder", Value: core.JSONStringValue("true")},
		core.JSONMember{Key: "buyWithoutAuthorization", Value: core.JSONStringValue("true")},
		core.JSONMember{Key: "hasDoneAgeCheck", Value: core.JSONStringValue("true")},
		core.JSONMember{Key: "guid", Value: core.JSONStringValue(GuidFor(backend.HardwareID()))},
		core.JSONMember{Key: "needDiv", Value: core.JSONStringValue("0")},
		core.JSONMember{Key: "origPage", Value: core.JSONStringValue(fmt.Sprintf("Software-%d", app.ID))},
		core.JSONMember{Key: "origPageLocation", Value: core.JSONStringValue("Buy")},
		core.JSONMember{Key: "price", Value: core.JSONStringValue("0")},
		core.JSONMember{Key: "pricingParameters", Value: core.JSONStringValue(pricing)},
		core.JSONMember{Key: "productType", Value: core.JSONStringValue("C")},
		core.JSONMember{Key: "salableAdamId", Value: core.JSONIntValue(app.ID)},
	)
	req := BackendRequest{
		Method:         "POST",
		URL:            u,
		Headers:        headers,
		Parameters:     &params,
		ResponseFormat: "plist",
	}
	resp, err := backend.SendPurchase(req)
	if err != nil {
		return err
	}
	result, err := PlistAs(&resp, false, decodePurchaseResponse)
	if err != nil {
		return err
	}
	if result.failureType == "2059" {
		e := core.NewError("item is temporarily unavailable")
		e.Set("temporarily_unavailable", "1")
		return e
	}
	if result.customerMessage == "Subscription Required" {
		return core.NewErrorKind(core.ErrorKindSubscriptionRequired, "subscription required")
	}
	if result.failureType == "2034" || result.failureType == "2042" || result.failureType == "1008" ||
		result.customerMessage == "Your password has changed." {
		return NewPasswordTokenExpiredError()
	}
	if result.failureType == "5002" {
		return core.NewErrorKind(core.ErrorKindLicenseAlreadyExists, "license already exists")
	}
	if result.failureType != "" {
		reason := result.customerMessage
		if reason == "" {
			reason = result.failureType
		}
		e := core.ErrorKindf(core.ErrorKindStorePurchaseError, "Apple purchase failed: %s", reason)
		e.Set("failure_type", result.failureType)
		e.Set("customer_message", result.customerMessage)
		return e
	}
	if resp.Status == 500 {
		return core.NewErrorKind(core.ErrorKindLicenseAlreadyExists, "license already exists")
	}
	if result.jingleDocType != "purchaseSuccess" || result.status != 0 {
		return core.NewError("failed to purchase app")
	}
	return nil
}

// PurchaseFreeApp 为免费应用获取许可（STDQ 遇到 2059 时对非 macOS 回退到 GAME）。
func PurchaseFreeApp(backend PurchaseBackend, account Account, app App, platform *Platform) error {
	if app.ID <= 0 {
		return core.NewError("an app ID is required to purchase a license")
	}
	if app.Price > 0.0 {
		e := core.NewErrorKind(core.ErrorKindPaidAppUnsupported, "purchasing paid apps is not supported")
		e.Set("price", fmt.Sprintf("%g", app.Price))
		return e
	}
	err := purchaseWithPricing(backend, account, app, "STDQ")
	if err == nil {
		return nil
	}
	ce := core.ToError(err)
	if (platform == nil || *platform != PlatformMacOS) && ce.Field("temporarily_unavailable") != "" {
		if err2 := purchaseWithPricing(backend, account, app, "GAME"); err2 != nil {
			return core.ToError(err2).Context("failed to purchase item with param GAME")
		}
		return nil
	}
	return ce.Context("failed to purchase item with param STDQ")
}
