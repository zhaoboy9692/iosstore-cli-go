package store

import (
	"context"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode/utf8"

	"iosstore/core"
)

const (
	storeVolumePath     = "/WebObjects/MZFinance.woa/wa/volumeStoreDownloadProduct"
	storeRedownloadURL  = "https://downloaddispatch.itunes.apple.com/r/redownload"
	storeUpdateURL      = "https://downloaddispatch.itunes.apple.com/up/updateProduct"
	storeEntDownloadURL = "https://downloaddispatch.itunes.apple.com/WebObjects/DownloadDispatch.woa/wa/ent/download"
)

var (
	kbsyncGenMu        sync.Mutex
	defaultKbsyncGenMu sync.Mutex
	defaultKbsyncGen   KbsyncGenerator
)

// SetDefaultKbsyncGenerator 注入或清除全局默认 KBSync 生成器（默认 nil）。
// 仅用于注入纯 Go 实现；若环境变量 IOSSTORE_NO_KBSYNC 非空，OpenDownloadProductClient 会跳过默认生成器。
func SetDefaultKbsyncGenerator(gen KbsyncGenerator) {
	defaultKbsyncGenMu.Lock()
	defer defaultKbsyncGenMu.Unlock()
	defaultKbsyncGen = gen
}

func getDefaultKbsyncGenerator() KbsyncGenerator {
	defaultKbsyncGenMu.Lock()
	defer defaultKbsyncGenMu.Unlock()
	return defaultKbsyncGen
}

// NewLicenseRequiredError 构造 ErrorKindLicenseRequired 错误。
func NewLicenseRequiredError() *core.Error {
	return core.NewErrorKind(core.ErrorKindLicenseRequired, "a license is required for this app")
}

// DownloadItem 表示 download-product songList 单项。
type DownloadItem struct {
	URL                 string
	PreflightPackageURL string
	ArtworkURL          string
	Sinfs               []core.Plist
	Metadata            core.Plist
}

// MetadataField 读取 Metadata 字典中的字段。
func (i DownloadItem) MetadataField(key string) (core.Plist, bool) {
	if i.Metadata.Type() != core.PlistDictType {
		return core.Plist{}, false
	}
	return plistGet(i.Metadata, key)
}

// DownloadProductResult 表示解码后的 download-product 响应体。
type DownloadProductResult struct {
	FailureType     string
	CustomerMessage string
	Items           []DownloadItem
}

func decodeDownloadItem(value core.Plist) (DownloadItem, error) {
	if _, err := PlistMap(value); err != nil {
		return DownloadItem{}, err
	}
	var item DownloadItem
	var err error
	if item.URL, err = PlistStringField(value, "URL"); err != nil {
		return item, err
	}
	if item.PreflightPackageURL, err = PlistStringField(value, "preflightPackageURL"); err != nil {
		return item, err
	}
	if item.ArtworkURL, err = PlistStringField(value, "artworkURL"); err != nil {
		return item, err
	}
	if sinfsVal, ok := plistGet(value, "sinfs"); ok {
		if sinfsVal.Type() != core.PlistArrayType {
			return item, invalidTypeErr(PlistTypeName(sinfsVal), "a sequence")
		}
		item.Sinfs = append([]core.Plist(nil), plistArr(sinfsVal)...)
	}
	if metaVal, ok := plistGet(value, "metadata"); ok {
		item.Metadata = metaVal
	} else {
		item.Metadata = core.PlistDictValue()
	}
	return item, nil
}

// DecodeDownloadProductResult 解码 download-product plist 响应。
func DecodeDownloadProductResult(value core.Plist) (DownloadProductResult, error) {
	if _, err := PlistMap(value); err != nil {
		return DownloadProductResult{}, err
	}
	var res DownloadProductResult
	var err error
	if res.FailureType, err = PlistStringField(value, "failureType"); err != nil {
		return res, err
	}
	if res.CustomerMessage, err = PlistStringField(value, "customerMessage"); err != nil {
		return res, err
	}
	if songsVal, ok := plistGet(value, "songList"); ok {
		if songsVal.Type() != core.PlistArrayType {
			return res, invalidTypeErr(PlistTypeName(songsVal), "a sequence")
		}
		for _, entry := range plistArr(songsVal) {
			item, err := decodeDownloadItem(entry)
			if err != nil {
				return res, err
			}
			res.Items = append(res.Items, item)
		}
	}
	return res, nil
}

// DownloadProductResponse 包装 download-product HTTP 状态及解析结果。
type DownloadProductResponse struct {
	Status             int
	Data               DownloadProductResult
	EmptyHTTP500       bool
	FromUpdateEndpoint bool
}

// IsEmptyServerError 判断是否为空 HTTP 500 响应。
func (r DownloadProductResponse) IsEmptyServerError() bool { return r.EmptyHTTP500 }

// IsEmptyOrUnavailable 判断响应是否为空或商品已下架。
func (r DownloadProductResponse) IsEmptyOrUnavailable() bool {
	if r.Status != 200 || r.Data.FailureType != "" || len(r.Data.Items) > 0 {
		return false
	}
	if r.Data.CustomerMessage == "" {
		return true
	}
	msg := core.LowerASCII(TrimUnicode(r.Data.CustomerMessage))
	return msg == "no longer available" || strings.HasSuffix(msg, " no longer available")
}

// ListVersionsOutput 表示历史版本列表输出。
type ListVersionsOutput struct {
	ExternalVersionIdentifiers []string
	LatestExternalVersionID    string
}

// ListVersionsJSON 序列化为 {"externalVersionIdentifiers","latestExternalVersionID"}。
func ListVersionsJSON(out ListVersionsOutput) core.JSON {
	ids := make([]core.JSON, 0, len(out.ExternalVersionIdentifiers))
	for _, id := range out.ExternalVersionIdentifiers {
		ids = append(ids, core.JSONStringValue(id))
	}
	return core.JSONObjectValue(
		core.JSONMember{Key: "externalVersionIdentifiers", Value: core.JSONArrayValue(ids...)},
		core.JSONMember{Key: "latestExternalVersionID", Value: core.JSONStringValue(out.LatestExternalVersionID)},
	)
}

// KbsyncGenerator 根据 (hardwareID, dsid) 生成 KBSync 字节块。
type KbsyncGenerator func(hw HardwareID, dsid uint64) ([]byte, error)

type kbsyncEntry struct {
	dsid uint64
	guid string
	data string
}

type downloadProductShared struct {
	mu    sync.Mutex
	cache *kbsyncEntry
}

type downloadEndpoint int

const (
	endpointVolume downloadEndpoint = iota
	endpointRedownload
	endpointUpdate
)

type downloadBag struct {
	entDownload        string
	hasEnt             bool
	redownload         string
	hasRedownload      bool
	update             string
	hasUpdate          bool
	finishProvisioning *core.URL
	syncProvisioning   *core.URL
}

// DownloadProductClient 负责 download-product、版本元数据查询和 IPA 下载/重打包。
type DownloadProductClient struct {
	hardwareID      HardwareID
	sender          Sender
	stateDir        string
	hasState        bool
	transfer        *Transport
	kbsyncGenerator KbsyncGenerator
	credentials     CredentialStore
	shared          *downloadProductShared
}

// OpenDownloadProductClient 在指定状态目录创建 DownloadProductClient。
func OpenDownloadProductClient(stateDir string, creds CredentialStore) (*DownloadProductClient, error) {
	hw, err := StoreHardwareID()
	if err != nil {
		return nil, err
	}
	transport := NewTransportWithCookies(stateDir)
	c := NewDownloadProductClientWithSender(hw, transport.SendStore)
	c.WithTransferTransport(transport).WithCredentialStore(creds).WithStateDirectory(stateDir)
	if os.Getenv("IOSSTORE_NO_KBSYNC") == "" {
		if gen := getDefaultKbsyncGenerator(); gen != nil {
			c.WithKbsyncGenerator(gen)
		}
	}
	return c, nil
}

// NewDownloadProductClientWithSender 创建注入自定义 Sender 的 DownloadProductClient。
func NewDownloadProductClientWithSender(hw HardwareID, sender Sender) *DownloadProductClient {
	return &DownloadProductClient{
		hardwareID: hw,
		sender:     sender,
		shared:     &downloadProductShared{},
	}
}

func (c *DownloadProductClient) WithTransferTransport(t *Transport) *DownloadProductClient {
	c.transfer = t
	return c
}

func (c *DownloadProductClient) WithCredentialStore(creds CredentialStore) *DownloadProductClient {
	c.credentials = creds
	return c
}

func (c *DownloadProductClient) WithKbsyncGenerator(gen KbsyncGenerator) *DownloadProductClient {
	c.kbsyncGenerator = gen
	return c
}

func (c *DownloadProductClient) WithStateDirectory(dir string) *DownloadProductClient {
	c.stateDir = dir
	c.hasState = true
	return c
}

func (c *DownloadProductClient) guid() string { return GuidFor(c.hardwareID) }

func throwStoreDownloadError(failureType, customerMessage string) error {
	reason := customerMessage
	if reason == "" {
		reason = failureType
	}
	e := core.ErrorKindf(core.ErrorKindStoreDownloadError, "App Store download metadata failed: %s", reason)
	e.Set("failure_type", failureType)
	e.Set("customer_message", customerMessage)
	return e
}

func isEntAccountError(err error) bool {
	ce := core.ToError(err)
	return ce != nil && (ce.HasKind(core.ErrorKindLicenseRequired) || ce.HasKind(core.ErrorKindPasswordTokenExpired))
}

func itemHasSinf(item DownloadItem) bool {
	for _, entry := range item.Sinfs {
		if entry.Type() == core.PlistDictType {
			if s, ok := plistGet(entry, "sinf"); ok {
				if data, isData := s.AsData(); isData && len(data) > 0 {
					return true
				}
			}
		}
	}
	return false
}

func volumeURLFor(account Account) (*core.URL, error) {
	host := "buy.itunes.apple.com"
	if account.Pod != "" {
		if !core.AllDigits(account.Pod) {
			return nil, core.NewError("invalid Store pod identifier")
		}
		host = "p" + account.Pod + "-buy.itunes.apple.com"
	}
	u, err := core.ParseURL("https://" + host + storeVolumePath)
	if err != nil {
		return nil, core.ToError(err).Context("invalid Store volume URL")
	}
	return u, nil
}

func putValidHeader(headers *core.Headers, name, val string) error {
	if !ValidHeaderValue(val) {
		return core.NewError("failed to parse header value")
	}
	headers.Set(name, val)
	return nil
}

func decodeKbsyncEntry(encoded []byte) (kbsyncEntry, bool) {
	val, err := core.ParseJSON(string(encoded))
	if err != nil || !val.IsObject() {
		return kbsyncEntry{}, false
	}
	dsid, err := JSONRequiredU64(val, "dsid")
	if err != nil {
		return kbsyncEntry{}, false
	}
	guid, err := JSONRequiredString(val, "guid")
	if err != nil {
		return kbsyncEntry{}, false
	}
	data, err := JSONRequiredString(val, "data")
	if err != nil {
		return kbsyncEntry{}, false
	}
	return kbsyncEntry{dsid: dsid, guid: guid, data: data}, true
}

func encodeKbsyncEntry(dsid uint64, guid, data string) string {
	return fmt.Sprintf(`{"dsid":%d,"guid":%s,"data":%s}`, dsid, core.JSONQuote(guid), core.JSONQuote(data))
}

func (c *DownloadProductClient) cachedKbsync(dsid uint64, guidText string) (string, bool) {
	c.shared.mu.Lock()
	defer c.shared.mu.Unlock()
	if c.shared.cache != nil && c.shared.cache.dsid == dsid && c.shared.cache.guid == guidText && c.shared.cache.data != "" {
		return c.shared.cache.data, true
	}
	if c.credentials == nil {
		return "", false
	}
	encoded, ok, err := c.credentials.Get(KbsyncCacheKey)
	if err != nil || !ok {
		return "", false
	}
	defer core.SecureZero(encoded)
	entry, ok := decodeKbsyncEntry(encoded)
	if !ok || entry.dsid != dsid || entry.guid != guidText {
		return "", false
	}
	decoded, err := core.Base64Decode(entry.data)
	if err != nil || len(decoded) == 0 {
		return "", false
	}
	core.SecureZero(decoded)
	c.shared.cache = &kbsyncEntry{dsid: entry.dsid, guid: entry.guid, data: entry.data}
	return entry.data, true
}

func (c *DownloadProductClient) storeKbsync(dsid uint64, guidText, data string) {
	c.shared.mu.Lock()
	c.shared.cache = &kbsyncEntry{dsid: dsid, guid: guidText, data: data}
	c.shared.mu.Unlock()
	if c.credentials != nil {
		encoded := []byte(encodeKbsyncEntry(dsid, guidText, data))
		_ = c.credentials.Set(KbsyncCacheKey, encoded)
		core.SecureZero(encoded)
	}
}

func (c *DownloadProductClient) invalidateKbsync(dsid uint64, guidText, data string) {
	rejected := kbsyncEntry{dsid: dsid, guid: guidText, data: data}
	c.shared.mu.Lock()
	if c.shared.cache != nil && *c.shared.cache == rejected {
		c.shared.cache = nil
	}
	c.shared.mu.Unlock()
	if c.credentials == nil {
		return
	}
	encoded, ok, err := c.credentials.Get(KbsyncCacheKey)
	if err != nil || !ok {
		return
	}
	defer core.SecureZero(encoded)
	if saved, ok := decodeKbsyncEntry(encoded); ok && saved == rejected {
		_, _ = c.credentials.Remove(KbsyncCacheKey)
	}
}

func (c *DownloadProductClient) fetchBag() (downloadBag, error) {
	u, err := core.ParseURL("https://init.itunes.apple.com/bag.xml?guid=" + c.guid())
	if err != nil {
		return downloadBag{}, err
	}
	req := NewGetRequest(u)
	req.Headers.Set("Accept", "application/xml")
	req.Headers.Set("User-Agent", DefaultUserAgent)
	req.NoRedirects = true
	req.Timeout = DefaultAuthenticationTimeout
	req.HasTimeout = true
	resp, err := c.sender(req)
	if err != nil {
		return downloadBag{}, core.ToError(err).Context("request Store URL bag")
	}
	if err := resp.EnsureSuccess(); err != nil {
		return downloadBag{}, err
	}
	val, err := resp.Plist(false)
	if err != nil {
		return downloadBag{}, err
	}
	if val.Type() != core.PlistDictType {
		return downloadBag{}, core.NewError("Store URL bag is missing urlBag")
	}
	bag, ok := plistGet(val, "urlBag")
	if !ok || bag.Type() != core.PlistDictType {
		return downloadBag{}, core.NewError("Store URL bag is missing urlBag")
	}
	strOf := func(key string) (string, bool) {
		f, ok := plistGet(bag, key)
		if !ok {
			return "", false
		}
		return f.AsString()
	}
	var out downloadBag
	out.entDownload, out.hasEnt = strOf("volumeStoreDownloadProduct")
	out.redownload, out.hasRedownload = strOf("redownloadProduct")
	out.update, out.hasUpdate = strOf("updateProduct")
	if finish, ok := strOf("amd-finish-provisioning"); ok {
		if parsed, err := core.ParseURL(finish); err == nil {
			if ValidateFinishURL(parsed) == nil {
				out.finishProvisioning = parsed
			}
		}
	}
	if sync, ok := strOf("amd-sync-machine"); ok {
		if parsed, err := core.ParseURL(sync); err == nil {
			if ValidateSyncURL(parsed) == nil {
				out.syncProvisioning = parsed
			}
		}
	}
	return out, nil
}

func (c *DownloadProductClient) sendEntDownloadRequest(account Account, app App, version, guidText, kbsync string, finishURL, syncURL *core.URL) (DownloadProductResponse, error) {
	serial := [9]byte{0x54, 0xc8, 0xb0, 0xa9, 0x88, c.hardwareID[2], c.hardwareID[3], c.hardwareID[4], c.hardwareID[5]}
	params := core.JSONObjectValue(
		core.JSONMember{Key: "creditDisplay", Value: core.JSONStringValue("")},
		core.JSONMember{Key: "guid", Value: core.JSONStringValue(guidText)},
		core.JSONMember{Key: "kbsync", Value: core.JSONStringValue(kbsync)},
		core.JSONMember{Key: "salableAdamId", Value: core.JSONStringValue(strconv.FormatInt(app.ID, 10))},
		core.JSONMember{Key: "serialNumber", Value: core.JSONStringValue(core.Base64Encode(serial[:]))},
		core.JSONMember{Key: "externalVersionId", Value: core.JSONStringValue(version)},
	)
	body, err := EncodeStorePlist(params)
	if err != nil {
		return DownloadProductResponse{}, core.ToError(err).Context("encode ent/download plist")
	}
	defer core.SecureZero(body)
	u, _ := core.ParseURL(storeEntDownloadURL)
	u.AppendQueryPair("guid", guidText)
	var headers core.Headers
	headers.Set("Content-Type", "application/x-www-form-urlencoded; charset=utf-8")
	for _, kv := range [][2]string{
		{"iCloud-DSID", account.DirectoryServicesID},
		{"X-Dsid", account.DirectoryServicesID},
		{"X-Apple-Store-Front", account.StoreFront},
		{"X-Token", account.PasswordToken},
	} {
		if err := putValidHeader(&headers, kv[0], kv[1]); err != nil {
			return DownloadProductResponse{}, err
		}
	}
	headers.Set("User-Agent", PurchaseUserAgent)
	headers.Set("Accept-Encoding", "br, gzip, deflate")
	headers.Set("Accept-Language", "en")
	headers.Set("X-Apple-Client-Application", "me.majd.ipatool")
	headers.Set("X-Apple-TZ", "0")
	headers.Set("Content-Length", strconv.Itoa(len(body)))
	req := Request{
		Method:      "POST",
		URL:         u,
		Headers:     headers,
		Body:        body,
		HasBody:     true,
		NoRedirects: true,
		Timeout:     DefaultAuthenticationTimeout,
		HasTimeout:  true,
	}
	resp, err := SendStoreRequestWithAMDAndSyncURL(c.stateDir, c.hasState, c.hardwareID, c.sender, req, finishURL, syncURL)
	if err != nil {
		return DownloadProductResponse{}, core.ToError(err).Context("send ent/download request")
	}
	data, err := PlistAs(&resp, false, DecodeDownloadProductResult)
	if err != nil {
		return DownloadProductResponse{}, err
	}
	out := DownloadProductResponse{Status: resp.Status, Data: data}
	if err := ValidateStrictFallback(out, app, version, "ent/download"); err != nil {
		return DownloadProductResponse{}, err
	}
	if out.Data.FailureType == "" && (len(out.Data.Items) == 0 || out.Data.Items[0].URL == "") {
		return DownloadProductResponse{}, core.NewError("ent/download response has no package URL")
	}
	if out.Data.FailureType != "" {
		switch out.Data.FailureType {
		case "1008", "5002", "2034", "2042":
			return DownloadProductResponse{}, NewPasswordTokenExpiredError()
		case "9610":
			return DownloadProductResponse{}, NewLicenseRequiredError()
		default:
			return DownloadProductResponse{}, core.Errorf("ent/download returned failure %s", out.Data.FailureType)
		}
	}
	return out, nil
}

func (c *DownloadProductClient) sendEntDownload(endpoint string, account Account, app App, version string, finishURL, syncURL *core.URL) (DownloadProductResponse, error) {
	if endpoint != storeEntDownloadURL {
		return DownloadProductResponse{}, core.NewError("invalid ent/download endpoint in Store bag")
	}
	dsid, ok := ParseRustU64(account.DirectoryServicesID)
	if !ok {
		msg := "invalid digit found in string"
		if account.DirectoryServicesID == "" {
			msg = "cannot parse integer from empty string"
		}
		return DownloadProductResponse{}, core.NewError(msg).Context("ent/download requires a numeric account DSID")
	}
	if dsid == 0 || version == "" {
		return DownloadProductResponse{}, core.NewError("ent/download requires an account DSID and version ID")
	}
	guidText := c.guid()
	attemptCached := func() (*DownloadProductResponse, error) {
		cached, ok := c.cachedKbsync(dsid, guidText)
		if !ok {
			return nil, nil
		}
		resp, err := c.sendEntDownloadRequest(account, app, version, guidText, cached, finishURL, syncURL)
		if err == nil {
			return &resp, nil
		}
		if isEntAccountError(err) {
			return nil, err
		}
		c.invalidateKbsync(dsid, guidText, cached)
		return nil, nil
	}
	if resp, err := attemptCached(); err != nil {
		return DownloadProductResponse{}, err
	} else if resp != nil {
		return *resp, nil
	}
	kbsyncGenMu.Lock()
	defer kbsyncGenMu.Unlock()
	if resp, err := attemptCached(); err != nil {
		return DownloadProductResponse{}, err
	} else if resp != nil {
		return *resp, nil
	}
	blob, err := c.kbsyncGenerator(c.hardwareID, dsid)
	if err != nil {
		return DownloadProductResponse{}, err
	}
	defer core.SecureZero(blob)
	if len(blob) == 0 {
		return DownloadProductResponse{}, core.NewError("KBSync generator returned an empty blob")
	}
	data := core.Base64Encode(blob)
	resp, err := c.sendEntDownloadRequest(account, app, version, guidText, data, finishURL, syncURL)
	if err != nil {
		if core.ToError(err).HasKind(core.ErrorKindLicenseRequired) {
			c.storeKbsync(dsid, guidText, data)
		}
		return DownloadProductResponse{}, err
	}
	c.storeKbsync(dsid, guidText, data)
	return resp, nil
}

func (c *DownloadProductClient) sendRequest(endpoint downloadEndpoint, account Account, app App, version string, timeout time.Duration, hasTimeout bool, finishURL, syncURL *core.URL) (DownloadProductResponse, error) {
	guidText := c.guid()
	var (
		u   *core.URL
		err error
	)
	switch endpoint {
	case endpointVolume:
		u, err = volumeURLFor(account)
		if err != nil {
			return DownloadProductResponse{}, err
		}
	case endpointRedownload:
		u, _ = core.ParseURL(storeRedownloadURL)
	case endpointUpdate:
		u, _ = core.ParseURL(storeUpdateURL)
	}
	u.AppendQueryPair("guid", guidText)
	params := core.JSONObjectValue(
		core.JSONMember{Key: "creditDisplay", Value: core.JSONStringValue("")},
		core.JSONMember{Key: "guid", Value: core.JSONStringValue(guidText)},
		core.JSONMember{Key: "salableAdamId", Value: core.JSONIntValue(app.ID)},
		core.JSONMember{Key: "serialNumber", Value: core.JSONStringValue("0")},
	)
	if version != "" {
		k := "appExtVrsId"
		if endpoint == endpointVolume {
			k = "externalVersionId"
		}
		_ = params.Set(k, core.JSONStringValue(version))
	}
	body, err := EncodeStorePlist(params)
	if err != nil {
		return DownloadProductResponse{}, core.ToError(err).Context("encode download-product plist")
	}
	var headers core.Headers
	headers.Set("Content-Type", "application/x-apple-plist")
	if err := putValidHeader(&headers, "iCloud-DSID", account.DirectoryServicesID); err != nil {
		return DownloadProductResponse{}, err
	}
	if err := putValidHeader(&headers, "X-Dsid", account.DirectoryServicesID); err != nil {
		return DownloadProductResponse{}, err
	}
	headers.Set("User-Agent", DefaultUserAgent)
	headers.Set("Accept-Encoding", "br, gzip, deflate")
	headers.Set("Accept-Language", "en")
	headers.Set("X-Apple-Client-Application", "me.majd.ipatool")
	headers.Set("X-Apple-TZ", "0")
	headers.Set("Content-Length", strconv.Itoa(len(body)))
	req := Request{
		Method:      "POST",
		URL:         u,
		Headers:     headers,
		Body:        body,
		HasBody:     true,
		NoRedirects: false,
		Timeout:     timeout,
		HasTimeout:  hasTimeout,
	}
	resp, err := SendStoreRequestWithAMDAndSyncURL(c.stateDir, c.hasState, c.hardwareID, c.sender, req, finishURL, syncURL)
	if err != nil {
		return DownloadProductResponse{}, core.ToError(err).Context("send Store download-product request")
	}
	out := DownloadProductResponse{FromUpdateEndpoint: endpoint == endpointUpdate}
	if resp.Status == 500 && len(resp.Body) == 0 {
		out.Status = 500
		out.EmptyHTTP500 = true
		return out, nil
	}
	out.Status = resp.Status
	out.Data, err = PlistAs(&resp, false, DecodeDownloadProductResult)
	if err != nil {
		return DownloadProductResponse{}, core.ToError(err).Context("decode Store download-product response")
	}
	return out, nil
}

// SendProduct 发送 iPhone 平台的 download-product 请求（带回退逻辑）。
func (c *DownloadProductClient) SendProduct(account Account, app App, version string, fallbackVersion func() (string, error)) (DownloadProductResponse, error) {
	return c.SendProductForPlatformWithMode(account, app, version, PlatformIPhone, false, fallbackVersion)
}

// SendProductForPlatformWithMode 执行完整的 ent/download -> volume -> redownload -> update 回退链。
func (c *DownloadProductClient) SendProductForPlatformWithMode(account Account, app App, version string, platform Platform, requireEntitlement bool, fallbackVersion func() (string, error)) (DownloadProductResponse, error) {
	if app.ID <= 0 {
		return DownloadProductResponse{}, core.NewError("app ID is required for download metadata")
	}
	var (
		bag    downloadBag
		hasBag bool
	)
	if c.kbsyncGenerator != nil {
		if fetched, err := c.fetchBag(); err == nil {
			if fetched.hasEnt {
				selected := version
				hasSel := version != ""
				if !hasSel && fallbackVersion != nil {
					if v, err := fallbackVersion(); err == nil {
						selected = v
						hasSel = true
					}
				}
				if hasSel {
					resp, err := c.sendEntDownload(fetched.entDownload, account, app, selected, fetched.finishProvisioning, fetched.syncProvisioning)
					if err == nil {
						return resp, nil
					}
					if requireEntitlement && isEntAccountError(err) {
						return DownloadProductResponse{}, err
					}
				}
			}
			bag = fetched
			hasBag = true
		}
	}
	var finishURL, syncURL *core.URL
	if hasBag {
		finishURL = bag.finishProvisioning
		syncURL = bag.syncProvisioning
	}
	primary, err := c.sendRequest(endpointVolume, account, app, version, 0, false, finishURL, syncURL)
	if err != nil {
		return DownloadProductResponse{}, err
	}
	if !primary.IsEmptyOrUnavailable() {
		return primary, nil
	}
	if !hasBag {
		bag, err = c.fetchBag()
		if err != nil {
			return DownloadProductResponse{}, err
		}
	}
	if !bag.hasRedownload {
		return primary, nil
	}
	if bag.redownload != storeRedownloadURL {
		return DownloadProductResponse{}, core.NewError("invalid redownload endpoint in Store bag")
	}
	selectedVersion := version
	if version == "" && (platform == PlatformIPhone || platform == PlatformIPad) {
		v, err := fallbackVersion()
		if err != nil {
			ce := core.ToError(err)
			if !ce.HasKind(core.ErrorKindAppNotFound) {
				return DownloadProductResponse{}, ce.Context("resolve version for redownload")
			}
			selectedVersion = ""
		} else {
			selectedVersion = v
		}
	}
	hasTimeout := selectedVersion == ""
	var timeout time.Duration
	if hasTimeout {
		timeout = DefaultAuthenticationTimeout
	}
	redownload, err := c.sendRequest(endpointRedownload, account, app, selectedVersion, timeout, hasTimeout, bag.finishProvisioning, bag.syncProvisioning)
	if err != nil {
		return DownloadProductResponse{}, err
	}
	if platform != PlatformVisionOS && (redownload.IsEmptyOrUnavailable() || redownload.IsEmptyServerError()) &&
		selectedVersion != "" && bag.hasUpdate {
		if bag.update != storeUpdateURL {
			return DownloadProductResponse{}, core.NewError("invalid update endpoint in Store bag")
		}
		update, err := c.sendRequest(endpointUpdate, account, app, selectedVersion, 0, false, bag.finishProvisioning, bag.syncProvisioning)
		if err != nil {
			return DownloadProductResponse{}, err
		}
		if err := ValidateStrictFallback(update, app, selectedVersion, "update"); err != nil {
			return DownloadProductResponse{}, err
		}
		return update, nil
	}
	if selectedVersion == "" {
		if err := ValidateStrictFallback(redownload, app, selectedVersion, "redownload"); err != nil {
			return DownloadProductResponse{}, err
		}
	} else {
		if err := ValidateFallback(redownload, app, selectedVersion); err != nil {
			return DownloadProductResponse{}, err
		}
	}
	if selectedVersion == "" && redownload.Data.FailureType == "" &&
		(len(redownload.Data.Items) == 0 || redownload.Data.Items[0].URL == "") {
		return DownloadProductResponse{}, core.NewError("unpinned redownload response has no package URL")
	}
	return redownload, nil
}

// DownloadIPA 下载已购移动端应用、校验平台并原子生成补丁后 IPA。
func (c *DownloadProductClient) DownloadIPA(ctx context.Context, catalog *CatalogClient, account Account, app App, version string, platform Platform, output string) (string, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if platform == PlatformMacOS || platform == PlatformUnknown {
		return "", core.NewError("mobile IPA download requires an iOS, iPadOS, tvOS, watchOS, or visionOS platform")
	}
	country, err := StorefrontCountry(account.StoreFront)
	if err != nil {
		return "", err
	}
	selectedVersion, err := SelectMobileDownloadVersion(version, platform, func() (string, error) {
		return catalog.LatestExternalVersionID(app, country, platform)
	})
	if err != nil {
		return "", err
	}
	resp, err := c.SendProductForPlatformWithMode(account, app, selectedVersion, platform, true, func() (string, error) {
		if platform == PlatformAppleTV && selectedVersion == "" {
			return "", NewAppNotFoundError()
		}
		v, err := catalog.LatestExternalVersionID(app, country, platform)
		if err != nil {
			if AllowsUnpinnedRedownload(platform, err) {
				return "", NewAppNotFoundError()
			}
			return "", err
		}
		return v, nil
	})
	if err != nil {
		return "", err
	}
	item, err := CheckedDownloadItem(resp)
	if err != nil {
		return "", err
	}
	if resp.FromUpdateEndpoint && !itemHasSinf(*item) {
		return "", NewLicenseRequiredError()
	}
	return c.downloadMobileItem(ctx, account, app, *item, platform, output)
}

func (c *DownloadProductClient) downloadMobileItem(ctx context.Context, account Account, app App, item DownloadItem, platform Platform, output string) (string, error) {
	if item.URL == "" {
		return "", core.NewError("App Store download response has no IPA URL")
	}
	dest, err := PackageDestination(ctx, app, DisplayVersion(item), output, "ipa")
	if err != nil {
		return "", err
	}
	tmp := dest + ".tmp"
	if c.transfer != nil {
		_, err = DownloadFileWithTransport(ctx, c.transfer, item.URL, tmp)
	} else {
		_, err = DownloadFile(ctx, item.URL, tmp)
	}
	if err != nil {
		return "", core.ToError(err).Context("download IPA package")
	}
	if err := ValidateIPAPlatform(tmp, platform); err != nil {
		ce := core.ToError(err).Context("validate downloaded IPA platform")
		if rmErr := os.Remove(tmp); rmErr != nil {
			ce.Context(fmt.Sprintf("failed to remove invalid IPA %s: %v", tmp, rmErr))
		}
		return "", ce
	}
	artwork, err := FetchArtworkWithTransport(ctx, item.ArtworkURL, c.transfer)
	if err != nil {
		return "", err
	}
	if err := PatchIPA(ctx, tmp, dest, item.Metadata, account.Email, artwork, item.Sinfs); err != nil {
		ce := core.ToError(err)
		if ce.HasKind(core.ErrorKindLicenseRequired) {
			_ = os.Remove(tmp)
			_ = os.Remove(ResumeCheckpointPath(tmp))
			return "", ce
		}
		return "", ce.Context("patch downloaded IPA")
	}
	if err := os.Remove(tmp); err != nil {
		return "", core.IOError("remove "+tmp, err).Context("remove temporary IPA")
	}
	_ = os.Remove(ResumeCheckpointPath(tmp))
	return dest, nil
}

// ListVersions 查询应用历史外部版本 ID 列表。
func (c *DownloadProductClient) ListVersions(catalog *CatalogClient, account Account, app App, platform Platform) (ListVersionsOutput, error) {
	if app.ID <= 0 || platform == PlatformUnknown {
		return ListVersionsOutput{}, core.NewError("a valid app ID and platform are required")
	}
	country, err := StorefrontCountry(account.StoreFront)
	if err != nil {
		return ListVersionsOutput{}, err
	}
	version := ""
	if platform == PlatformMacOS || platform == PlatformAppleTV || platform == PlatformWatchOS || platform == PlatformVisionOS {
		version, err = catalog.LatestExternalVersionID(app, country, platform)
		if err != nil {
			return ListVersionsOutput{}, err
		}
	}
	resp, err := c.SendProductForPlatformWithMode(account, app, version, platform, false, func() (string, error) {
		return catalog.LatestExternalVersionID(app, country, platform)
	})
	if err != nil {
		return ListVersionsOutput{}, err
	}
	item, err := CheckedItem(resp)
	if err != nil {
		return ListVersionsOutput{}, err
	}
	idsVal, ok := item.MetadataField("softwareVersionExternalIdentifiers")
	if !ok || idsVal.Type() != core.PlistArrayType {
		return ListVersionsOutput{}, core.NewError("download metadata has no version identifiers")
	}
	var out ListVersionsOutput
	for _, v := range plistArr(idsVal) {
		out.ExternalVersionIdentifiers = append(out.ExternalVersionIdentifiers, GoDisplayValue(v))
	}
	latestVal, ok := item.MetadataField("softwareVersionExternalIdentifier")
	if !ok {
		return ListVersionsOutput{}, core.NewError("download metadata has no latest version")
	}
	out.LatestExternalVersionID = GoDisplayValue(latestVal)
	return out, nil
}

// GetVersionMetadata 查询指定版本的展示版本号与发布日期。
func (c *DownloadProductClient) GetVersionMetadata(account Account, app App, version string, platform *Platform) (VersionMetadata, error) {
	return c.GetVersionMetadataWith(account, app, version, platform,
		func(selected Platform) (string, error) {
			country, err := StorefrontCountry(account.StoreFront)
			if err != nil {
				return "", err
			}
			return NewCatalogClient().LatestExternalVersionID(app, country, selected)
		},
		func(u string) (VersionMetadata, error) {
			if c.transfer != nil {
				return ReadVersionMetadataWithSender(u, c.transfer.Send)
			}
			return ReadVersionMetadataFromIPA(u)
		})
}

// GetVersionMetadataWith 支持注入版本解析器与远端 IPA 读取器。
func (c *DownloadProductClient) GetVersionMetadataWith(account Account, app App, version string, platform *Platform, resolveVersion func(Platform) (string, error), readIPA func(string) (VersionMetadata, error)) (VersionMetadata, error) {
	if platform != nil && *platform == PlatformUnknown {
		return VersionMetadata{}, core.NewError("a valid platform is required")
	}
	reqPlatform := PlatformIPhone
	if platform != nil {
		reqPlatform = *platform
	}
	selectedVersion := version
	if version == "" && reqPlatform == PlatformMacOS {
		v, err := resolveVersion(PlatformMacOS)
		if err != nil {
			return VersionMetadata{}, core.ToError(err).Context("resolve latest macOS version for metadata")
		}
		selectedVersion = v
	}
	resp, err := c.SendProductForPlatformWithMode(account, app, selectedVersion, reqPlatform, false, func() (string, error) {
		if selectedVersion == "" {
			return resolveVersion(reqPlatform)
		}
		return selectedVersion, nil
	})
	if err != nil {
		return VersionMetadata{}, err
	}
	item, err := CheckedItem(resp)
	if err != nil {
		return VersionMetadata{}, err
	}
	metaStr := func(key string) string {
		v, ok := item.MetadataField(key)
		if !ok {
			return ""
		}
		s, _ := v.AsString()
		return s
	}
	swPlat := metaStr("software-platform")
	prodType := metaStr("product-type")
	respIsMac := core.IEquals(swPlat, "macos") || (swPlat == "" && core.IEquals(prodType, "mac-os-app"))
	selectedPlatform := reqPlatform
	if platform == nil {
		if respIsMac {
			selectedPlatform = PlatformMacOS
		} else {
			selectedPlatform = PlatformIPhone
		}
	}
	if selectedPlatform == PlatformMacOS {
		return VersionMetadata{}, core.NewError("macOS package metadata is not supported")
	}
	if item.URL == "" {
		return VersionMetadata{}, core.NewError("App Store download response has no IPA URL")
	}
	meta, err := readIPA(item.URL)
	if err != nil {
		return VersionMetadata{}, core.ToError(err).Context("read version metadata from IPA")
	}
	return meta, nil
}

// --- 辅助函数 ---

// CheckedDownloadItem 校验 download-product 响应（将 1008/5002 映射为令牌过期）。
func CheckedDownloadItem(resp DownloadProductResponse) (*DownloadItem, error) {
	if resp.Data.FailureType == "1008" || resp.Data.FailureType == "5002" {
		return nil, NewPasswordTokenExpiredError()
	}
	return CheckedItem(resp)
}

// CheckedItem 校验 download-product 响应并返回首个下载项。
func CheckedItem(resp DownloadProductResponse) (*DownloadItem, error) {
	res := resp.Data
	if res.FailureType == "2034" || res.FailureType == "2042" {
		return nil, NewPasswordTokenExpiredError()
	}
	if res.FailureType == "9610" {
		return nil, NewLicenseRequiredError()
	}
	if res.FailureType != "" {
		return nil, throwStoreDownloadError(res.FailureType, res.CustomerMessage)
	}
	if resp.Status != 200 || len(res.Items) == 0 {
		if res.CustomerMessage == "" {
			return nil, core.Errorf("App Store returned no download metadata (HTTP %d)", resp.Status)
		}
		return nil, throwStoreDownloadError(res.FailureType, res.CustomerMessage)
	}
	return &resp.Data.Items[0], nil
}

// ValidateFallback 校验回退端点返回的应用、Bundle ID 和版本号是否一致。
func ValidateFallback(resp DownloadProductResponse, app App, version string) error {
	if resp.Data.FailureType != "" || resp.Data.CustomerMessage != "" {
		return nil
	}
	if resp.Status != 200 || len(resp.Data.Items) != 1 {
		return core.NewError("redownload response has no unique app item")
	}
	item := resp.Data.Items[0]
	idVal, ok := item.MetadataField("itemId")
	if !ok {
		return core.NewError("redownload response has no app ID")
	}
	if GoDisplayValue(idVal) != strconv.FormatInt(app.ID, 10) {
		return core.NewError("redownload response does not match the requested app")
	}
	bundle := ""
	if bv, ok := item.MetadataField("softwareVersionBundleId"); ok {
		bundle, _ = bv.AsString()
	}
	if bundle == "" || (app.BundleID != "" && bundle != app.BundleID) {
		return core.NewError("redownload response does not match the requested bundle identifier")
	}
	if version != "" {
		ext, ok := item.MetadataField("softwareVersionExternalIdentifier")
		if !ok || GoDisplayValue(ext) != version {
			return core.NewError("redownload response does not match the requested version")
		}
	}
	return nil
}

// ValidateStrictFallback 在 ValidateFallback 之前拒绝仅含 customerMessage 的错误。
func ValidateStrictFallback(resp DownloadProductResponse, app App, version, source string) error {
	if resp.Data.FailureType == "" && resp.Data.CustomerMessage != "" {
		return core.Errorf("received %s error: %s", source, resp.Data.CustomerMessage)
	}
	return ValidateFallback(resp, app, version)
}

// DisplayVersion 提取下载项的短版本号。
func DisplayVersion(item DownloadItem) string {
	if v, ok := item.MetadataField("bundleShortVersionString"); ok {
		return GoDisplayValue(v)
	}
	return "unknown"
}

// SafeFilenamePart 将不安全字符逐 Unicode 标量替换为 '_'。
func SafeFilenamePart(value string) string {
	var b strings.Builder
	for i := 0; i < len(value); {
		r, size := utf8.DecodeRuneInString(value[i:])
		if size == 1 {
			c := value[i]
			keep := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
				c == '.' || c == '_' || c == '-'
			if keep {
				b.WriteByte(c)
			} else {
				b.WriteByte('_')
			}
		} else {
			_ = r
			b.WriteByte('_')
		}
		i += size
	}
	return b.String()
}

// PackageDestination 生成最终 IPA 输出文件路径。
func PackageDestination(ctx context.Context, app App, version, output, extension string) (string, error) {
	var parts []string
	if app.BundleID != "" {
		parts = append(parts, SafeFilenamePart(app.BundleID))
	}
	if app.ID > 0 {
		parts = append(parts, strconv.FormatInt(app.ID, 10))
	}
	if version != "" {
		parts = append(parts, SafeFilenamePart(version))
	}
	name := strings.Join(parts, "_") + "." + extension
	var dest string
	if output != "" {
		if strings.ContainsRune(output, '\x00') {
			return "", core.NewError("file name contained an unexpected NUL byte").Context("inspect package output " + output)
		}
		meta, err := core.StatFile(output)
		if err != nil {
			return "", core.ToError(err).Context("inspect package output " + output)
		}
		if meta != nil && meta.IsDir() {
			dest = core.PathJoin(output, name)
		} else {
			dest = output
		}
	} else {
		cwd, err := os.Getwd()
		if err != nil {
			return "", core.IOError("getcwd", err).Context("read current directory")
		}
		dest = core.PathJoin(cwd, name)
	}
	fileName := core.PathFileName(dest)
	if fileName == "" || fileName == "." || fileName == ".." {
		return "", core.NewError("package output path has no file name")
	}
	if _, active := core.TransferIdentityFromContext(ctx); active {
		if meta, err := core.LstatFile(dest); err == nil && meta != nil {
			return "", core.IOErrorCode("package output already exists; choose a new output path", syscall.EEXIST)
		}
	}
	return dest, nil
}

// HTTPStatusDisplay 返回标准 HTTP 状态文本。
func HTTPStatusDisplay(status int) string {
	reasons := map[int]string{
		200: "OK",
		201: "Created",
		204: "No Content",
		206: "Partial Content",
		301: "Moved Permanently",
		302: "Found",
		304: "Not Modified",
		400: "Bad Request",
		401: "Unauthorized",
		403: "Forbidden",
		404: "Not Found",
		410: "Gone",
		416: "Range Not Satisfiable",
		429: "Too Many Requests",
		500: "Internal Server Error",
		502: "Bad Gateway",
		503: "Service Unavailable",
		504: "Gateway Timeout",
	}
	if reason, ok := reasons[status]; ok {
		return fmt.Sprintf("%d %s", status, reason)
	}
	return fmt.Sprintf("%d <unknown status code>", status)
}

// FetchArtworkWithTransport 下载封面图片字节。
func FetchArtworkWithTransport(ctx context.Context, urlText string, transport *Transport) ([]byte, error) {
	if urlText == "" {
		return nil, nil
	}
	u, err := core.ParseURL(urlText)
	if err != nil {
		return nil, core.ToError(err).Context("invalid Store artwork URL")
	}
	if u.Scheme() != "https" && u.Scheme() != "http" {
		return nil, core.NewError("Store artwork URL must use HTTP or HTTPS")
	}
	if transport == nil {
		transport = NewTransport()
	}
	stream, err := transport.StreamGet(ctx, u, core.Headers{}, 0, false, false)
	if err != nil {
		return nil, core.ToError(err).Context("download Store artwork")
	}
	defer stream.Close()
	if stream.Status != 200 {
		return nil, core.Errorf("unexpected Store artwork status: %s", HTTPStatusDisplay(stream.Status))
	}
	data, err := io.ReadAll(stream)
	if err != nil {
		return nil, core.ToError(err).Context("read Store artwork")
	}
	if len(data) == 0 {
		return nil, core.NewError("Store artwork is empty")
	}
	return data, nil
}

// SelectMobileDownloadVersion 必要时为 tvOS/watchOS/visionOS 预解析最新版本 ID。
func SelectMobileDownloadVersion(version string, platform Platform, lookup func() (string, error)) (string, error) {
	if version != "" || !(platform == PlatformAppleTV || platform == PlatformWatchOS || platform == PlatformVisionOS) {
		return version, nil
	}
	found, err := lookup()
	if err != nil {
		if platform == PlatformAppleTV && AllowsUnpinnedRedownload(platform, err) {
			return "", nil
		}
		return "", core.ToError(err).Context("resolve platform version for download")
	}
	if found == "" {
		return "", core.NewError("platform version lookup returned an empty version")
	}
	return found, nil
}

// AllowsUnpinnedRedownload 判断版本查询缺失时是否允许回退到无版本 redownload。
func AllowsUnpinnedRedownload(platform Platform, err error) bool {
	ce := core.ToError(err)
	if ce == nil {
		return false
	}
	reason := ce.Field("version_lookup_not_found")
	if platform == PlatformIPhone || platform == PlatformIPad {
		return reason == "ios_catalog"
	}
	if platform == PlatformAppleTV {
		return reason == "platform_app" || reason == "platform_offers"
	}
	return false
}
