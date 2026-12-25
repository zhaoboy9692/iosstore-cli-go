package store

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"math"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"iosstore/core"
)

const (
	// OwnedDefaultLimit 与 OwnedMaxLimit 为已购列表分页默认与上限值。
	OwnedDefaultLimit = 10
	OwnedMaxLimit     = 100

	appMediaKind    uint64 = 131072
	arcadeMediaKind uint64 = 262144
	macMediaKind    uint64 = 67108864

	purchaseDaapBase = "https://pd.itunes.apple.com/WebObjects/MZPurchaseDaap.woa/purchase"
	purchaseDaapPath = "/WebObjects/MZPurchaseDaap.woa/purchase"
	purchaseQuery    = "('com.apple.itunes.extended\\-media\\-kind:131072','com.apple.itunes.extended\\-media\\-kind:262144','com.apple.itunes.extended\\-media\\-kind:67108864')"
)

// OwnedBackend 抽象已购历史查询后端。
type OwnedBackend interface {
	HardwareID() HardwareID
	SapConfig() (core.SapConfig, error)
	SendHistory(req BackendRequest, signer ActionSigner) (Response, error)
}

// NativeOwnedBackend 实现基于 Store Transport 的已购历史后端。
type NativeOwnedBackend struct {
	hardwareID HardwareID
	sender     Sender
}

// OpenNativeOwnedBackend 打开绑定指定状态目录的已购历史后端。
func OpenNativeOwnedBackend(stateDir string) (*NativeOwnedBackend, error) {
	hw, err := StoreHardwareID()
	if err != nil {
		return nil, err
	}
	transport := NewTransportWithCookies(stateDir)
	return NewNativeOwnedBackendWithSender(hw, transport.SendStore), nil
}

// NewNativeOwnedBackendWithSender 创建注入自定义 Sender 的已购历史后端。
func NewNativeOwnedBackendWithSender(hw HardwareID, sender Sender) *NativeOwnedBackend {
	return &NativeOwnedBackend{hardwareID: hw, sender: sender}
}

// HardwareID 返回设备硬件 ID。
func (b *NativeOwnedBackend) HardwareID() HardwareID { return b.hardwareID }

// SapConfig 拉取并解析 Apple URL bag 中的 SAP 配置。
func (b *NativeOwnedBackend) SapConfig() (core.SapConfig, error) {
	u, err := core.ParseURL(fmt.Sprintf("https://init.itunes.apple.com/bag.xml?guid=%s", GuidFor(b.hardwareID)))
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

// ValidHistoryPath 校验 DAAP 历史请求路径白名单。
func ValidHistoryPath(p string) bool {
	if p == purchaseDaapPath+"/login" || p == purchaseDaapPath+"/update" {
		return true
	}
	prefix := purchaseDaapPath + "/databases/"
	if !strings.HasPrefix(p, prefix) {
		return false
	}
	rem := p[len(prefix):]
	if !strings.HasSuffix(rem, "/items") {
		return false
	}
	id := rem[:len(rem)-6]
	return core.AllDigits(id)
}

// SendHistory 校验、可选签名并发送 DAAP 请求。
func (b *NativeOwnedBackend) SendHistory(req BackendRequest, signer ActionSigner) (Response, error) {
	if req.Method != "POST" || req.Parameters != nil || !req.Raw {
		return Response{}, core.NewError("invalid native purchase-history request")
	}
	u, err := core.ParseURL(req.URL)
	if err != nil {
		return Response{}, core.ToError(err).Context("invalid purchase-history URL")
	}
	if u.Scheme() != "https" || u.Host() != "pd.itunes.apple.com" || !ValidHistoryPath(u.Path()) ||
		urlHasQuery(u) || urlHasFragment(u) || u.Username() != "" || urlHasPassword(u) {
		return Response{}, core.NewError("unsupported native purchase-history URL")
	}
	headers := cloneHeaders(req.Headers)
	headers.Set("User-Agent", DefaultUserAgent)
	if signer != nil {
		if !req.HasBody {
			return Response{}, core.NewError("signed purchase-history request has no body")
		}
		sig, err := signer(req.Body)
		if err != nil {
			return Response{}, core.ToError(err).Context("sign purchase-history request")
		}
		if len(sig) == 0 {
			return Response{}, core.NewError("purchase-history signer returned an empty signature")
		}
		headers.Set("X-Apple-ActionSignature", core.Base64Encode(sig))
	}
	body := []byte{}
	if req.HasBody && req.Body != nil {
		body = req.Body
	}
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

// OwnedAppsOutput 表示分页后的已购应用列表。
type OwnedAppsOutput struct {
	Count      int
	TotalCount int
	Page       int
	Apps       []App
}

// OwnedAppsJSON 序列化为 {"count","totalCount","page","apps"}。
func OwnedAppsJSON(out OwnedAppsOutput) core.JSON {
	apps := make([]core.JSON, 0, len(out.Apps))
	for _, app := range out.Apps {
		apps = append(apps, AppJSON(app))
	}
	return core.JSONObjectValue(
		core.JSONMember{Key: "count", Value: core.JSONUIntValue(uint64(out.Count))},
		core.JSONMember{Key: "totalCount", Value: core.JSONUIntValue(uint64(out.TotalCount))},
		core.JSONMember{Key: "page", Value: core.JSONUIntValue(uint64(out.Page))},
		core.JSONMember{Key: "apps", Value: core.JSONArrayValue(apps...)},
	)
}

// ValidTZifBytes 校验 TZif v0/v2/v3 文件格式完整性。
func ValidTZifBytes(data []byte) bool {
	type tzHeader struct {
		counts  [6]int
		version byte
	}
	parseHeader := func(start int) (tzHeader, bool) {
		if start < 0 || start > len(data) || len(data)-start < 44 {
			return tzHeader{}, false
		}
		raw := data[start:]
		if !bytes.Equal(raw[:4], []byte("TZif")) || !(raw[4] == 0 || raw[4] == '2' || raw[4] == '3') {
			return tzHeader{}, false
		}
		var h tzHeader
		for i := 0; i < 6; i++ {
			h.counts[i] = int(binary.BigEndian.Uint32(raw[20+i*4 : 24+i*4]))
		}
		h.version = raw[4]
		return h, true
	}
	parseBlock := func(start int, counts [6]int, width int, checkEntries bool) (int, bool) {
		utcLocal, stdWall, leaps, trans, zones, chars := uint64(counts[0]), uint64(counts[1]), uint64(counts[2]), uint64(counts[3]), uint64(counts[4]), uint64(counts[5])
		timeEnd := uint64(start) + trans*uint64(width)
		indexEnd := timeEnd + trans
		zoneEnd := indexEnd + zones*6
		charEnd := zoneEnd + chars
		leapEnd := charEnd + leaps*(uint64(width)+4)
		end := leapEnd + stdWall + utcLocal
		if end > uint64(len(data)) || end < uint64(start) {
			return 0, false
		}
		if checkEntries {
			if zones == 0 || chars == 0 {
				return 0, false
			}
			for off := indexEnd; off+6 <= zoneEnd; off += 6 {
				if uint64(data[off+5]) >= chars {
					return 0, false
				}
			}
			for off := timeEnd; off < indexEnd; off++ {
				if uint64(data[off]) >= zones {
					return 0, false
				}
			}
		}
		return int(end), true
	}
	first, ok := parseHeader(0)
	if !ok {
		return false
	}
	firstEnd, ok := parseBlock(44, first.counts, 4, first.version == 0)
	if !ok {
		return false
	}
	if first.version == 0 {
		return true
	}
	second, ok := parseHeader(firstEnd)
	if !ok {
		return false
	}
	_, ok = parseBlock(firstEnd+44, second.counts, 8, true)
	return ok
}

func validTZFile(p string) bool {
	const maxSize = 10 * 1024 * 1024
	meta, err := core.StatFile(p)
	if err != nil || meta == nil || meta.Size > maxSize {
		return false
	}
	data, err := core.ReadFileLimit(p, maxSize)
	if err != nil {
		return false
	}
	return ValidTZifBytes(data)
}

// ResolveTimezoneLabel 解析 TZ 环境变量为安全时区标签。
func ResolveTimezoneLabel(val *string) string {
	if val == nil {
		return "Local"
	}
	v := strings.TrimPrefix(*val, ":")
	if v == "" || v == "UTC" {
		return "UTC"
	}
	var p string
	if strings.HasPrefix(v, "/") {
		p = v
	} else {
		if strings.Contains(v, "..") {
			return "UTC"
		}
		p = core.PathJoin("/usr/share/zoneinfo", v)
	}
	if !validTZFile(p) {
		return "UTC"
	}
	if v == "/etc/localtime" {
		return "Local"
	}
	return v
}

func localTimezone(now core.Timestamp) (string, int64) {
	var tzPtr *string
	if env, ok := os.LookupEnv("TZ"); ok {
		tzPtr = &env
	}
	label := ResolveTimezoneLabel(tzPtr)
	if label == "UTC" {
		return label, 0
	}
	_, offset := time.Unix(now.Seconds, 0).In(time.Local).Zone()
	return label, int64(offset) / 60
}

// HistoryHeaders 构造 DAAP 购买历史请求头。
func HistoryHeaders(account Account, storefront, guid string, now core.Timestamp) (core.Headers, error) {
	var headers core.Headers
	tz, offsetMin := localTimezone(now)
	fields := [][2]string{
		{"Accept", "*/*"},
		{"Accept-Language", "en-us"},
		{"Client-Cloud-DAAP-Request-Reason", "5"},
		{"Client-Cloud-Purchase-Daap-Version", "1.1/Configurator-2.0"},
		{"Client-DAAP-Version", "3.12"},
		{"Date", core.FormatHTTPDate(now.Seconds)},
		{"iCloud-DSID", account.DirectoryServicesID},
		{"X-Apple-I-Client-Time", core.FormatRFC3339(core.Timestamp{Seconds: now.Seconds, Nanos: 0}, 0, 0, false)},
		{"X-Apple-I-Locale", "en_US"},
		{"X-Apple-I-TimeZone", tz},
		{"X-Apple-Store-Front", storefront},
		{"X-Apple-TZ", strconv.FormatInt(offsetMin, 10)},
		{"X-Dsid", account.DirectoryServicesID},
		{"X-Guid", guid},
		{"X-Token", account.PasswordToken},
	}
	for _, kv := range fields {
		if !ValidHeaderValue(kv[1]) {
			return core.Headers{}, core.NewError("failed to parse header value").Context("invalid history request header")
		}
		headers.Set(kv[0], kv[1])
	}
	return headers, nil
}

// ItemsBody 编码 DAAP databases/<rev>/items 请求体。
func ItemsBody(session, revision uint32, now core.Timestamp) ([]byte, error) {
	if now.Seconds < 0 || now.Seconds > math.MaxUint32 {
		return nil, core.NewError("out of range integral type conversion attempted").Context("purchase history timestamp exceeds uint32")
	}
	var payload []byte
	payload = append(payload, DMAPUint32("mstc", uint32(now.Seconds))...)
	payload = append(payload, DMAPUint32("mlid", session)...)
	payload = append(payload, DMAPUint8("mikd", 2)...)
	payload = append(payload, DMAPUint32("musr", revision)...)
	payload = append(payload, DMAPUint32("mder", 0)...)
	payload = append(payload, DMAPString("mque", purchaseQuery)...)
	emptyTag, _ := DMAPTag("aetl", nil)
	payload = append(payload, emptyTag...)
	return DMAPTag("adsr", payload)
}

// CheckHistoryResponse 检查 HTTP 与 DAAP mstt 状态码。
func CheckHistoryResponse(label string, resp Response) error {
	if resp.Status == 401 || resp.Status == 403 {
		return NewPasswordTokenExpiredError()
	}
	if resp.Status != 200 {
		if snippet := BodySnippet(resp.Body); snippet != "" {
			return core.Errorf("%s request returned HTTP %d: %s", label, resp.Status, snippet)
		}
		return core.Errorf("%s request returned HTTP %d", label, resp.Status)
	}
	status, found, err := DMAPFirstUint(resp.Body, "mstt")
	if err != nil {
		return err
	}
	if found {
		if status == 401 || status == 403 {
			return NewPasswordTokenExpiredError()
		}
		if status != 200 {
			return core.Errorf("%s response returned DAAP status %d", label, status)
		}
	}
	return nil
}

func parseDMAPUint(payload []byte, tag string) (uint64, error) {
	switch len(payload) {
	case 1:
		return uint64(payload[0]), nil
	case 2:
		return uint64(binary.BigEndian.Uint16(payload)), nil
	case 4:
		return uint64(binary.BigEndian.Uint32(payload)), nil
	case 8:
		return binary.BigEndian.Uint64(payload), nil
	default:
		return 0, core.Errorf("owned app %s has invalid integer length %d", tag, len(payload))
	}
}

func parseOwnedApp(data []byte) (App, error) {
	var app App
	var mediaKind, supportedProducts uint64
	err := DMAPWalk(data, func(name string, payload []byte) error {
		switch name {
		case "aeMk":
			v, err := parseDMAPUint(payload, "aeMk")
			if err != nil {
				return err
			}
			mediaKind = v
		case "aeSS":
			v, err := parseDMAPUint(payload, "aeSS")
			if err != nil {
				return err
			}
			supportedProducts = v
		case "aeSI":
			id, err := parseDMAPUint(payload, "aeSI")
			if err != nil {
				return err
			}
			if id > math.MaxInt64 {
				return core.NewError("out of range integral type conversion attempted").Context("owned app ID exceeds int64")
			}
			if len(payload) != 4 && len(payload) != 8 {
				return core.NewError("owned app ID has invalid integer length")
			}
			app.ID = int64(id)
		case "aeBI":
			app.BundleID = core.UTF8Lossy(string(payload))
		case "aeLN":
			app.Name = core.UTF8Lossy(string(payload))
		case "minm":
			if app.Name == "" {
				app.Name = core.UTF8Lossy(string(payload))
			}
		case "aePd":
			app.Version = core.UTF8Lossy(string(payload))
		case "asdp":
			if len(payload) != 4 {
				return core.Errorf("owned app purchase date has invalid length %d", len(payload))
			}
			sec := int64(binary.BigEndian.Uint32(payload))
			formatted := core.FormatRFC3339(core.Timestamp{Seconds: sec, Nanos: 0}, 0, 0, false)
			app.PurchaseDate = &formatted
		}
		return nil
	})
	if err != nil {
		return App{}, err
	}
	var platforms []Platform
	if mediaKind == macMediaKind {
		platforms = append(platforms, PlatformMacOS)
	} else if mediaKind == appMediaKind || mediaKind == arcadeMediaKind {
		for _, pair := range []struct {
			bit  uint64
			plat Platform
		}{
			{1, PlatformIPhone},
			{2, PlatformIPad},
			{16, PlatformVisionOS},
			{8, PlatformMacOS},
		} {
			if supportedProducts&pair.bit != 0 {
				platforms = append(platforms, pair.plat)
			}
		}
	}
	if len(platforms) == 0 {
		platforms = append(platforms, PlatformUnknown)
	}
	app.Platforms = platforms
	app.HasPlatforms = true
	return app, nil
}

// ParseOwnedApps 解析并合并 DAAP items 响应中的应用列表。
func ParseOwnedApps(data []byte) ([]App, error) {
	var apps []App
	err := DMAPWalk(data, func(name string, payload []byte) error {
		if name == "mlit" {
			app, err := parseOwnedApp(payload)
			if err != nil {
				return err
			}
			if app.ID != 0 {
				apps = append(apps, app)
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return MergeOwnedApps(apps), nil
}

func optStringGreater(a, b *string) bool {
	if a == nil {
		return false
	}
	if b == nil {
		return true
	}
	return *a > *b
}

// MergeOwnedApps 按 app ID 合并平台列表与最新购买时间。
func MergeOwnedApps(apps []App) []App {
	var merged []App
	seen := make(map[int64]int)
	for _, app := range apps {
		if idx, exists := seen[app.ID]; exists {
			prior := &merged[idx]
			if app.HasPlatforms {
				for _, p := range app.Platforms {
					found := false
					for _, ep := range prior.Platforms {
						if ep == p {
							found = true
							break
						}
					}
					if !found {
						prior.Platforms = append(prior.Platforms, p)
						prior.HasPlatforms = true
					}
				}
			}
			if optStringGreater(app.PurchaseDate, prior.PurchaseDate) {
				cp := *app.PurchaseDate
				prior.PurchaseDate = &cp
			}
		} else {
			seen[app.ID] = len(merged)
			merged = append(merged, app)
		}
	}
	for i := range merged {
		if merged[i].HasPlatforms && len(merged[i].Platforms) > 1 {
			filtered := merged[i].Platforms[:0]
			for _, p := range merged[i].Platforms {
				if p != PlatformUnknown {
					filtered = append(filtered, p)
				}
			}
			merged[i].Platforms = filtered
		}
	}
	return merged
}

func normalizeOwnedSelection(page, limit int, platform *Platform) (int, int, error) {
	if page <= 0 {
		page = 1
	}
	if limit <= 0 {
		limit = OwnedDefaultLimit
	}
	if limit > OwnedMaxLimit {
		return 0, 0, core.Errorf("limit must not exceed %d", OwnedMaxLimit)
	}
	if platform != nil && (*platform == PlatformUnknown || *platform == PlatformWatchOS) {
		return 0, 0, core.NewError("invalid platform for purchase history")
	}
	return page, limit, nil
}

// SelectPage 过滤平台、按购买时间倒序排列并分页返回。
func SelectPage(apps []App, page, limit int, platform *Platform) (OwnedAppsOutput, error) {
	page, limit, err := normalizeOwnedSelection(page, limit, platform)
	if err != nil {
		return OwnedAppsOutput{}, err
	}
	filtered := make([]App, 0, len(apps))
	for _, app := range apps {
		if platform != nil {
			matched := false
			if app.HasPlatforms {
				for _, p := range app.Platforms {
					if p == *platform {
						matched = true
						break
					}
				}
			}
			if !matched {
				continue
			}
		}
		filtered = append(filtered, app)
	}
	sort.SliceStable(filtered, func(i, j int) bool {
		return optStringGreater(filtered[i].PurchaseDate, filtered[j].PurchaseDate)
	})
	out := OwnedAppsOutput{
		TotalCount: len(filtered),
		Page:       page,
	}
	if page-1 <= math.MaxInt/limit {
		start := (page - 1) * limit
		if start < len(filtered) {
			end := start + limit
			if end > len(filtered) {
				end = len(filtered)
			}
			out.Apps = filtered[start:end]
		}
	}
	out.Count = len(out.Apps)
	return out, nil
}

func historyRequest(u string, headers core.Headers, body []byte, hasBody bool) BackendRequest {
	return BackendRequest{
		Method:         "POST",
		URL:            u,
		Headers:        headers,
		Body:           body,
		HasBody:        hasBody,
		Raw:            true,
		ResponseFormat: "raw",
	}
}

func fetchOwnedStorefront(backend OwnedBackend, account Account, storefront, guid string, signer ActionSigner) ([]App, error) {
	headers, err := HistoryHeaders(account, storefront, guid, core.Now())
	if err != nil {
		return nil, err
	}
	loginResp, err := backend.SendHistory(historyRequest(purchaseDaapBase+"/login", headers, nil, false), nil)
	if err != nil {
		return nil, core.ToError(err).Context("open purchase history session")
	}
	if err := CheckHistoryResponse("purchase history login", loginResp); err != nil {
		return nil, err
	}
	sessionVal, found, err := DMAPFirstUint(loginResp.Body, "mlid")
	if err != nil {
		return nil, err
	}
	if !found {
		return nil, core.NewError("purchase history login response has no session ID")
	}
	if sessionVal > math.MaxUint32 {
		return nil, core.NewError("out of range integral type conversion attempted").Context("purchase history session ID exceeds uint32")
	}
	session := uint32(sessionVal)

	updateBody := []byte(fmt.Sprintf("session-id=%d&revision-number=(null)&query=%s", session, purchaseQuery))
	updateHeaders, err := HistoryHeaders(account, storefront, guid, core.Now())
	if err != nil {
		return nil, err
	}
	updateHeaders.Set("Content-Type", "application/x-www-form-urlencoded")
	updateResp, err := backend.SendHistory(historyRequest(purchaseDaapBase+"/update", updateHeaders, updateBody, true), signer)
	if err != nil {
		return nil, core.ToError(err).Context("update purchase history")
	}
	if err := CheckHistoryResponse("purchase history update", updateResp); err != nil {
		return nil, err
	}
	revVal, found, err := DMAPFirstUint(updateResp.Body, "musr")
	if err != nil {
		return nil, err
	}
	if !found {
		return nil, core.NewError("purchase history update response has no revision")
	}
	if revVal > math.MaxUint32 {
		return nil, core.NewError("out of range integral type conversion attempted").Context("purchase history revision exceeds uint32")
	}
	revision := uint32(revVal)

	now := core.Now()
	body, err := ItemsBody(session, revision, now)
	if err != nil {
		return nil, err
	}
	itemsHeaders, err := HistoryHeaders(account, storefront, guid, now)
	if err != nil {
		return nil, err
	}
	itemsHeaders.Set("Content-Type", "application/x-dmap-tagged")
	itemsURL := fmt.Sprintf("%s/databases/%d/items", purchaseDaapBase, revision)
	itemsResp, err := backend.SendHistory(historyRequest(itemsURL, itemsHeaders, body, true), signer)
	if err != nil {
		return nil, core.ToError(err).Context("retrieve purchase history items")
	}
	if err := CheckHistoryResponse("purchase history items", itemsResp); err != nil {
		return nil, err
	}
	apps, err := ParseOwnedApps(itemsResp.Body)
	if err != nil {
		return nil, core.ToError(err).Context("parse purchase history items")
	}
	return apps, nil
}

// OwnedAppsWithSigner 使用注入的 ActionSigner 查询并分页已购应用。
func OwnedAppsWithSigner(backend OwnedBackend, account Account, page, limit int, platform *Platform, signer ActionSigner) (OwnedAppsOutput, error) {
	page, limit, err := normalizeOwnedSelection(page, limit, platform)
	if err != nil {
		return OwnedAppsOutput{}, err
	}
	guid := GuidFor(backend.HardwareID())
	baseSF := account.StoreFront
	if comma := strings.IndexByte(baseSF, ','); comma >= 0 {
		baseSF = baseSF[:comma]
	}
	if baseSF == "" {
		return OwnedAppsOutput{}, core.NewError("saved account has no Store storefront")
	}
	var all []App
	for _, store := range []string{"34", "13"} {
		sf := baseSF + "," + store
		apps, err := fetchOwnedStorefront(backend, account, sf, guid, signer)
		if err != nil {
			return OwnedAppsOutput{}, core.ToError(err).Context("fetch purchase history for storefront " + store)
		}
		all = append(all, apps...)
	}
	return SelectPage(MergeOwnedApps(all), page, limit, platform)
}

// OwnedApps 使用后端 SapConfig 与全局 SapSessionOpener 查询并分页已购应用。
func OwnedApps(backend OwnedBackend, account Account, page, limit int, platform *Platform) (OwnedAppsOutput, error) {
	page, limit, err := normalizeOwnedSelection(page, limit, platform)
	if err != nil {
		return OwnedAppsOutput{}, err
	}
	cfg, err := backend.SapConfig()
	if err != nil {
		return OwnedAppsOutput{}, core.ToError(err).Context("load purchase-history SAP configuration")
	}
	return WithSapSigner(cfg, backend.HardwareID(), "initialize purchase-history SAP signer", "close purchase-history SAP signer",
		func(sign ActionSigner) (OwnedAppsOutput, error) {
			return OwnedAppsWithSigner(backend, account, page, limit, platform, sign)
		})
}
