package store

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	"iosstore/core"
)

const catalogTimeout = 30 * time.Second

// App 表示 App Store 应用条目。
type App struct {
	ID           int64
	BundleID     string
	Name         string
	Version      string
	Price        float64
	PurchaseDate *string
	Platforms    []Platform
	HasPlatforms bool
	ArtworkURL   string
}

// AppJSON 将 App 序列化为 serde 对齐的 JSON。
func AppJSON(app App) core.JSON {
	members := []core.JSONMember{
		{Key: "id", Value: core.JSONIntValue(app.ID)},
		{Key: "bundleID", Value: core.JSONStringValue(app.BundleID)},
		{Key: "name", Value: core.JSONStringValue(app.Name)},
		{Key: "version", Value: core.JSONStringValue(app.Version)},
		{Key: "price", Value: core.JSONDoubleValue(app.Price)},
	}
	if app.PurchaseDate != nil {
		members = append(members, core.JSONMember{Key: "purchaseDate", Value: core.JSONStringValue(*app.PurchaseDate)})
	}
	if app.HasPlatforms {
		items := make([]core.JSON, 0, len(app.Platforms))
		for _, p := range app.Platforms {
			items = append(items, core.JSONStringValue(p.Name()))
		}
		members = append(members, core.JSONMember{Key: "platforms", Value: core.JSONArrayValue(items...)})
	}
	return core.JSONObjectValue(members...)
}

// NewAppNotFoundError 构造 ErrorKindAppNotFound 错误。
func NewAppNotFoundError() *core.Error {
	return core.NewErrorKind(core.ErrorKindAppNotFound, "app not found")
}

// AddAccountRegionUnavailable 为错误附加区域不可用上下文与类型。
func AddAccountRegionUnavailable(err *core.Error, country string) *core.Error {
	upper := core.UpperASCII(country)
	err.Context(fmt.Sprintf("application unavailable in account region %s", upper))
	err.With(core.ErrorKindAccountRegionUnavailable)
	err.Set("country", upper)
	return err
}

func isAllAlpha(text string) bool {
	for i := 0; i < len(text); i++ {
		c := text[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')) {
			return false
		}
	}
	return true
}

// ValidateCountry 校验两位字母国家码。
func ValidateCountry(country string) error {
	if len(country) != 2 || !isAllAlpha(country) {
		return core.NewError("country must be a two-letter country code")
	}
	return nil
}

// LookupURL 构造 iTunes Search/Lookup URL。
func LookupURL(ids []int64, bundleID string, country string, platform *Platform) (*core.URL, error) {
	if err := ValidateCountry(country); err != nil {
		return nil, err
	}
	u, err := core.ParseURL("https://itunes.apple.com/lookup")
	if err != nil {
		return nil, err
	}
	pairs := []core.QueryPair{
		{Key: "entity", Value: LookupEntityFor(platform)},
	}
	if bundleID != "" {
		pairs = append(pairs,
			core.QueryPair{Key: "limit", Value: "1"},
			core.QueryPair{Key: "media", Value: "software"},
			core.QueryPair{Key: "bundleId", Value: bundleID},
		)
	} else if len(ids) > 0 {
		parts := make([]string, len(ids))
		for i, id := range ids {
			parts[i] = strconv.FormatInt(id, 10)
		}
		pairs = append(pairs, core.QueryPair{Key: "id", Value: strings.Join(parts, ",")})
	} else {
		return nil, core.NewError("an app ID or bundle identifier is required")
	}
	pairs = append(pairs, core.QueryPair{Key: "country", Value: country})
	u.SetQueryPairs(pairs)
	return u, nil
}

// MDMLookupURL 构造 MDM 平台版本查询 URL。
func MDMLookupURL(appID int64, country, catalog string) (*core.URL, error) {
	if err := ValidateCountry(country); err != nil {
		return nil, err
	}
	u, err := core.ParseURL("https://uclient-api.itunes.apple.com/WebObjects/MZStorePlatform.woa/wa/lookup")
	if err != nil {
		return nil, err
	}
	u.SetQueryPairs([]core.QueryPair{
		{Key: "version", Value: "2"},
		{Key: "id", Value: strconv.FormatInt(appID, 10)},
		{Key: "p", Value: "mdm-lockup"},
		{Key: "caller", Value: "MDM"},
		{Key: "platform", Value: catalog},
		{Key: "cc", Value: core.LowerASCII(country)},
		{Key: "l", Value: "en"},
	})
	return u, nil
}

func jsonStringArray(obj core.JSON, key string) ([]string, error) {
	val, ok := jsonGet(obj, key)
	if !ok || val.IsNull() {
		return nil, nil
	}
	if !val.IsArray() {
		return nil, invalidTypeErr(JSONTypeName(val), "a sequence")
	}
	items := jsonArr(val)
	out := make([]string, 0, len(items))
	for _, item := range items {
		s, ok := item.AsString()
		if !ok {
			return nil, invalidTypeErr(JSONTypeName(item), "a string")
		}
		out = append(out, s)
	}
	return out, nil
}

func jsonVersionValue(v core.JSON) string {
	if s, ok := v.AsString(); ok {
		return s
	}
	if v.IsNumber() {
		return v.Dump()
	}
	return ""
}

func hasJSONVersionValue(v core.JSON, ok bool) bool {
	return ok && (v.IsString() || v.IsNumber())
}

// CatalogAppFromJSON 将 iTunes catalog JSON 条目解码为 App。
func CatalogAppFromJSON(raw core.JSON) (App, error) {
	if _, err := JSONObjectMap(raw); err != nil {
		return App{}, err
	}
	var app App
	var err error
	if app.ArtworkURL, err = JSONStringField(raw, "artworkUrl100"); err != nil {
		return App{}, err
	}
	if app.ID, err = JSONI64Field(raw, "trackId"); err != nil {
		return App{}, err
	}
	if app.BundleID, err = JSONStringField(raw, "bundleId"); err != nil {
		return App{}, err
	}
	if app.Name, err = JSONStringField(raw, "trackName"); err != nil {
		return App{}, err
	}
	if app.Version, err = JSONStringField(raw, "version"); err != nil {
		return App{}, err
	}
	if app.Price, err = JSONF64Field(raw, "price"); err != nil {
		return App{}, err
	}
	kind, err := JSONStringField(raw, "kind")
	if err != nil {
		return App{}, err
	}
	devices, err := jsonStringArray(raw, "supportedDevices")
	if err != nil {
		return App{}, err
	}
	platNames, err := jsonStringArray(raw, "platforms")
	if err != nil {
		return App{}, err
	}
	var platforms []Platform
	for _, name := range platNames {
		p, ok := PlatformFromName(name)
		if !ok {
			return App{}, core.Errorf("unknown variant `%s`, expected one of `unknown`, `iphone`, `ipad`, `appletv`, `watchos`, `visionos`, `macos`", name)
		}
		platforms = append(platforms, p)
	}
	if dateVal, ok := jsonGet(raw, "purchaseDate"); ok && !dateVal.IsNull() {
		s, ok := dateVal.AsString()
		if !ok {
			return App{}, invalidTypeErr(JSONTypeName(dateVal), "a string")
		}
		app.PurchaseDate = &s
	}
	containsPlatform := func(target Platform) bool {
		for _, p := range platforms {
			if p == target {
				return true
			}
		}
		return false
	}
	families := []struct {
		prefix   string
		platform Platform
	}{
		{"iPhone", PlatformIPhone},
		{"iPod", PlatformIPhone},
		{"iPad", PlatformIPad},
		{"AppleTV", PlatformAppleTV},
		{"Watch", PlatformWatchOS},
		{"RealityDevice", PlatformVisionOS},
		{"Mac", PlatformMacOS},
	}
	for _, fam := range families {
		supported := false
		for _, d := range devices {
			if strings.HasPrefix(d, fam.prefix) {
				supported = true
				break
			}
		}
		if supported && !containsPlatform(fam.platform) {
			platforms = append(platforms, fam.platform)
		}
	}
	if kind == "mac-software" && !containsPlatform(PlatformMacOS) {
		platforms = append(platforms, PlatformMacOS)
	}
	if len(platforms) == 0 {
		platforms = append(platforms, PlatformUnknown)
	}
	app.Platforms = platforms
	app.HasPlatforms = true
	return app, nil
}

func decodeCatalogResults(resp core.JSON) ([]App, error) {
	if _, err := JSONObjectMap(resp); err != nil {
		return nil, err
	}
	if countVal, ok := jsonGet(resp, "resultCount"); ok && !countVal.IsNull() {
		if _, ok := countVal.AsU64(); !ok {
			return nil, invalidTypeErr(JSONTypeName(countVal), "usize")
		}
	}
	results, ok := jsonGet(resp, "results")
	if !ok || results.IsNull() {
		return nil, nil
	}
	if !results.IsArray() {
		return nil, invalidTypeErr(JSONTypeName(results), "a sequence")
	}
	var apps []App
	for _, item := range jsonArr(results) {
		app, err := CatalogAppFromJSON(item)
		if err != nil {
			return nil, err
		}
		apps = append(apps, app)
	}
	return apps, nil
}

// SelectLookupApp 从 lookup JSON 响应中选择首个符合平台条件的应用。
func SelectLookupApp(resp core.JSON, platform *Platform) (App, error) {
	apps, err := decodeCatalogResults(resp)
	if err != nil {
		return App{}, core.ToError(err).Context("failed to decode JSON response")
	}
	if len(apps) == 0 {
		return App{}, NewAppNotFoundError()
	}
	app := apps[0]
	if platform != nil && *platform == PlatformWatchOS {
		foundWatch := false
		if app.HasPlatforms {
			for _, p := range app.Platforms {
				if p == PlatformWatchOS {
					foundWatch = true
					break
				}
			}
		}
		if !foundWatch {
			return App{}, NewAppNotFoundError()
		}
	}
	return app, nil
}

// CatalogClient 访问公开 iTunes catalog / MDM / iOS catalog 接口。
type CatalogClient struct {
	http *Transport
}

// NewCatalogClient 使用默认无 Cookie Transport 创建 CatalogClient。
func NewCatalogClient() *CatalogClient {
	return &CatalogClient{http: NewTransport()}
}

// NewCatalogClientWithTransport 使用自定义 Transport 创建 CatalogClient。
func NewCatalogClientWithTransport(t *Transport) *CatalogClient {
	return &CatalogClient{http: t}
}

// GetAllowNotFound 发送 GET 请求；404 返回 (nil, nil)，非 200 返回错误。
func (c *CatalogClient) GetAllowNotFound(u *core.URL) (*Response, error) {
	req := NewGetRequest(u)
	req.Timeout = catalogTimeout
	req.HasTimeout = true
	resp, err := c.http.Send(req)
	if err != nil {
		return nil, err
	}
	if resp.Status == 404 {
		return nil, nil
	}
	if resp.Status != 200 {
		return nil, core.Errorf("App Store returned HTTP %d", resp.Status)
	}
	return &resp, nil
}

// Get 发送 GET 请求；404 抛出 AppNotFound。
func (c *CatalogClient) Get(u *core.URL) (Response, error) {
	resp, err := c.GetAllowNotFound(u)
	if err != nil {
		return Response{}, err
	}
	if resp == nil {
		return Response{}, NewAppNotFoundError()
	}
	return *resp, nil
}

// Lookup 查询应用元数据。
func (c *CatalogClient) Lookup(id *int64, bundleID string, country string, platform *Platform) (App, error) {
	if err := ValidateCountry(country); err != nil {
		return App{}, err
	}
	var ids []int64
	if id != nil {
		ids = []int64{*id}
	}
	u, err := LookupURL(ids, bundleID, country, platform)
	if err != nil {
		return App{}, err
	}
	resp, err := c.Get(u)
	if err != nil {
		return App{}, err
	}
	j, err := resp.JSON()
	if err != nil {
		return App{}, err
	}
	return SelectLookupApp(j, platform)
}

// LookupForAccount 在账户区域下查询应用，AppNotFound 时附加区域不可用信息。
func LookupForAccount(client *CatalogClient, id *int64, bundleID string, country string, platform *Platform) (App, error) {
	upper := core.UpperASCII(country)
	if len(upper) != 2 || !isAllAlpha(upper) {
		return App{}, core.NewError("account region must be a two-letter code")
	}
	app, err := client.Lookup(id, bundleID, upper, platform)
	if err != nil {
		ce := core.ToError(err)
		if ce.HasKind(core.ErrorKindAppNotFound) {
			AddAccountRegionUnavailable(ce, upper)
		}
		return App{}, ce
	}
	return app, nil
}

func newVersionLookupNotFoundError(reason, message string) *core.Error {
	e := core.NewError(message)
	e.Set("version_lookup_not_found", reason)
	return e
}

func mdmMissingReason(val core.JSON, appID int64) string {
	if results, ok := jsonGet(val, "results"); ok && results.IsObject() {
		if _, exists := jsonGet(results, strconv.FormatInt(appID, 10)); exists {
			return "platform_offers"
		}
	}
	return "platform_app"
}

func iosCatalogURL(appID int64, country string, platform Platform) (*core.URL, error) {
	u, err := core.ParseURL(fmt.Sprintf("https://apps.apple.com/api/apps/v1/catalog/%s/apps/%d", core.LowerASCII(country), appID))
	if err != nil {
		return nil, err
	}
	var name string
	switch platform {
	case PlatformIPhone:
		name = "iphone"
	case PlatformIPad:
		name = "ipad"
	default:
		return nil, core.NewError("invalid iOS catalog platform")
	}
	u.SetQueryPairs([]core.QueryPair{{Key: "platform", Value: name}})
	return u, nil
}

// MDMVersionID 从 MDM lookup 响应提取最新外部版本 ID。
func MDMVersionID(val core.JSON, appID int64) (string, bool, error) {
	if !val.IsObject() {
		return "", false, nil
	}
	results, ok := jsonGet(val, "results")
	if !ok || !results.IsObject() {
		return "", false, nil
	}
	item, ok := jsonGet(results, strconv.FormatInt(appID, 10))
	if !ok {
		return "", false, nil
	}
	if !item.IsObject() {
		return "", false, nil
	}
	offers, ok := jsonGet(item, "offers")
	if !ok || !offers.IsArray() || len(jsonArr(offers)) == 0 {
		return "", false, nil
	}
	offer := jsonArr(offers)[0]
	if offer.IsObject() {
		if version, ok := jsonGet(offer, "version"); ok && version.IsObject() {
			ext, hasExt := jsonGet(version, "externalId")
			if hasJSONVersionValue(ext, hasExt) {
				if id := jsonVersionValue(ext); id != "" {
					return id, true, nil
				}
			}
		}
	}
	buyParams := ""
	if offer.IsObject() {
		if bp, ok := jsonGet(offer, "buyParams"); ok {
			if s, isStr := bp.AsString(); isStr {
				buyParams = s
			}
		}
	}
	params, err := ParseBuyParams(buyParams)
	if err != nil {
		return "", false, core.Errorf("failed to parse buy params: %s", core.ToError(err).Message())
	}
	id := params["appExtVrsId"]
	if id == "" {
		return "", false, core.NewError("platform version lookup returned no external version id")
	}
	return id, true, nil
}

// IOSCatalogVersionID 从 iOS catalog 响应提取最新外部版本 ID。
func IOSCatalogVersionID(val core.JSON, app App, platform Platform) (string, error) {
	if !val.IsObject() {
		return "", core.NewError("iOS catalog lookup must return exactly one app")
	}
	data, ok := jsonGet(val, "data")
	if !ok || !data.IsArray() || len(jsonArr(data)) != 1 {
		return "", core.NewError("iOS catalog lookup must return exactly one app")
	}
	item := jsonArr(data)[0]
	if !item.IsObject() {
		return "", core.NewError("iOS catalog lookup returned a different app")
	}
	idVal, okID := jsonGet(item, "id")
	typeVal, okType := jsonGet(item, "type")
	idStr, isIDStr := idVal.AsString()
	typeStr, isTypeStr := typeVal.AsString()
	if !okID || !isIDStr || idStr != strconv.FormatInt(app.ID, 10) || !okType || !isTypeStr || typeStr != "apps" {
		return "", core.NewError("iOS catalog lookup returned a different app")
	}
	attrs, ok := jsonGet(item, "attributes")
	if !ok {
		return "", core.NewError("iOS catalog lookup returned no metadata")
	}
	var family string
	switch platform {
	case PlatformIPhone:
		family = "iphone"
	case PlatformIPad:
		family = "ipad"
	default:
		return "", core.NewError("invalid iOS catalog platform")
	}
	hasFamily := false
	if attrs.IsObject() {
		if fams, ok := jsonGet(attrs, "deviceFamilies"); ok && fams.IsArray() {
			for _, entry := range jsonArr(fams) {
				if s, isStr := entry.AsString(); isStr && s == family {
					hasFamily = true
				}
			}
		}
	}
	var (
		ios    core.JSON
		hasIOS bool
	)
	if attrs.IsObject() {
		if pa, ok := jsonGet(attrs, "platformAttributes"); ok && pa.IsObject() {
			ios, hasIOS = jsonGet(pa, "ios")
		}
	}
	if !hasFamily || !hasIOS {
		return "", core.NewError("iOS catalog lookup returned no metadata for the requested platform")
	}
	if app.BundleID != "" {
		bundleStr := ""
		hasBundle := false
		if ios.IsObject() {
			if bVal, ok := jsonGet(ios, "bundleId"); ok {
				bundleStr, hasBundle = bVal.AsString()
			}
		}
		if !hasBundle || bundleStr != app.BundleID {
			return "", core.NewError("iOS catalog lookup returned a different bundle identifier")
		}
	}
	version := ""
	if ios.IsObject() {
		ext, hasExt := jsonGet(ios, "externalVersionId")
		if hasJSONVersionValue(ext, hasExt) {
			version = jsonVersionValue(ext)
		}
	}
	parsed, ok := ParseRustU64(version)
	if !ok || parsed == 0 {
		return "", core.NewError("iOS catalog lookup returned no valid external version id")
	}
	return version, nil
}

// LatestExternalVersionID 查询应用在指定平台上的最新外部版本 ID。
func (c *CatalogClient) LatestExternalVersionID(app App, country string, platform Platform) (string, error) {
	if app.ID <= 0 {
		return "", core.NewError("app ID is required for platform version lookup")
	}
	if err := ValidateCountry(country); err != nil {
		return "", err
	}
	if platform == PlatformVisionOS || platform == PlatformMacOS || platform == PlatformUnknown {
		return "", core.NewError("invalid platform")
	}
	catalogs := []string{"enterprisestore", "iphone", "ipad"}
	if platform == PlatformAppleTV {
		catalogs = []string{"atv9"}
	}
	lastMissing := "platform_app"
	for _, cat := range catalogs {
		u, err := MDMLookupURL(app.ID, country, cat)
		if err != nil {
			return "", err
		}
		resp, err := c.Get(u)
		if err != nil {
			return "", err
		}
		val, err := resp.JSON()
		if err != nil {
			return "", err
		}
		if id, ok, err := MDMVersionID(val, app.ID); err != nil {
			return "", err
		} else if ok {
			return id, nil
		}
		lastMissing = mdmMissingReason(val, app.ID)
	}
	if platform == PlatformIPhone || platform == PlatformIPad {
		u, err := iosCatalogURL(app.ID, country, platform)
		if err != nil {
			return "", err
		}
		resp, err := c.GetAllowNotFound(u)
		if err != nil {
			return "", err
		}
		if resp == nil {
			return "", newVersionLookupNotFoundError("ios_catalog", "iOS catalog lookup returned HTTP 404")
		}
		val, err := resp.JSON()
		if err != nil {
			return "", err
		}
		return IOSCatalogVersionID(val, app, platform)
	}
	msg := "platform version lookup returned no app"
	if lastMissing == "platform_offers" {
		msg = "platform version lookup returned no offers"
	}
	e := core.NewError(msg)
	e.Set("version_lookup_not_found", lastMissing)
	e.Context(fmt.Sprintf("app %d in storefront %s (catalogs: %s)", app.ID, country, strings.Join(catalogs, ", ")))
	return "", e
}

// --- buy_params ---

func isHexChar(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
}

func hasInvalidPctEscape(s string) bool {
	for i := 0; i < len(s); {
		if s[i] == '%' {
			if i+2 >= len(s) || !isHexChar(s[i+1]) || !isHexChar(s[i+2]) {
				return true
			}
			i += 3
		} else {
			i++
		}
	}
	return false
}

// ParseBuyParams 解析 Go url.ParseQuery 风格的 buyParams（同键取首个值）。
func ParseBuyParams(raw string) (map[string]string, error) {
	fields := strings.Split(raw, "&")
	for _, field := range fields {
		if strings.ContainsRune(field, ';') || hasInvalidPctEscape(field) {
			return nil, core.NewError("invalid buy params query")
		}
	}
	values := make(map[string]string)
	for _, field := range fields {
		if field == "" {
			continue
		}
		eq := strings.IndexByte(field, '=')
		var kRaw, vRaw string
		if eq < 0 {
			kRaw = field
		} else {
			kRaw = field[:eq]
			vRaw = field[eq+1:]
		}
		k := core.PercentDecode(kRaw, true)
		v := core.PercentDecode(vRaw, true)
		key := core.UTF8Lossy(k)
		if _, exists := values[key]; !exists {
			values[key] = core.UTF8Lossy(v)
		}
	}
	return values, nil
}
