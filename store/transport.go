package store

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"strconv"
	"strings"
	"sync"
	"time"

	"iosstore/core"
)

const (
	// DefaultAuthenticationTimeout 默认认证请求超时。
	DefaultAuthenticationTimeout = 30 * time.Second
	// MaxStoreResponseBody Store API 响应体默认上限（32 MiB）。
	MaxStoreResponseBody = 32 << 20
)

// Request 表示 Store HTTP 请求。
type Request struct {
	Method      string
	URL         *core.URL
	Headers     core.Headers
	Body        []byte
	HasBody     bool
	NoRedirects bool
	Timeout     time.Duration
	HasTimeout  bool
}

// NewGetRequest 构造一个 GET 请求。
func NewGetRequest(u *core.URL) Request {
	return Request{Method: "GET", URL: u}
}

// Response 表示 Store HTTP 响应。
type Response struct {
	Status           int
	Headers          map[string]string
	SetCookieHeaders []string
	ContentLength    int64
	Body             []byte
}

// Header 按大小写不敏感键名查询响应头。
func (r *Response) Header(key string) (string, bool) {
	if r == nil || r.Headers == nil {
		return "", false
	}
	v, ok := r.Headers[core.LowerASCII(key)]
	return v, ok
}

// EnsureSuccess 在非 2xx 状态码时报错。
func (r *Response) EnsureSuccess() error {
	if r.Status < 200 || r.Status >= 300 {
		return core.Errorf("App Store returned HTTP %d", r.Status)
	}
	return nil
}

// JSON 解析响应体为 JSON。
func (r *Response) JSON() (core.JSON, error) {
	j, err := core.ParseJSON(string(r.Body))
	if err != nil {
		return core.JSON{}, core.ToError(err).Context("failed to decode JSON response")
	}
	return j, nil
}

// UnexpectedAuthentication 构造不含敏感 body 的认证错误。
func (r *Response) UnexpectedAuthentication(reason string) *core.Error {
	ct, _ := r.Header("content-type")
	corr, _ := r.Header("x-apple-jingle-correlation-key")
	return core.Errorf(
		"unexpected response from Apple (HTTP %d): %s (body length=%d, content type=%s, correlation ID=%s)",
		r.Status, reason, len(r.Body), RustDebugStr(ct), RustDebugStr(corr))
}

// DecodeFailure 根据是否认证请求格式化 plist 解码失败错误。
func (r *Response) DecodeFailure(authentication bool, err error) error {
	if authentication {
		return r.UnexpectedAuthentication("malformed authentication plist")
	}
	return core.Errorf("failed to decode property list: %s", core.ToError(err).Full())
}

// Plist 解析响应体为 Apple Plist（支持信封归一化与状态码检查）。
func (r *Response) Plist(authentication bool) (core.Plist, error) {
	if authentication && IsAuthenticationRedirect(r.Status) {
		loc, ok := r.Header("location")
		if !ok || loc == "" {
			return core.Plist{}, r.UnexpectedAuthentication("authentication redirect is missing Location")
		}
	}
	if r.Status >= 300 && r.Status < 400 {
		return core.Plist{}, core.Errorf("redirect response (HTTP %d)", r.Status)
	}
	if r.Status == 429 && !authentication {
		return core.Plist{}, core.Errorf("rate limited by Apple (HTTP 429): %s", BodySnippet(r.Body))
	}
	normalized := NormalizePlistBody(r.Body)
	if !LooksLikePlist(normalized) {
		if authentication {
			if r.Status == 429 {
				return core.Plist{}, r.UnexpectedAuthentication("rate limited by Apple")
			}
			return core.Plist{}, r.UnexpectedAuthentication("empty or non-plist authentication response")
		}
		return core.Plist{}, core.Errorf("unexpected response from Apple (HTTP %d): %s", r.Status, BodySnippet(r.Body))
	}
	p, err := core.ParsePlist(normalized)
	if err != nil {
		return core.Plist{}, r.DecodeFailure(authentication, err)
	}
	return p, nil
}

// PlistAs 解析 Plist 并运行强类型解码函数。
func PlistAs[T any](r *Response, authentication bool, decode func(core.Plist) (T, error)) (T, error) {
	var zero T
	p, err := r.Plist(authentication)
	if err != nil {
		return zero, err
	}
	out, err := decode(p)
	if err != nil {
		return zero, r.DecodeFailure(authentication, err)
	}
	return out, nil
}

// JSONAs 解析 JSON 并运行强类型解码函数。
func JSONAs[T any](r *Response, decode func(core.JSON) (T, error)) (T, error) {
	var zero T
	j, err := r.JSON()
	if err != nil {
		return zero, err
	}
	out, err := decode(j)
	if err != nil {
		return zero, core.ToError(err).Context("failed to decode JSON response")
	}
	return out, nil
}

// Sender 抽象 Store HTTP 发送函数（便于单测注入 mock）。
type Sender func(Request) (Response, error)

// --- Body 归一化 ---

func isASCIIWS(b byte) bool {
	return b == ' ' || b == '\t' || b == '\n' || b == '\r' || b == '\f'
}

func trimASCIIBytes(data []byte) []byte {
	start, end := 0, len(data)
	for start < end && isASCIIWS(data[start]) {
		start++
	}
	for end > start && isASCIIWS(data[end-1]) {
		end--
	}
	return data[start:end]
}

func findCI(text, needle string, from int) int {
	if len(needle) > len(text) {
		return -1
	}
	for i := from; i+len(needle) <= len(text); i++ {
		match := true
		for j := 0; j < len(needle); j++ {
			a, b := text[i+j], needle[j]
			if a >= 'A' && a <= 'Z' {
				a = a - 'A' + 'a'
			}
			if a != b {
				match = false
				break
			}
		}
		if match {
			return i
		}
	}
	return -1
}

func rfindCI(text, needle string) int {
	if len(needle) > len(text) {
		return -1
	}
	for i := len(text) - len(needle); i >= 0; i-- {
		if findCI(text[i:i+len(needle)], needle, 0) == 0 {
			return i
		}
	}
	return -1
}

func wordByteAt(text string, pos int) bool {
	if pos >= len(text) {
		return false
	}
	b := text[pos]
	if (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_' {
		return true
	}
	if b >= 0x80 {
		return !strings.HasPrefix(text[pos:], "\xef\xbf\xbd")
	}
	return false
}

func findOpenTag(text, name string) (start, after int, ok bool) {
	open := "<" + name
	for from := 0; ; {
		s := findCI(text, open, from)
		if s < 0 {
			return 0, 0, false
		}
		if wordByteAt(text, s+len(open)) {
			from = s + 1
			continue
		}
		closeIdx := strings.IndexByte(text[s+len(open):], '>')
		if closeIdx < 0 {
			return 0, 0, false
		}
		return s, s + len(open) + closeIdx + 1, true
	}
}

// NormalizePlistBody 剥离 <Document> 信封或补全 <plist> 外壳。
func NormalizePlistBody(body []byte) []byte {
	trimmed := trimASCIIBytes(body)
	if len(trimmed) >= 6 && bytes.Equal(trimmed[:6], []byte("bplist")) {
		out := make([]byte, len(trimmed))
		copy(out, trimmed)
		return out
	}
	text := core.UTF8Lossy(string(trimmed))
	doc := text
	if _, after, ok := findOpenTag(text, "document"); ok {
		if closeIdx := findCI(text, "</document>", after); closeIdx >= 0 {
			doc = text[after:closeIdx]
		}
	}
	doc = TrimUnicode(doc)
	if start, after, ok := findOpenTag(doc, "plist"); ok {
		if closeIdx := findCI(doc, "</plist>", after); closeIdx >= 0 {
			return []byte(doc[start : closeIdx+len("</plist>")])
		}
	}
	if start, after, ok := findOpenTag(doc, "dict"); ok {
		if closeIdx := rfindCI(doc, "</dict>"); closeIdx >= after {
			return []byte(`<plist version="1.0">` + doc[start:closeIdx+len("</dict>")] + `</plist>`)
		}
	}
	if strings.Contains(doc, "<key>") {
		return []byte(`<plist version="1.0"><dict>` + doc + `</dict></plist>`)
	}
	out := make([]byte, len(trimmed))
	copy(out, trimmed)
	return out
}

// LooksLikePlist 粗略判断字节流是否像 XML 或二进制 plist。
func LooksLikePlist(body []byte) bool {
	if len(body) >= 6 && bytes.Equal(body[:6], []byte("bplist")) {
		return true
	}
	lower := core.LowerASCII(core.UTF8Lossy(string(body)))
	for _, marker := range []string{"<?xml", "<plist", "<dict", "<key"} {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}

// BodySnippet 去除 HTML/XML 标签并截断至 200 个字符用于错误提示。
func BodySnippet(body []byte) string {
	decoded := core.UTF8Lossy(string(body))
	var b strings.Builder
	for pos := 0; pos < len(decoded); {
		if decoded[pos] == '<' {
			closeIdx := strings.IndexByte(decoded[pos:], '>')
			if closeIdx >= 0 {
				b.WriteByte(' ')
				pos += closeIdx + 1
				continue
			}
			b.WriteString(decoded[pos:])
			break
		}
		b.WriteByte(decoded[pos])
		pos++
	}
	compact := CollapseWhitespace(b.String())
	chars := 0
	cut := len(compact)
	for pos := 0; pos < len(compact); pos++ {
		if (compact[pos] & 0xc0) == 0x80 {
			continue
		}
		if chars == 200 {
			cut = pos
			break
		}
		chars++
	}
	if cut < len(compact) {
		return compact[:cut] + "\u2026"
	}
	return compact
}

// IsAuthenticationRedirect 判断状态码是否为认证跳转状态。
func IsAuthenticationRedirect(status int) bool {
	return status == 301 || status == 302 || status == 307 || status == 308
}

// AllowedStoreAPIRedirect 校验 Store API 重定向目标是否安全。
func AllowedStoreAPIRedirect(u *core.URL) bool {
	if u.Scheme() != "https" || u.Username() != "" || urlHasPassword(u) || urlHasFragment(u) {
		return false
	}
	if u.Host() == "" {
		return false
	}
	host := core.LowerASCII(u.Host())
	return host == "apple.com" || strings.HasSuffix(host, ".apple.com") ||
		strings.HasSuffix(host, ".mzstatic.com") || strings.HasSuffix(host, ".cdn-apple.com")
}

// EncodeStorePlist 将 JSON 参数递归按键排序并序列化为 XML plist。
func EncodeStorePlist(parameters core.JSON) ([]byte, error) {
	canonical := parameters.Clone()
	canonical.SortAllObjects()
	p := plistFromJSON(canonical); var err error
	if err != nil {
		return nil, core.ToError(err).Context("encode Store request plist")
	}
	data, err := p.ToXML()
	if err != nil {
		return nil, core.ToError(err).Context("encode Store request plist")
	}
	return data, nil
}

// VerboseHTTPLine 输出脱敏的调试日志行（仅含 method/scheme/host/status/耗时）。
func VerboseHTTPLine(method string, u *core.URL, status string, elapsedMS int64) string {
	host := u.Host()
	if host == "" {
		host = "unknown"
	}
	return fmt.Sprintf("http %s %s://%s status=%s elapsed_ms=%d", method, u.Scheme(), host, status, elapsedMS)
}

// --- Cookie Jar 注册表 ---

type cookieJar struct {
	mu      sync.Mutex
	cookies *SavedCookies
}

var (
	jarRegistryMu sync.Mutex
	jarRegistry   = make(map[string]*cookieJar)
)

func sharedCookies(stateDir string) *cookieJar {
	key, err := core.PathCanonicalize(stateDir)
	if err != nil {
		key = stateDir
	}
	jarRegistryMu.Lock()
	defer jarRegistryMu.Unlock()
	if existing, ok := jarRegistry[key]; ok {
		return existing
	}
	jar := &cookieJar{cookies: OpenSavedCookies(stateDir)}
	jarRegistry[key] = jar
	return jar
}

func headerToStr(value string) bool {
	for i := 0; i < len(value); i++ {
		b := value[i]
		if !((b >= 0x20 && b < 0x7f) || b == '\t') {
			return false
		}
	}
	return true
}

func wantsIdentity(headers core.Headers) bool {
	if headers.Contains("Range") {
		return true
	}
	if enc, ok := headers.Get("Accept-Encoding"); ok && core.IEquals(enc, "identity") {
		return true
	}
	return false
}

func makeHTTPRequest(method string, u *core.URL, headers core.Headers, body []byte, hasBody, follow bool, timeout time.Duration, hasTimeout bool) core.HTTPRequest {
	req := core.HTTPRequest{
		Method:          method,
		URL:             u.String(),
		Headers:         cloneHeaders(headers),
		FollowRedirects: follow,
		Decompress:      !wantsIdentity(headers),
	}
	if hasBody {
		req.Body = body
		req.HasBody = true
	}
	if hasTimeout {
		req.Timeout = timeout
	}
	return req
}

func stripCrossOrigin(headers *core.Headers, from, to *core.URL) {
	if from.Origin() != to.Origin() {
		for _, name := range []string{"Authorization", "Proxy-Authorization", "Cookie", "Host"} {
			headers.Remove(name)
		}
	}
	if from.Host() != to.Host() {
		for _, name := range []string{"x-token", "x-dsid", "icloud-dsid"} {
			headers.Remove(name)
		}
	}
}

func isFollowedRedirect(status int) bool {
	return status == 301 || status == 302 || status == 303 || status == 307 || status == 308
}

func locationOf(headers core.Headers) (string, bool) {
	loc, ok := headers.Get("Location")
	if !ok || !headerToStr(loc) {
		return "", false
	}
	return loc, true
}

type transportPolicy int

const (
	policyUnbounded transportPolicy = iota
	policySap
	policyStore
)

// Transport 封装 Store HTTP 传输层（Cookie Jar、手动重定向、响应体上限）。
type Transport struct {
	jar *cookieJar
}

// NewTransport 创建不带 Cookie Jar 的 Transport。
func NewTransport() *Transport {
	return &Transport{}
}

// NewTransportWithCookies 创建共享进程级 Cookie Jar 的 Transport。
func NewTransportWithCookies(stateDir string) *Transport {
	return &Transport{jar: sharedCookies(stateDir)}
}

// SharesJarWith 判断两个 Transport 是否共享同一个 Cookie Jar。
func (t *Transport) SharesJarWith(other *Transport) bool {
	return t != nil && other != nil && t.jar != nil && t.jar == other.jar
}

// CookieHeader 返回指定 URL 当前的 Cookie 请求头。
func (t *Transport) CookieHeader(u *core.URL) (string, bool) {
	if t == nil || t.jar == nil {
		return "", false
	}
	t.jar.mu.Lock()
	defer t.jar.mu.Unlock()
	return t.jar.cookies.HeaderFor(u, core.Now())
}

// Send 发送无大小限制的请求。
func (t *Transport) Send(req Request) (Response, error) {
	return t.sendWithPolicy(req, policyUnbounded, -1)
}

// SendStore 发送 Store API 请求（32 MiB 上限，仅允许 Apple 域重定向）。
func (t *Transport) SendStore(req Request) (Response, error) {
	return t.sendWithPolicy(req, policyStore, MaxStoreResponseBody)
}

// SendStoreWithLimit 发送带自定义上限的 Store API 请求。
func (t *Transport) SendStoreWithLimit(req Request, limit int64) (Response, error) {
	return t.sendWithPolicy(req, policyStore, limit)
}

// SendBounded 发送仅在 HTTP 200 时读取响应体的受限请求（如 SAP setup）。
func (t *Transport) SendBounded(req Request, maxBody int64) (Response, error) {
	return t.sendWithPolicy(req, policySap, maxBody)
}

func responseFromHTTP(stream *core.HTTPStreamResponse, policy transportPolicy, limit int64) (Response, error) {
	out := Response{
		Status:        stream.Status,
		Headers:       make(map[string]string),
		ContentLength: stream.ContentLength,
	}
	for _, item := range stream.Headers.Items() {
		key := core.LowerASCII(item.Name)
		if key == "set-cookie" && headerToStr(item.Value) {
			out.SetCookieHeaders = append(out.SetCookieHeaders, item.Value)
		}
		text := ""
		if headerToStr(item.Value) {
			text = item.Value
		}
		if prev, exists := out.Headers[key]; exists {
			out.Headers[key] = prev + ", " + text
		} else {
			out.Headers[key] = text
		}
	}
	if policy == policySap && out.Status != 200 {
		return out, nil
	}
	if policy == policyUnbounded {
		body, err := io.ReadAll(stream)
		if err != nil {
			return out, core.ToError(err).Context("failed to read response body")
		}
		out.Body = body
		return out, nil
	}
	body, err := io.ReadAll(io.LimitReader(stream, limit+1))
	if err != nil {
		return out, core.ToError(err).Context("failed to read response body")
	}
	if int64(len(body)) > limit {
		if policy == policyStore {
			return out, core.NewError("Store API response exceeds size limit")
		}
		return out, core.Errorf("Apple response exceeds %d bytes", limit)
	}
	out.Body = body
	return out, nil
}

func (t *Transport) saveCookies(u *core.URL, headers core.Headers, contextMsg string) error {
	t.jar.mu.Lock()
	defer t.jar.mu.Unlock()
	now := core.Now()
	for _, val := range headers.GetAll("Set-Cookie") {
		if headerToStr(val) {
			t.jar.cookies.SetCookie(u, val, now)
		}
	}
	if err := t.jar.cookies.SaveIfDirty(now); err != nil {
		return core.ToError(err).Context(contextMsg)
	}
	return nil
}

func (t *Transport) sendWithPolicy(req Request, policy transportPolicy, limit int64) (Response, error) {
	started := core.MonotonicMillis()
	statusStr := "error"
	var (
		resp Response
		err  error
	)
	if t.jar != nil {
		resp, err = t.sendWithCookies(req, policy, limit)
	} else {
		stream, openErr := core.HTTPOpen(context.Background(),
			makeHTTPRequest(req.Method, req.URL, req.Headers, req.Body, req.HasBody, !req.NoRedirects, req.Timeout, req.HasTimeout))
		if openErr != nil {
			err = core.ToError(openErr).Context("request failed")
		} else {
			defer stream.Close()
			resp, err = responseFromHTTP(stream, policy, limit)
		}
	}
	if err == nil {
		statusStr = strconv.Itoa(resp.Status)
	}
	if core.DebugEnabled() {
		core.LogDebugf("%s", VerboseHTTPLine(req.Method, req.URL, statusStr, core.MonotonicMillis()-started))
	}
	return resp, err
}

func (t *Transport) sendWithCookies(req Request, policy transportPolicy, limit int64) (Response, error) {
	method := req.Method
	if method == "" {
		method = "GET"
	}
	u := req.URL
	headers := cloneHeaders(req.Headers)
	body := req.Body
	hasBody := req.HasBody
	redirectLimit := 10
	if policy == policyStore {
		redirectLimit = 4
	}
	for redirects := 0; redirects <= redirectLimit; redirects++ {
		sendHeaders := cloneHeaders(headers)
		if !sendHeaders.Contains("Cookie") {
			t.jar.mu.Lock()
			cookie, ok := t.jar.cookies.HeaderFor(u, core.Now())
			t.jar.mu.Unlock()
			if ok {
				if !ValidHeaderValue(cookie) {
					return Response{}, core.NewError("invalid saved cookie header")
				}
				sendHeaders.Set("Cookie", cookie)
			}
		}
		stream, err := core.HTTPOpen(context.Background(),
			makeHTTPRequest(method, u, sendHeaders, body, hasBody, false, req.Timeout, req.HasTimeout))
		if err != nil {
			return Response{}, core.ToError(err).Context("request failed")
		}
		saveErr := t.saveCookies(u, stream.Headers, "failed to save cookies")
		if saveErr != nil {
			_ = stream.Close()
			return Response{}, saveErr
		}
		status := stream.Status
		loc, hasLoc := locationOf(stream.Headers)
		if !hasLoc || req.NoRedirects || !isFollowedRedirect(status) {
			resp, readErr := responseFromHTTP(stream, policy, limit)
			_ = stream.Close()
			return resp, readErr
		}
		_ = stream.Close()
		if redirects == redirectLimit {
			return Response{}, core.NewError("too many HTTP redirects")
		}
		next, err := u.Join(loc)
		if err != nil {
			return Response{}, core.ToError(err).Context("invalid redirect Location")
		}
		if next.Scheme() != "http" && next.Scheme() != "https" {
			return Response{}, core.NewError("unsupported redirect scheme")
		}
		if policy == policyStore && !AllowedStoreAPIRedirect(next) {
			return Response{}, core.NewError("invalid Store redirect destination")
		}
		stripCrossOrigin(&headers, u, next)
		if status == 303 || ((status == 301 || status == 302) && method == "POST") {
			method = "GET"
			body = nil
			hasBody = false
			headers.Remove("Content-Type")
			headers.Remove("Content-Length")
		}
		u = next
	}
	return Response{}, core.NewError("too many HTTP redirects")
}

// StreamGet 执行带手动重定向和共享 Cookie Jar 的流式 GET 请求。
func (t *Transport) StreamGet(ctx context.Context, u *core.URL, headers core.Headers, timeout time.Duration, hasTimeout bool, cancellable bool) (*core.HTTPStreamResponse, error) {
	if u.Scheme() != "http" && u.Scheme() != "https" {
		return nil, core.NewError("unsupported transfer URL scheme")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	hdr := cloneHeaders(headers)
	for redirects := 0; redirects <= 10; redirects++ {
		if cancellable {
			if err := core.CheckOp(ctx); err != nil {
				return nil, err
			}
		}
		sendHeaders := cloneHeaders(hdr)
		if !sendHeaders.Contains("Cookie") && t.jar != nil {
			t.jar.mu.Lock()
			cookie, ok := t.jar.cookies.HeaderFor(u, core.Now())
			t.jar.mu.Unlock()
			if ok {
				if !ValidHeaderValue(cookie) {
					return nil, core.NewError("invalid saved cookie header")
				}
				sendHeaders.Set("Cookie", cookie)
			}
		}
		req := makeHTTPRequest("GET", u, sendHeaders, nil, false, false, timeout, hasTimeout)
		if cancellable {
			req.ConnectTimeout = 15 * time.Second
			req.ReadTimeout = 30 * time.Second
		}
		stream, err := core.HTTPOpen(ctx, req)
		if err != nil {
			return nil, core.ToError(err).Context("Store transfer request failed")
		}
		if t.jar != nil {
			if saveErr := t.saveCookies(u, stream.Headers, "failed to save transfer cookies"); saveErr != nil {
				_ = stream.Close()
				return nil, saveErr
			}
		}
		if stream.Status < 300 || stream.Status >= 400 {
			return stream, nil
		}
		loc, hasLoc := locationOf(stream.Headers)
		if !hasLoc || !isFollowedRedirect(stream.Status) {
			return stream, nil
		}
		_ = stream.Close()
		if redirects == 10 {
			return nil, core.NewError("too many Store transfer redirects")
		}
		next, err := u.Join(loc)
		if err != nil {
			return nil, core.ToError(err).Context("invalid Store transfer redirect")
		}
		if next.Scheme() != "http" && next.Scheme() != "https" {
			return nil, core.NewError("unsupported Store transfer redirect scheme")
		}
		stripCrossOrigin(&hdr, u, next)
		u = next
	}
	return nil, core.NewError("too many Store transfer redirects")
}
