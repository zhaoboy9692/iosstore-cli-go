package core

import (
	"fmt"
	"net"
	"strconv"
	"strings"
)

// QueryPair 表示一个有序的查询参数键值对。
type QueryPair struct {
	Key   string
	Value string
}

// URL 提供符合 WHATWG 规范的绝对 URL 解析、规范化与引用解析。
type URL struct {
	scheme   string
	username string
	password string
	hasPass  bool
	host     string
	port     uint16
	hasPort  bool
	path     string
	query    string
	hasQuery bool
	fragment string
	hasFrag  bool
}

func isSpecialScheme(scheme string) bool {
	switch scheme {
	case "http", "https", "ws", "wss", "ftp", "file":
		return true
	default:
		return false
	}
}

func defaultPortForScheme(scheme string) (uint16, bool) {
	switch scheme {
	case "http", "ws":
		return 80, true
	case "https", "wss":
		return 443, true
	case "ftp":
		return 21, true
	default:
		return 0, false
	}
}

func invalidURL(msg string) error {
	return NewError("invalid URL: " + msg)
}

func isASCIIAlpha(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

func isASCIIDigit(c byte) bool {
	return c >= '0' && c <= '9'
}

func isSchemeChar(c byte) bool {
	return isASCIIAlpha(c) || isASCIIDigit(c) || c == '+' || c == '-' || c == '.'
}

func trimC0AndSpace(s string) string {
	start := 0
	end := len(s)
	for start < end && s[start] <= 0x20 {
		start++
	}
	for end > start && s[end-1] <= 0x20 {
		end--
	}
	return s[start:end]
}

func stripTabAndNewline(s string) string {
	if !strings.ContainsAny(s, "\t\r\n") {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c != '\t' && c != '\r' && c != '\n' {
			b.WriteByte(c)
		}
	}
	return b.String()
}

func parseSchemePrefix(input string) (scheme string, rest string, ok bool) {
	if len(input) == 0 || !isASCIIAlpha(input[0]) {
		return "", input, false
	}
	for i := 1; i < len(input); i++ {
		c := input[i]
		if c == ':' {
			return LowerASCII(input[:i]), input[i+1:], true
		}
		if !isSchemeChar(c) {
			return "", input, false
		}
	}
	return "", input, false
}

func pctEncodeByte(out *strings.Builder, b byte) {
	const hexChars = "0123456789ABCDEF"
	out.WriteByte('%')
	out.WriteByte(hexChars[b>>4])
	out.WriteByte(hexChars[b&0xf])
}

func isUnreserved(c byte) bool {
	return isASCIIAlpha(c) || isASCIIDigit(c) || c == '-' || c == '.' || c == '_' || c == '~'
}

// PercentEncode 对除 unreserved 字符 (A-Z a-z 0-9 - . _ ~) 外的所有字节进行百分号编码。
func PercentEncode(text string) string {
	var out strings.Builder
	out.Grow(len(text))
	for i := 0; i < len(text); i++ {
		c := text[i]
		if isUnreserved(c) {
			out.WriteByte(c)
		} else {
			pctEncodeByte(&out, c)
		}
	}
	return out.String()
}

// PercentDecode 解码 %XX 序列（plusAsSpace 为 true 时 '+' 转为空格）。
func PercentDecode(text string, plusAsSpace bool) string {
	var out []byte
	out = make([]byte, 0, len(text))
	for i := 0; i < len(text); i++ {
		c := text[i]
		if plusAsSpace && c == '+' {
			out = append(out, ' ')
			continue
		}
		if c == '%' && i+2 < len(text) {
			hi := hexValue(text[i+1])
			lo := hexValue(text[i+2])
			if hi >= 0 && lo >= 0 {
				out = append(out, byte(hi<<4|lo))
				i += 2
				continue
			}
		}
		out = append(out, c)
	}
	return string(out)
}

func encodePercentSet(text string, shouldEncode func(byte) bool) string {
	var out strings.Builder
	out.Grow(len(text))
	for i := 0; i < len(text); i++ {
		c := text[i]
		if shouldEncode(c) {
			pctEncodeByte(&out, c)
		} else {
			out.WriteByte(c)
		}
	}
	return out.String()
}

func isC0OrGt7E(c byte) bool {
	return c <= 0x1F || c >= 0x7F
}

func encodeUserinfo(s string) string {
	return encodePercentSet(s, func(c byte) bool {
		if isC0OrGt7E(c) {
			return true
		}
		switch c {
		case ' ', '"', '<', '>', '`', '#', '?', '{', '}', '/', ':', ';', '=', '@', '[', '\\', ']', '^', '|', '%':
			return true
		}
		return false
	})
}

func encodePathSegment(s string) string {
	return encodePercentSet(s, func(c byte) bool {
		if isC0OrGt7E(c) {
			return true
		}
		switch c {
		case ' ', '"', '<', '>', '`', '#', '?', '{', '}':
			return true
		}
		return false
	})
}

func encodeQuery(s string, special bool) string {
	return encodePercentSet(s, func(c byte) bool {
		if c <= 0x1F || c >= 0x7F {
			return true
		}
		switch c {
		case ' ', '"', '#', '<', '>':
			return true
		case '\'':
			return special
		}
		return false
	})
}

func encodeFragment(s string) string {
	return encodePercentSet(s, func(c byte) bool {
		if isC0OrGt7E(c) {
			return true
		}
		switch c {
		case ' ', '"', '<', '>', '`':
			return true
		}
		return false
	})
}

// FormURLEncode 按 application/x-www-form-urlencoded 序列化键值对（空格 -> '+'）。
func FormURLEncode(pairs []QueryPair) string {
	encodeField := func(out *strings.Builder, s string) {
		for i := 0; i < len(s); i++ {
			c := s[i]
			switch {
			case c == ' ':
				out.WriteByte('+')
			case isASCIIAlpha(c) || isASCIIDigit(c) || c == '*' || c == '-' || c == '.' || c == '_':
				out.WriteByte(c)
			default:
				pctEncodeByte(out, c)
			}
		}
	}
	var out strings.Builder
	for i, p := range pairs {
		if i > 0 {
			out.WriteByte('&')
		}
		encodeField(&out, p.Key)
		out.WriteByte('=')
		encodeField(&out, p.Value)
	}
	return out.String()
}

// utf8LossyPerByte 将每个无法构成合法 UTF-8 序列的字节单独替换为 U+FFFD（对齐 Rust url::form_urlencoded）。
func utf8LossyPerByte(data string) string {
	var out strings.Builder
	out.Grow(len(data))
	for i := 0; i < len(data); {
		n := utf8SequenceLen(data, i)
		if n > 0 {
			out.WriteString(data[i : i+n])
			i += n
		} else {
			out.WriteString("\xEF\xBF\xBD")
			i++
		}
	}
	return out.String()
}

// FormURLDecode 按 application/x-www-form-urlencoded 解析查询字符串。
func FormURLDecode(input string) []QueryPair {
	if input == "" {
		return nil
	}
	var pairs []QueryPair
	for _, part := range strings.Split(input, "&") {
		if part == "" {
			continue
		}
		k, v, _ := strings.Cut(part, "=")
		pairs = append(pairs, QueryPair{
			Key:   utf8LossyPerByte(PercentDecode(k, true)),
			Value: utf8LossyPerByte(PercentDecode(v, true)),
		})
	}
	return pairs
}

func normalizeHost(raw string, special bool) (string, error) {
	if raw == "" {
		if special {
			return "", invalidURL("empty host")
		}
		return "", nil
	}
	if strings.HasPrefix(raw, "[") {
		if !strings.HasSuffix(raw, "]") {
			return "", invalidURL("invalid IPv6 address")
		}
		inner := raw[1 : len(raw)-1]
		ip := net.ParseIP(inner)
		if ip == nil || ip.To4() != nil {
			return "", invalidURL("invalid IPv6 address")
		}
		return "[" + strings.ToLower(ip.String()) + "]", nil
	}
	if !special {
		for i := 0; i < len(raw); i++ {
			c := raw[i]
			switch c {
			case 0, '\t', '\n', '\r', ' ', '#', '/', ':', '<', '>', '?', '@', '[', '\\', ']', '^', '|':
				return "", invalidURL("invalid domain character")
			}
		}
		return raw, nil
	}
	decoded := PercentDecode(raw, false)
	for i := 0; i < len(decoded); i++ {
		if decoded[i] >= 0x80 {
			return "", invalidURL("invalid international domain name")
		}
	}
	for i := 0; i < len(decoded); i++ {
		c := decoded[i]
		switch c {
		case 0, '\t', '\n', '\r', ' ', '#', '%', '/', ':', '<', '>', '?', '@', '[', '\\', ']', '^', '|':
			return "", invalidURL("invalid domain character")
		}
	}
	host := LowerASCII(decoded)
	if ip := net.ParseIP(host); ip != nil && ip.To4() != nil {
		return ip.To4().String(), nil
	}
	return host, nil
}

func splitAuthority(raw string, scheme string) (user, pass string, hasPass bool, host string, port uint16, hasPort bool, err error) {
	special := isSpecialScheme(scheme)
	userinfo := ""
	hostport := raw
	if at := strings.LastIndexByte(raw, '@'); at >= 0 {
		userinfo = raw[:at]
		hostport = raw[at+1:]
	}
	if userinfo != "" {
		if colon := strings.IndexByte(userinfo, ':'); colon >= 0 {
			user = encodeUserinfo(userinfo[:colon])
			pass = encodeUserinfo(userinfo[colon+1:])
			hasPass = true
		} else {
			user = encodeUserinfo(userinfo)
		}
	}
	if scheme == "file" {
		if hostport != "" && !IEquals(hostport, "localhost") {
			host, err = normalizeHost(hostport, true)
		}
		return
	}
	var hostPart, portPart string
	if strings.HasPrefix(hostport, "[") {
		end := strings.IndexByte(hostport, ']')
		if end < 0 {
			return "", "", false, "", 0, false, invalidURL("invalid IPv6 address")
		}
		hostPart = hostport[:end+1]
		rest := hostport[end+1:]
		if rest != "" {
			if rest[0] != ':' {
				return "", "", false, "", 0, false, invalidURL("invalid port number")
			}
			portPart = rest[1:]
		}
	} else if colon := strings.LastIndexByte(hostport, ':'); colon >= 0 {
		hostPart = hostport[:colon]
		portPart = hostport[colon+1:]
	} else {
		hostPart = hostport
	}

	host, err = normalizeHost(hostPart, special)
	if err != nil {
		return "", "", false, "", 0, false, err
	}
	if portPart != "" {
		if !AllDigits(portPart) {
			return "", "", false, "", 0, false, invalidURL("invalid port number")
		}
		p, perr := strconv.ParseUint(portPart, 10, 16)
		if perr != nil {
			return "", "", false, "", 0, false, invalidURL("invalid port number")
		}
		port = uint16(p)
		hasPort = true
		if def, ok := defaultPortForScheme(scheme); ok && port == def {
			port = 0
			hasPort = false
		}
	}
	return
}

func isSingleDot(seg string) bool {
	return seg == "." || IEquals(seg, "%2e")
}

func isDoubleDot(seg string) bool {
	return seg == ".." || IEquals(seg, ".%2e") || IEquals(seg, "%2e.") || IEquals(seg, "%2e%2e")
}

func normalizePath(path string, special bool) string {
	if special {
		path = strings.ReplaceAll(path, "\\", "/")
	}
	if path == "" {
		if special {
			return "/"
		}
		return ""
	}
	var out []string
	i := 0
	for i < len(path) {
		if path[i] == '/' {
			i++
			continue
		}
		j := i
		for j < len(path) && path[j] != '/' {
			j++
		}
		seg := path[i:j]
		i = j
		if isDoubleDot(seg) {
			if len(out) > 0 {
				out = out[:len(out)-1]
			}
		} else if isSingleDot(seg) {
			// skip
		} else {
			out = append(out, encodePathSegment(seg))
		}
	}
	res := "/" + strings.Join(out, "/")
	if strings.HasSuffix(path, "/") && !strings.HasSuffix(res, "/") {
		res += "/"
	}
	// 处理 "/." "/.." 结尾情况
	if strings.HasSuffix(path, "/.") || strings.HasSuffix(path, "/..") ||
		path == "." || path == ".." {
		if !strings.HasSuffix(res, "/") {
			res += "/"
		}
	}
	return res
}

// ParseURL 解析并规范化绝对 URL。
func ParseURL(text string) (*URL, error) {
	cleaned := stripTabAndNewline(trimC0AndSpace(text))
	scheme, rest, ok := parseSchemePrefix(cleaned)
	if !ok {
		return nil, invalidURL("relative URL without a base")
	}
	special := isSpecialScheme(scheme)
	if special && scheme != "file" {
		rest = strings.ReplaceAll(rest, "\\", "/")
	}

	var frag string
	var hasFrag bool
	if hash := strings.IndexByte(rest, '#'); hash >= 0 {
		frag = encodeFragment(rest[hash+1:])
		hasFrag = true
		rest = rest[:hash]
	}

	var query string
	var hasQuery bool
	if q := strings.IndexByte(rest, '?'); q >= 0 {
		query = encodeQuery(rest[q+1:], special)
		hasQuery = true
		rest = rest[:q]
	}

	u := &URL{
		scheme:   scheme,
		query:    query,
		hasQuery: hasQuery,
		fragment: frag,
		hasFrag:  hasFrag,
	}

	if strings.HasPrefix(rest, "//") {
		rest = rest[2:]
		authEnd := strings.IndexByte(rest, '/')
		if authEnd < 0 {
			authEnd = len(rest)
		}
		auth := rest[:authEnd]
		rest = rest[authEnd:]
		user, pass, hasPass, host, port, hasPort, err := splitAuthority(auth, scheme)
		if err != nil {
			return nil, err
		}
		u.username = user
		u.password = pass
		u.hasPass = hasPass
		u.host = host
		u.port = port
		u.hasPort = hasPort
		u.path = normalizePath(rest, special)
	} else if special {
		// 特殊协议容忍缺失 "//"（如 http:example.com）
		trimmed := strings.TrimLeft(rest, "/")
		if scheme == "file" {
			u.path = normalizePath("/"+trimmed, true)
		} else {
			authEnd := strings.IndexByte(trimmed, '/')
			if authEnd < 0 {
				authEnd = len(trimmed)
			}
			auth := trimmed[:authEnd]
			rest = trimmed[authEnd:]
			user, pass, hasPass, host, port, hasPort, err := splitAuthority(auth, scheme)
			if err != nil {
				return nil, err
			}
			u.username = user
			u.password = pass
			u.hasPass = hasPass
			u.host = host
			u.port = port
			u.hasPort = hasPort
			u.path = normalizePath(rest, true)
		}
	} else {
		// 非特殊协议且无 "//"（如 mailto:, data:, urn:）
		u.path = encodePercentSet(rest, func(c byte) bool {
			return c <= 0x1F || c >= 0x7F
		})
	}
	return u, nil
}

func TryParseURL(text string) (*URL, bool) {
	u, err := ParseURL(text)
	if err != nil {
		return nil, false
	}
	return u, true
}

func (u *URL) Scheme() string   { return u.scheme }
func (u *URL) Username() string { return u.username }
func (u *URL) Password() (string, bool) {
	return u.password, u.hasPass
}
func (u *URL) Host() string { return u.host }
func (u *URL) Port() (uint16, bool) {
	return u.port, u.hasPort
}
func (u *URL) PortOrDefault() uint16 {
	if u.hasPort {
		return u.port
	}
	if def, ok := defaultPortForScheme(u.scheme); ok {
		return def
	}
	return 0
}
func (u *URL) Path() string { return u.path }
func (u *URL) Query() (string, bool) {
	return u.query, u.hasQuery
}
func (u *URL) Fragment() (string, bool) {
	return u.fragment, u.hasFrag
}

func (u *URL) SetPath(p string) {
	if p == "" {
		if isSpecialScheme(u.scheme) {
			u.path = "/"
		} else {
			u.path = ""
		}
		return
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	u.path = normalizePath(p, isSpecialScheme(u.scheme))
}

func (u *URL) SetQuery(q *string) {
	if q == nil {
		u.query = ""
		u.hasQuery = false
		return
	}
	u.query = encodeQuery(*q, isSpecialScheme(u.scheme))
	u.hasQuery = true
}

func (u *URL) SetFragment(f *string) {
	if f == nil {
		u.fragment = ""
		u.hasFrag = false
		return
	}
	u.fragment = encodeFragment(*f)
	u.hasFrag = true
}

func (u *URL) QueryPairs() []QueryPair {
	if !u.hasQuery {
		return nil
	}
	return FormURLDecode(u.query)
}

func (u *URL) SetQueryPairs(pairs []QueryPair) {
	if len(pairs) == 0 {
		u.query = ""
		u.hasQuery = false
		return
	}
	u.query = FormURLEncode(pairs)
	u.hasQuery = true
}

func (u *URL) AppendQueryPair(key, value string) {
	enc := FormURLEncode([]QueryPair{{Key: key, Value: value}})
	if !u.hasQuery || u.query == "" {
		u.query = enc
		u.hasQuery = true
		return
	}
	u.query += "&" + enc
}

// Join 按 RFC 3986 解析相对引用。
func (u *URL) Join(reference string) (*URL, error) {
	ref := stripTabAndNewline(trimC0AndSpace(reference))
	if scheme, _, ok := parseSchemePrefix(ref); ok {
		if scheme != u.scheme || !isSpecialScheme(scheme) {
			return ParseURL(ref)
		}
		// 同协议绝对 URL 直接解析
		return ParseURL(ref)
	}
	res := *u
	special := isSpecialScheme(u.scheme)
	if special {
		ref = strings.ReplaceAll(ref, "\\", "/")
	}
	if ref == "" {
		return &res, nil
	}
	if strings.HasPrefix(ref, "//") {
		return ParseURL(u.scheme + ":" + ref)
	}
	if strings.HasPrefix(ref, "#") {
		f := ref[1:]
		res.SetFragment(&f)
		return &res, nil
	}
	if strings.HasPrefix(ref, "?") {
		ref = ref[1:]
		if hash := strings.IndexByte(ref, '#'); hash >= 0 {
			f := ref[hash+1:]
			res.SetFragment(&f)
			ref = ref[:hash]
		} else {
			res.SetFragment(nil)
		}
		res.SetQuery(&ref)
		return &res, nil
	}

	if hash := strings.IndexByte(ref, '#'); hash >= 0 {
		f := ref[hash+1:]
		res.SetFragment(&f)
		ref = ref[:hash]
	} else {
		res.SetFragment(nil)
	}
	if q := strings.IndexByte(ref, '?'); q >= 0 {
		qv := ref[q+1:]
		res.SetQuery(&qv)
		ref = ref[:q]
	} else {
		res.SetQuery(nil)
	}

	if strings.HasPrefix(ref, "/") {
		res.path = normalizePath(ref, special)
		return &res, nil
	}
	baseDir := u.path
	if idx := strings.LastIndexByte(baseDir, '/'); idx >= 0 {
		baseDir = baseDir[:idx+1]
	} else {
		baseDir = "/"
	}
	res.path = normalizePath(baseDir+ref, special)
	return &res, nil
}

// Origin 返回 tuple origin（"scheme://host[:port]"），非 http/https/ws/wss/ftp 返回 "null"。
func (u *URL) Origin() string {
	switch u.scheme {
	case "http", "https", "ws", "wss", "ftp":
		if u.host == "" {
			return "null"
		}
		if u.hasPort {
			return fmt.Sprintf("%s://%s:%d", u.scheme, u.host, u.port)
		}
		return u.scheme + "://" + u.host
	default:
		return "null"
	}
}

func (u *URL) String() string {
	var out strings.Builder
	out.WriteString(u.scheme)
	out.WriteByte(':')
	if u.host != "" || isSpecialScheme(u.scheme) {
		out.WriteString("//")
		if u.username != "" || u.hasPass {
			out.WriteString(u.username)
			if u.hasPass {
				out.WriteByte(':')
				out.WriteString(u.password)
			}
			out.WriteByte('@')
		}
		out.WriteString(u.host)
		if u.hasPort {
			out.WriteByte(':')
			out.WriteString(strconv.Itoa(int(u.port)))
		}
	}
	out.WriteString(u.path)
	if u.hasQuery {
		out.WriteByte('?')
		out.WriteString(u.query)
	}
	if u.hasFrag {
		out.WriteByte('#')
		out.WriteString(u.fragment)
	}
	return out.String()
}

func (u *URL) Equal(other *URL) bool {
	if u == nil && other == nil {
		return true
	}
	if u == nil || other == nil {
		return false
	}
	return u.String() == other.String()
}
