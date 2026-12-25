package store

import (
	"fmt"
	"math"
	"net/netip"
	"os"
	"sort"
	"strconv"
	"strings"

	"iosstore/core"
)

// CookieEntry 表示一条已保存的 RFC 6265 Cookie。
type CookieEntry struct {
	Name       string
	Value      string
	Domain     string // 小写；host-only cookie 为请求主机
	Path       string
	Secure     bool
	HTTPOnly   bool
	HostOnly   bool
	Persistent bool // false: session cookie，不落盘
	Expires    core.Timestamp
}

// Wipe 清零 Value 字段。
func (e *CookieEntry) Wipe() {
	b := []byte(e.Value)
	core.SecureZero(b)
	e.Value = ""
}

// SavedCookies 表示按创建顺序维护的 Cookie Jar（调用方需自行加锁）。
type SavedCookies struct {
	entries   []CookieEntry
	directory string
	dirty     bool
}

var suffixRules = map[string]struct{}{
	// United Kingdom
	"ac.uk": {}, "co.uk": {}, "gov.uk": {}, "ltd.uk": {}, "me.uk": {}, "net.uk": {}, "nhs.uk": {},
	"org.uk": {}, "plc.uk": {}, "police.uk": {}, "sch.uk": {},
	// Japan
	"ac.jp": {}, "ad.jp": {}, "co.jp": {}, "ed.jp": {}, "go.jp": {}, "gr.jp": {}, "lg.jp": {},
	"ne.jp": {}, "or.jp": {},
	// China, Hong Kong, Taiwan, Macao
	"ac.cn": {}, "com.cn": {}, "edu.cn": {}, "gov.cn": {}, "mil.cn": {}, "net.cn": {}, "org.cn": {},
	"com.hk": {}, "edu.hk": {}, "gov.hk": {}, "idv.hk": {}, "net.hk": {}, "org.hk": {},
	"com.tw": {}, "edu.tw": {}, "gov.tw": {}, "idv.tw": {}, "net.tw": {}, "org.tw": {},
	"com.mo": {}, "edu.mo": {}, "gov.mo": {}, "net.mo": {}, "org.mo": {},
	// Korea, Singapore, Malaysia, Thailand, Vietnam, Philippines, Indonesia, India, Pakistan
	"ac.kr": {}, "co.kr": {}, "go.kr": {}, "ne.kr": {}, "or.kr": {}, "pe.kr": {}, "re.kr": {},
	"com.sg": {}, "edu.sg": {}, "gov.sg": {}, "net.sg": {}, "org.sg": {},
	"com.my": {}, "edu.my": {}, "gov.my": {}, "net.my": {}, "org.my": {},
	"ac.th": {}, "co.th": {}, "go.th": {}, "in.th": {}, "or.th": {},
	"com.vn": {}, "edu.vn": {}, "gov.vn": {}, "net.vn": {}, "org.vn": {},
	"com.ph": {}, "edu.ph": {}, "gov.ph": {}, "net.ph": {}, "org.ph": {},
	"ac.id": {}, "co.id": {}, "go.id": {}, "or.id": {}, "web.id": {},
	"ac.in": {}, "co.in": {}, "edu.in": {}, "firm.in": {}, "gen.in": {}, "gov.in": {}, "ind.in": {},
	"net.in": {}, "org.in": {},
	"com.pk": {}, "edu.pk": {}, "gov.pk": {}, "net.pk": {}, "org.pk": {},
	// Oceania
	"asn.au": {}, "com.au": {}, "edu.au": {}, "gov.au": {}, "id.au": {}, "net.au": {}, "org.au": {},
	"ac.nz": {}, "co.nz": {}, "geek.nz": {}, "govt.nz": {}, "net.nz": {}, "org.nz": {}, "school.nz": {},
	// Americas
	"com.br": {}, "edu.br": {}, "gov.br": {}, "net.br": {}, "org.br": {},
	"com.mx": {}, "edu.mx": {}, "gob.mx": {}, "net.mx": {}, "org.mx": {},
	"com.ar": {}, "edu.ar": {}, "gob.ar": {}, "net.ar": {}, "org.ar": {},
	"com.co": {}, "edu.co": {}, "gov.co": {}, "net.co": {}, "org.co": {},
	"com.pe": {}, "edu.pe": {}, "gob.pe": {}, "net.pe": {}, "org.pe": {},
	"cl": {}, "gob.cl": {},
	// Europe / Middle East / Africa
	"com.tr": {}, "edu.tr": {}, "gov.tr": {}, "net.tr": {}, "org.tr": {},
	"com.ua": {}, "edu.ua": {}, "gov.ua": {}, "net.ua": {}, "org.ua": {},
	"ac.il": {}, "co.il": {}, "gov.il": {}, "org.il": {},
	"ac.ae": {}, "co.ae": {}, "gov.ae": {}, "net.ae": {}, "org.ae": {},
	"com.sa": {}, "edu.sa": {}, "gov.sa": {}, "net.sa": {}, "org.sa": {},
	"com.eg": {}, "edu.eg": {}, "gov.eg": {}, "net.eg": {}, "org.eg": {},
	"ac.za": {}, "co.za": {}, "gov.za": {}, "net.za": {}, "org.za": {},
	"com.pl": {}, "net.pl": {}, "org.pl": {},
	// The ".apple" brand TLD rules.
	"int.apple": {},
}

// PublicSuffix 基于内置规则集返回主机名的公共后缀。
func PublicSuffix(host string) (string, bool) {
	if host == "" {
		return "", false
	}
	var best string
	hasBest := false
	pos := len(host)
	for {
		dot := strings.LastIndexByte(host[:pos], '.')
		candidate := host
		if dot >= 0 {
			candidate = host[dot+1:]
		}
		if !hasBest {
			best = candidate
			hasBest = true
		} else if _, ok := suffixRules[candidate]; ok {
			best = candidate
		}
		if dot < 0 {
			break
		}
		pos = dot
	}
	if !hasBest || best == "" {
		return "", false
	}
	return best, true
}

// IsIPAddress 判断 host 是否为 IPv4（无前导零）或 IPv6 字面量。
func IsIPAddress(host string) bool {
	parts := strings.Split(host, ".")
	if len(parts) == 4 {
		valid := true
		for _, part := range parts {
			if len(part) == 0 || len(part) > 3 || !core.AllDigits(part) || (len(part) > 1 && part[0] == '0') {
				valid = false
				break
			}
			v, err := strconv.Atoi(part)
			if err != nil || v > 255 {
				valid = false
				break
			}
		}
		if valid {
			return true
		}
	}
	if strings.ContainsRune(host, ':') {
		addr, err := netip.ParseAddr(host)
		return err == nil && addr.Is6()
	}
	return false
}

// --- Set-Cookie 解析 ---

// SetCookie 表示解析后的 Set-Cookie 头。
type SetCookie struct {
	Name          string
	Value         string
	Domain        string
	HasDomain     bool
	Path          string
	HasPath       bool
	MaxAgeSeconds int64
	HasMaxAge     bool
	Expires       core.Timestamp
	HasExpires    bool
	Secure        bool
	HTTPOnly      bool
}

var (
	shortWeekdays = []string{"Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"}
	longWeekdays  = []string{"Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday"}
	shortMonths   = []string{"Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"}
)

type cookieDateParts struct {
	day, month, year, hour, minute, second int
}

type dateCursor struct {
	text      string
	pos       int
	lastIndex int
}

func (c *dateCursor) done() bool { return c.pos == len(c.text) }

func (c *dateCursor) literal(expected string) bool {
	if c.pos+len(expected) > len(c.text) || c.text[c.pos:c.pos+len(expected)] != expected {
		return false
	}
	c.pos += len(expected)
	return true
}

func (c *dateCursor) word(table []string) bool {
	for i, w := range table {
		if c.literal(w) {
			c.lastIndex = i
			return true
		}
	}
	return false
}

func (c *dateCursor) digits(minLen, maxLen int) (int, bool) {
	start := c.pos
	val := 0
	for c.pos < len(c.text) && c.pos-start < maxLen && c.text[c.pos] >= '0' && c.text[c.pos] <= '9' {
		val = val*10 + int(c.text[c.pos]-'0')
		c.pos++
	}
	if c.pos-start < minLen {
		c.pos = start
		return 0, false
	}
	return val, true
}

func (c *dateCursor) dayZero() (int, bool) {
	d, ok := c.digits(2, 2)
	if !ok || d < 1 || d > 31 {
		return 0, false
	}
	return d, true
}

func (c *dateCursor) daySpace() (int, bool) {
	start := c.pos
	pad := 0
	if c.literal(" ") {
		pad = 1
	}
	d, ok := c.digits(2-pad, 2-pad)
	if !ok || d < 1 || d > 31 {
		c.pos = start
		return 0, false
	}
	return d, true
}

func (c *dateCursor) yearNone() (int, bool) {
	start := c.pos
	sign := 1
	if c.literal("+") {
	} else if c.literal("-") {
		sign = -1
	}
	y, ok := c.digits(1, 4)
	if !ok {
		c.pos = start
		return 0, false
	}
	return y * sign, true
}

func (c *dateCursor) monthShort() (int, bool) {
	if !c.word(shortMonths) {
		return 0, false
	}
	return c.lastIndex + 1, true
}

func (c *dateCursor) clock(p *cookieDateParts) bool {
	h, ok := c.digits(2, 2)
	if !ok || h > 23 || !c.literal(":") {
		return false
	}
	m, ok := c.digits(2, 2)
	if !ok || m > 59 || !c.literal(":") {
		return false
	}
	s, ok := c.digits(2, 2)
	if !ok || s > 59 {
		return false
	}
	p.hour, p.minute, p.second = h, m, s
	return true
}

func (c *dateCursor) optionalWeekday(longForm bool, sep string) {
	start := c.pos
	ok := false
	if longForm {
		ok = c.word(longWeekdays)
	} else {
		ok = c.word(shortWeekdays)
	}
	if !ok || !c.literal(sep) {
		c.pos = start
	}
}

func finishCookieDate(p cookieDateParts) (core.Timestamp, bool) {
	if p.year >= 0 && p.year <= 69 {
		p.year += 2000
	} else if p.year >= 70 && p.year <= 99 {
		p.year += 1900
	}
	days := [12]int{31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31}
	leap := (p.year%4 == 0 && p.year%100 != 0) || p.year%400 == 0
	limit := days[p.month-1]
	if p.month == 2 && leap {
		limit++
	}
	if p.day > limit {
		return core.Timestamp{}, false
	}
	civil := core.Civil{
		Year:   p.year,
		Month:  p.month,
		Day:    p.day,
		Hour:   p.hour,
		Minute: p.minute,
		Second: p.second,
	}
	return core.Timestamp{Seconds: core.FromCivil(civil), Nanos: 0}, true
}

func parseCookieFmt1Or4(text string, dashes bool) (core.Timestamp, bool) {
	cur := dateCursor{text: text}
	var p cookieDateParts
	cur.optionalWeekday(false, ", ")
	sep := " "
	if dashes {
		sep = "-"
	}
	var ok bool
	if p.day, ok = cur.dayZero(); !ok || !cur.literal(sep) {
		return core.Timestamp{}, false
	}
	if p.month, ok = cur.monthShort(); !ok || !cur.literal(sep) {
		return core.Timestamp{}, false
	}
	if p.year, ok = cur.yearNone(); !ok || !cur.literal(" ") || !cur.clock(&p) || !cur.literal(" GMT") || !cur.done() {
		return core.Timestamp{}, false
	}
	return finishCookieDate(p)
}

func parseCookieFmt2(text string) (core.Timestamp, bool) {
	const trailing = len("00:00:00 GMT")
	if len(text) < trailing+4 {
		return core.Timestamp{}, false
	}
	yearEnd := len(text) - trailing
	yearStart := yearEnd - 4
	year := text[yearStart:yearEnd]
	if !(year[0] == '-' && year[1] >= '0' && year[1] <= '9' && year[2] >= '0' && year[2] <= '9' && year[3] == ' ') {
		return core.Timestamp{}, false
	}
	if yearStart == 0 || text[yearStart-1] == '-' {
		return core.Timestamp{}, false
	}
	cur := dateCursor{text: text}
	var p cookieDateParts
	cur.optionalWeekday(true, ", ")
	var ok bool
	if p.day, ok = cur.dayZero(); !ok || !cur.literal("-") {
		return core.Timestamp{}, false
	}
	if p.month, ok = cur.monthShort(); !ok || !cur.literal("-") {
		return core.Timestamp{}, false
	}
	if p.year, ok = cur.yearNone(); !ok || !cur.literal(" ") || !cur.clock(&p) || !cur.literal(" GMT") || !cur.done() {
		return core.Timestamp{}, false
	}
	return finishCookieDate(p)
}

func parseCookieFmt3(text string) (core.Timestamp, bool) {
	cur := dateCursor{text: text}
	var p cookieDateParts
	cur.optionalWeekday(false, " ")
	var ok bool
	if p.month, ok = cur.monthShort(); !ok || !cur.literal(" ") {
		return core.Timestamp{}, false
	}
	if p.day, ok = cur.daySpace(); !ok || !cur.literal(" ") || !cur.clock(&p) || !cur.literal(" ") {
		return core.Timestamp{}, false
	}
	if p.year, ok = cur.yearNone(); !ok || !cur.done() {
		return core.Timestamp{}, false
	}
	return finishCookieDate(p)
}

// ParseCookieDate 解析 cookie crate 支持的四种 Expires 日期格式。
func ParseCookieDate(text string) (core.Timestamp, bool) {
	if ts, ok := parseCookieFmt1Or4(text, false); ok {
		return ts, true
	}
	if ts, ok := parseCookieFmt2(text); ok {
		return ts, true
	}
	if ts, ok := parseCookieFmt3(text); ok {
		return ts, true
	}
	return parseCookieFmt1Or4(text, true)
}

// ParseSetCookie 解析 Set-Cookie 响应头。
func ParseSetCookie(raw string) (*SetCookie, bool) {
	attrs := strings.Split(raw, ";")
	pair := attrs[0]
	eqIdx := strings.IndexByte(pair, '=')
	if eqIdx < 0 {
		return nil, false
	}
	name := core.TrimASCII(pair[:eqIdx])
	if name == "" {
		return nil, false
	}
	val := core.TrimASCII(pair[eqIdx+1:])
	if len(val) >= 2 && val[0] == '"' && val[len(val)-1] == '"' {
		val = val[1 : len(val)-1]
	}
	c := &SetCookie{Name: name, Value: val}
	var domain string
	hasDomain := false
	for _, attr := range attrs[1:] {
		eq := strings.IndexByte(attr, '=')
		var key string
		var arg string
		hasArg := false
		if eq < 0 {
			key = core.LowerASCII(core.TrimASCII(attr))
		} else {
			key = core.LowerASCII(core.TrimASCII(attr[:eq]))
			arg = core.TrimASCII(attr[eq+1:])
			hasArg = true
		}
		switch key {
		case "secure":
			c.Secure = true
		case "httponly":
			c.HTTPOnly = true
		case "max-age":
			if !hasArg {
				continue
			}
			v := arg
			neg := strings.HasPrefix(v, "-")
			if neg {
				v = v[1:]
			}
			if !core.AllDigits(v) {
				// 允许 "-" 后空串? C++ all_of 对空串返回 true；这里保持对齐
				if v != "" {
					continue
				}
			}
			c.HasMaxAge = true
			if neg {
				c.MaxAgeSeconds = 0
			} else if parsed, ok := core.ParseI64(v); ok {
				c.MaxAgeSeconds = parsed
			} else {
				c.MaxAgeSeconds = math.MaxInt64
			}
		case "domain":
			if hasArg && arg != "" {
				domain = arg
				hasDomain = true
			}
		case "path":
			if hasArg {
				c.Path = arg
				c.HasPath = true
			}
		case "expires":
			if hasArg {
				if ts, ok := ParseCookieDate(arg); ok {
					c.Expires = ts
					c.HasExpires = true
				}
			}
		}
	}
	if hasDomain {
		domain = strings.TrimPrefix(domain, ".")
		c.Domain = domain
		c.HasDomain = true
	}
	return c, true
}

// --- Jar ---

const maxCookieUnixSeconds int64 = 253402300799 // 9999-12-31T23:59:59Z

var sessionCookieExpiry = core.Timestamp{Seconds: maxCookieUnixSeconds, Nanos: 0}

func sameCookie(a, b CookieEntry) bool {
	return a.Domain == b.Domain && a.Path == b.Path && a.Name == b.Name
}

func defaultCookiePath(p string) string {
	slash := strings.LastIndexByte(p, '/')
	if slash <= 0 {
		return "/"
	}
	return p[:slash]
}

func cookieDomainMatches(entry CookieEntry, host string) bool {
	return entry.Domain == host || (!entry.HostOnly && strings.HasSuffix(host, "."+entry.Domain))
}

func cookiePathMatches(cookiePath, requestPath string) bool {
	if requestPath == cookiePath {
		return true
	}
	if strings.HasPrefix(requestPath, cookiePath) {
		return strings.HasSuffix(cookiePath, "/") || requestPath[len(cookiePath)] == '/'
	}
	return false
}

func cookieHeaderPair(entry CookieEntry) string {
	if strings.ContainsAny(entry.Value, " ,") {
		return entry.Name + "=\"" + entry.Value + "\""
	}
	return entry.Name + "=" + entry.Value
}

func lowerCookieHost(u *core.URL) string {
	host := strings.TrimRight(u.Host(), ".")
	return core.LowerASCII(host)
}

func tsBefore(a, b core.Timestamp) bool {
	if a.Seconds != b.Seconds {
		return a.Seconds < b.Seconds
	}
	return a.Nanos < b.Nanos
}

// ValidCookiePair 验证 Cookie 名称和值是否符合 RFC 6265 / cookie crate 规则。
func ValidCookiePair(name, value string) bool {
	if name == "" {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
			strings.IndexByte("!#$%&'*+-.^_`|~", c) >= 0
		if !ok {
			return false
		}
	}
	for i := 0; i < len(value); i++ {
		b := value[i]
		if b < 0x20 || b > 0x7e || b == '"' || b == ';' || b == '\\' {
			return false
		}
	}
	return true
}

func decodeCookieEntry(v core.JSON) (CookieEntry, bool) {
	strField := func(key string) (string, bool) {
		f, ok := jsonGet(v, key)
		if !ok {
			return "", false
		}
		return f.AsString()
	}
	boolField := func(key string) bool {
		f, ok := jsonGet(v, key)
		if !ok {
			return false
		}
		b, ok := f.AsBool()
		return ok && b
	}
	name, ok1 := strField("name")
	val, ok2 := strField("value")
	domain, ok3 := strField("domain")
	p, ok4 := strField("path")
	expField, ok5 := jsonGet(v, "expires")
	if !ok1 || !ok2 || !ok3 || !ok4 || p == "" || p[0] != '/' || !ok5 {
		return CookieEntry{}, false
	}
	expSec, okExp := expField.AsI64()
	if !okExp || !ValidCookiePair(name, val) {
		return CookieEntry{}, false
	}
	return CookieEntry{
		Name:       name,
		Value:      val,
		Domain:     domain,
		Path:       p,
		Secure:     boolField("secure"),
		HTTPOnly:   boolField("httpOnly"),
		HostOnly:   boolField("hostOnly"),
		Persistent: true,
		Expires:    core.Timestamp{Seconds: expSec, Nanos: 0},
	}, true
}

func readCookieEntries(p string) []CookieEntry {
	data, err := os.ReadFile(p)
	if err != nil {
		return nil
	}
	defer core.SecureZero(data)
	doc, err := core.ParseJSON(string(data))
	if err != nil || !doc.IsArray() {
		return nil
	}
	var entries []CookieEntry
	for _, item := range jsonArr(doc) {
		if entry, ok := decodeCookieEntry(item); ok {
			entries = append(entries, entry)
		}
	}
	return entries
}

func encodeCookieEntries(entries []CookieEntry) []byte {
	var b strings.Builder
	b.WriteByte('[')
	first := true
	for _, e := range entries {
		if !e.Persistent {
			continue
		}
		if !first {
			b.WriteByte(',')
		}
		first = false
		fmt.Fprintf(&b, `{"name":%s,"value":%s,"domain":%s,"path":%s,"secure":%t,"httpOnly":%t,"hostOnly":%t,"expires":%d}`,
			core.JSONQuote(e.Name), core.JSONQuote(e.Value), core.JSONQuote(e.Domain), core.JSONQuote(e.Path),
			e.Secure, e.HTTPOnly, e.HostOnly, e.Expires.Seconds)
	}
	b.WriteString("]\n")
	return []byte(b.String())
}

// OpenSavedCookies 从 "<stateDir>/cookies" 加载持久化 Cookie Jar。
func OpenSavedCookies(stateDir string) *SavedCookies {
	sc := &SavedCookies{directory: stateDir}
	sc.entries = readCookieEntries(sc.Path())
	return sc
}

// Path 返回 cookie 文件的完整路径。
func (sc *SavedCookies) Path() string {
	return core.PathJoin(sc.directory, CookieJarFileName)
}

// Entries 返回当前的 Cookie 条目列表。
func (sc *SavedCookies) Entries() []CookieEntry {
	return sc.entries
}

// HeaderFor 按 RFC 6265 生成请求 Cookie 头。
func (sc *SavedCookies) HeaderFor(u *core.URL, now core.Timestamp) (string, bool) {
	if u.Scheme() != "http" && u.Scheme() != "https" {
		return "", false
	}
	if u.Host() == "" {
		return "", false
	}
	host := lowerCookieHost(u)
	reqPath := u.Path()
	if reqPath == "" {
		reqPath = "/"
	}
	var selected []CookieEntry
	for _, e := range sc.entries {
		if tsBefore(now, e.Expires) && (!e.Secure || u.Scheme() == "https") &&
			cookieDomainMatches(e, host) && cookiePathMatches(e.Path, reqPath) {
			selected = append(selected, e)
		}
	}
	if len(selected) == 0 {
		return "", false
	}
	sort.SliceStable(selected, func(i, j int) bool {
		return len(selected[i].Path) > len(selected[j].Path)
	})
	var b strings.Builder
	for i, e := range selected {
		if i > 0 {
			b.WriteString("; ")
		}
		b.WriteString(cookieHeaderPair(e))
	}
	return b.String(), true
}

// SetCookie 应用一条 Set-Cookie 响应头。
func (sc *SavedCookies) SetCookie(u *core.URL, raw string, now core.Timestamp) {
	if u.Scheme() != "http" && u.Scheme() != "https" {
		return
	}
	if u.Host() == "" {
		return
	}
	host := lowerCookieHost(u)
	parsed, ok := ParseSetCookie(raw)
	if !ok {
		return
	}
	if !ValidCookiePair(parsed.Name, parsed.Value) {
		return
	}

	entry := CookieEntry{
		HostOnly: true,
		Domain:   host,
	}
	if parsed.HasDomain && parsed.Domain != "" {
		domain := core.LowerASCII(parsed.Domain)
		if strings.HasPrefix(domain, ".") || strings.HasSuffix(domain, ".") || IsIPAddress(host) ||
			(host != domain && !strings.HasSuffix(host, "."+domain)) {
			return
		}
		ps, hasPS := PublicSuffix(domain)
		if hasPS && ps == domain && host != domain {
			return
		}
		entry.HostOnly = hasPS && ps == domain
		entry.Domain = domain
	}
	if parsed.HasPath && strings.HasPrefix(parsed.Path, "/") {
		entry.Path = parsed.Path
	} else {
		entry.Path = defaultCookiePath(u.Path())
	}
	entry.Name = parsed.Name
	entry.Secure = parsed.Secure
	entry.HTTPOnly = parsed.HTTPOnly
	entry.Expires = sessionCookieExpiry
	if parsed.HasMaxAge {
		entry.Persistent = true
		age := parsed.MaxAgeSeconds
		if age <= 0 {
			entry.Expires = core.Timestamp{Seconds: 0, Nanos: 0}
		} else if age >= maxCookieUnixSeconds-now.Seconds {
			entry.Expires = core.Timestamp{Seconds: maxCookieUnixSeconds, Nanos: now.Nanos}
		} else {
			entry.Expires = core.Timestamp{Seconds: now.Seconds + age, Nanos: now.Nanos}
		}
	} else if parsed.HasExpires {
		entry.Persistent = true
		if tsBefore(parsed.Expires, sessionCookieExpiry) {
			entry.Expires = parsed.Expires
		} else {
			entry.Expires = sessionCookieExpiry
		}
	}

	prevIdx := -1
	for i := range sc.entries {
		if sameCookie(sc.entries[i], entry) {
			prevIdx = i
			break
		}
	}
	if !tsBefore(now, entry.Expires) {
		if prevIdx >= 0 {
			if sc.entries[prevIdx].Persistent {
				sc.dirty = true
			}
			sc.entries[prevIdx].Wipe()
			sc.entries = append(sc.entries[:prevIdx], sc.entries[prevIdx+1:]...)
		}
		return
	}
	entry.Value = parsed.Value
	if prevIdx >= 0 {
		if sc.entries[prevIdx].Persistent || entry.Persistent {
			sc.dirty = true
		}
		sc.entries[prevIdx] = entry
	} else {
		if entry.Persistent {
			sc.dirty = true
		}
		sc.entries = append(sc.entries, entry)
	}
}

// Save 删除过期条目并原子写入持久化 Cookie 文件。
func (sc *SavedCookies) Save(now core.Timestamp) error {
	kept := sc.entries[:0]
	for _, e := range sc.entries {
		if tsBefore(now, e.Expires) {
			kept = append(kept, e)
		}
	}
	sc.entries = kept
	encoded := encodeCookieEntries(sc.entries)
	defer core.SecureZero(encoded)
	if err := core.WriteFileAtomic(sc.Path(), encoded, 0o600); err != nil {
		return err
	}
	sc.dirty = false
	return nil
}

// SaveIfDirty 仅在持久化 Cookie 发生变更或过期时写盘。
func (sc *SavedCookies) SaveIfDirty(now core.Timestamp) error {
	expiredPersistent := 0
	kept := sc.entries[:0]
	for _, e := range sc.entries {
		if tsBefore(now, e.Expires) {
			kept = append(kept, e)
		} else if e.Persistent {
			expiredPersistent++
		}
	}
	sc.entries = kept
	if expiredPersistent > 0 {
		sc.dirty = true
	}
	if !sc.dirty {
		return nil
	}
	return sc.Save(now)
}
