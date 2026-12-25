package store

import (
	"encoding/binary"
	"fmt"
	"math"
	"math/big"
	"sort"
	"strconv"
	"strings"

	"iosstore/core"
)

const (
	ipaRangeChunkSize  uint64 = 256 * 1024
	ipaMaxUnixSeconds  int64  = 253402300799  // 9999-12-31T23:59:59Z
	ipaMinUnixSeconds  int64  = -377705116800 // -9999-01-01T00:00:00Z
	ipaPlistEpoch      int64  = 978307200
)

// VersionMetadata 表示版本的展示版本号和发布时间。
type VersionMetadata struct {
	DisplayVersion string
	ReleaseDate    string
}

// VersionMetadataJSON 序列化为 {"displayVersion","releaseDate"}。
func VersionMetadataJSON(m VersionMetadata) core.JSON {
	return core.JSONObjectValue(
		core.JSONMember{Key: "displayVersion", Value: core.JSONStringValue(m.DisplayVersion)},
		core.JSONMember{Key: "releaseDate", Value: core.JSONStringValue(m.ReleaseDate)},
	)
}

func sendIPARange(sender Sender, u *core.URL, start, end uint64) (Response, error) {
	req := NewGetRequest(u)
	req.Headers.Set("Accept-Encoding", "identity")
	req.Headers.Set("Range", fmt.Sprintf("bytes=%d-%d", start, end))
	req.NoRedirects = false
	resp, err := sender(req)
	if err != nil {
		return Response{}, core.ToError(err).Context("request IPA byte range")
	}
	return resp, nil
}

// ValidateRange 校验 HTTP 206 Range 响应并返回文件总大小。
func ValidateRange(resp Response, start, end uint64, expectedSize *uint64) (uint64, error) {
	if resp.Status != 206 {
		return 0, core.Errorf("IPA server did not honor byte range (HTTP %d)", resp.Status)
	}
	header, ok := resp.Header("content-range")
	if !ok {
		return 0, core.NewError("IPA response has no Content-Range")
	}
	space := strings.IndexByte(header, ' ')
	if space < 0 || !core.IEquals(header[:space], "bytes") {
		return 0, core.NewError("invalid IPA Content-Range unit")
	}
	val := strings.TrimLeft(header[space+1:], " \t")
	slash := strings.IndexByte(val, '/')
	if slash < 0 {
		return 0, core.NewError("invalid IPA Content-Range")
	}
	bounds := val[:slash]
	total := val[slash+1:]
	dash := strings.IndexByte(bounds, '-')
	if dash < 0 {
		return 0, core.NewError("invalid IPA Content-Range bounds")
	}
	actualStart, err := RequireU64(bounds[:dash], "invalid IPA range start")
	if err != nil {
		return 0, err
	}
	actualEnd, err := RequireU64(bounds[dash+1:], "invalid IPA range end")
	if err != nil {
		return 0, err
	}
	size, err := RequireU64(total, "invalid IPA range size")
	if err != nil {
		return 0, err
	}
	if actualStart != start || actualEnd != end || size == 0 || size <= end ||
		(expectedSize != nil && *expectedSize != size) || uint64(len(resp.Body)) != end-start+1 {
		return 0, core.NewError("IPA response byte range does not match request")
	}
	if lenHdr, ok := resp.Header("content-length"); ok {
		parsed, err := RequireU64(lenHdr, "invalid IPA Content-Length")
		if err != nil {
			return 0, err
		}
		if parsed != uint64(len(resp.Body)) {
			return 0, core.NewError("IPA Content-Length does not match byte range")
		}
	}
	return size, nil
}

type httpRangeReader struct {
	url        *core.URL
	sender     Sender
	size       uint64
	cacheStart uint64
	cache      []byte
}

func newHTTPRangeReader(u *core.URL, sender Sender) (*httpRangeReader, error) {
	probe, err := sendIPARange(sender, u, 0, 0)
	if err != nil {
		return nil, err
	}
	size, err := ValidateRange(probe, 0, 0, nil)
	if err != nil {
		return nil, err
	}
	if size > math.MaxInt64 {
		return nil, core.NewError("IPA is too large for ZIP reader")
	}
	return &httpRangeReader{url: u, sender: sender, size: size}, nil
}

func (r *httpRangeReader) Size() uint64 { return r.size }

func (r *httpRangeReader) ReadAt(offset uint64, buf []byte) (int, error) {
	if len(buf) == 0 || offset >= r.size {
		return 0, nil
	}
	if len(r.cache) == 0 || offset < r.cacheStart || offset >= r.cacheStart+uint64(len(r.cache)) {
		if err := r.fetchChunk(offset); err != nil {
			return 0, err
		}
	}
	start := int(offset - r.cacheStart)
	n := copy(buf, r.cache[start:])
	return n, nil
}

func (r *httpRangeReader) fetchChunk(pos uint64) error {
	start := (pos / ipaRangeChunkSize) * ipaRangeChunkSize
	end := start + ipaRangeChunkSize - 1
	if end >= r.size {
		end = r.size - 1
	}
	resp, err := sendIPARange(r.sender, r.url, start, end)
	if err != nil {
		return err
	}
	if _, err := ValidateRange(resp, start, end, &r.size); err != nil {
		return err
	}
	r.cacheStart = start
	r.cache = resp.Body
	return nil
}

func isMainInfoPlist(p string) bool {
	parts := strings.Split(p, "/")
	return len(parts) == 3 && parts[0] == "Payload" && strings.HasSuffix(parts[1], ".app") && parts[2] == "Info.plist"
}

func unixTimestampIfValid(sec int64) (core.Timestamp, bool) {
	if sec < ipaMinUnixSeconds || sec > ipaMaxUnixSeconds {
		return core.Timestamp{}, false
	}
	return core.Timestamp{Seconds: sec, Nanos: 0}, true
}

func ntfsModifiedTime(ticks uint64) (core.Timestamp, bool) {
	// ticks * 100 - 11644473600 * 1e9
	n := new(big.Int).SetUint64(ticks)
	n.Mul(n, big.NewInt(100))
	offset := new(big.Int).Mul(big.NewInt(11644473600), big.NewInt(1_000_000_000))
	n.Sub(n, offset)
	billion := big.NewInt(1_000_000_000)
	secBig, nanosBig := new(big.Int).QuoRem(n, billion, new(big.Int))
	if nanosBig.Sign() < 0 {
		nanosBig.Add(nanosBig, billion)
		secBig.Sub(secBig, big.NewInt(1))
	}
	if !secBig.IsInt64() {
		return core.Timestamp{}, false
	}
	sec := secBig.Int64()
	if sec < ipaMinUnixSeconds || sec > ipaMaxUnixSeconds {
		return core.Timestamp{}, false
	}
	return core.Timestamp{Seconds: sec, Nanos: int32(nanosBig.Int64())}, true
}

func ntfsCustomModifiedTime(field []byte) (core.Timestamp, bool) {
	if len(field) < 4 {
		return core.Timestamp{}, false
	}
	attrs := field[4:]
	var (
		mod   core.Timestamp
		found bool
	)
	for len(attrs) >= 4 {
		tag := binary.LittleEndian.Uint16(attrs[:2])
		sz := int(binary.LittleEndian.Uint16(attrs[2:4]))
		attrs = attrs[4:]
		if sz > len(attrs) {
			break
		}
		if tag == 1 && sz == 24 {
			if ts, ok := ntfsModifiedTime(binary.LittleEndian.Uint64(attrs[:8])); ok {
				mod = ts
				found = true
			}
		}
		attrs = attrs[sz:]
	}
	return mod, found
}

var (
	metaWeekdays = []string{"Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday"}
	metaMonths   = []string{"January", "February", "March", "April", "May", "June", "July", "August", "September", "October", "November", "December"}
)

func validCivilDate(year, month, day int) bool {
	days := [12]int{31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31}
	if year < -9999 || year > 9999 || month < 1 || month > 12 || day < 1 {
		return false
	}
	leap := (year%4 == 0 && year%100 != 0) || year%400 == 0
	limit := days[month-1]
	if month == 2 && leap {
		limit++
	}
	return day <= limit
}

func parseYear4(text string) (year int, rest string, ok bool) {
	sign := 1
	r := text
	if strings.HasPrefix(r, "+") {
		r = r[1:]
	} else if strings.HasPrefix(r, "-") {
		sign = -1
		r = r[1:]
	}
	if len(r) < 4 || !core.AllDigits(r[:4]) {
		return 0, "", false
	}
	y, _ := strconv.Atoi(r[:4])
	return sign * y, r[4:], true
}

func parseNamedDate(text string) (core.Timestamp, bool) {
	comma := strings.IndexByte(text, ',')
	if comma < 0 {
		return core.Timestamp{}, false
	}
	weekdayText := text[:comma]
	rest := text[comma+1:]
	if !strings.HasPrefix(rest, " ") {
		return core.Timestamp{}, false
	}
	rest = strings.TrimLeft(rest, " ")
	space := strings.IndexByte(rest, ' ')
	if space < 0 {
		return core.Timestamp{}, false
	}
	monthText := rest[:space]
	rest = strings.TrimLeft(rest[space+1:], " ")
	weekday := -1
	for i, w := range metaWeekdays {
		if core.IEquals(weekdayText, w) {
			weekday = i
			break
		}
	}
	month := -1
	for i, m := range metaMonths {
		if core.IEquals(monthText, m) {
			month = i + 1
			break
		}
	}
	if weekday < 0 || month < 0 {
		return core.Timestamp{}, false
	}
	digits := 0
	for digits < len(rest) && digits < 2 && rest[digits] >= '0' && rest[digits] <= '9' {
		digits++
	}
	if digits == 0 {
		return core.Timestamp{}, false
	}
	day, _ := strconv.Atoi(rest[:digits])
	rest = rest[digits:]
	if !strings.HasPrefix(rest, ", ") {
		return core.Timestamp{}, false
	}
	year, tail, ok := parseYear4(rest[2:])
	if !ok || tail != "" || !validCivilDate(year, month, day) {
		return core.Timestamp{}, false
	}
	return core.Timestamp{Seconds: core.FromCivil(core.Civil{Year: year, Month: month, Day: day}), Nanos: 0}, true
}

func parseISODate(text string) (core.Timestamp, bool) {
	year, rest, ok := parseYear4(text)
	if !ok || len(rest) != 6 || rest[0] != '-' || rest[3] != '-' ||
		!core.AllDigits(rest[1:3]) || !core.AllDigits(rest[4:6]) {
		return core.Timestamp{}, false
	}
	month, _ := strconv.Atoi(rest[1:3])
	day, _ := strconv.Atoi(rest[4:6])
	if !validCivilDate(year, month, day) {
		return core.Timestamp{}, false
	}
	return core.Timestamp{Seconds: core.FromCivil(core.Civil{Year: year, Month: month, Day: day}), Nanos: 0}, true
}

func plistDateTimestamp(d core.PlistDateValue) core.Timestamp {
	whole := math.Floor(d.SecondsSince2001)
	frac := d.SecondsSince2001 - whole
	sec := ipaPlistEpoch + int64(whole)
	nanos := int32(math.Round(frac * 1e9))
	if nanos >= 1_000_000_000 {
		nanos -= 1_000_000_000
		sec++
	}
	return core.Timestamp{Seconds: sec, Nanos: nanos}
}

// FormatRFC3339UTC 以 RFC3339 UTC 格式输出时间戳（去尾零）。
func FormatRFC3339UTC(ts core.Timestamp) (string, error) {
	year := core.ToCivil(ts.Seconds).Year
	if year < 0 || year > 9999 {
		return "", core.NewError("The year component cannot be formatted into the requested format.")
	}
	return core.FormatRFC3339(ts, 9, 0, true), nil
}

// GoFloatString 按 Go fmt %v 规则格式化浮点数。
func GoFloatString(v float64) string {
	if math.IsNaN(v) {
		return "NaN"
	}
	if math.IsInf(v, 1) {
		return "+Inf"
	}
	if math.IsInf(v, -1) {
		return "-Inf"
	}
	if v == 0 {
		if math.Signbit(v) {
			return "-0"
		}
		return "0"
	}
	parts := core.DecomposeDouble(math.Abs(v))
	digits := parts.Digits
	out := ""
	if math.Signbit(v) {
		out = "-"
	}
	if parts.Exponent < -4 || parts.Exponent >= 6 {
		out += digits[:1]
		if len(digits) > 1 {
			out += "." + digits[1:]
		}
		sign := '+'
		exp := parts.Exponent
		if exp < 0 {
			sign = '-'
			exp = -exp
		}
		return fmt.Sprintf("%se%c%02d", out, sign, exp)
	}
	point := parts.Exponent + 1
	if point <= 0 {
		return out + "0." + strings.Repeat("0", -point) + digits
	}
	if point >= len(digits) {
		return out + digits + strings.Repeat("0", point-len(digits))
	}
	return out + digits[:point] + "." + digits[point:]
}

// GoDisplayValue 按 Go fmt %v 规则格式化 Plist 值。
func GoDisplayValue(v core.Plist) string {
	switch v.Type() {
	case core.PlistString:
		s, _ := v.AsString()
		return s
	case core.PlistInteger:
		n, _ := v.AsInteger()
		return strconv.FormatInt(n, 10)
	case core.PlistReal:
		f, _ := v.AsReal()
		return GoFloatString(f)
	case core.PlistBool:
		b, _ := v.AsBool()
		if b {
			return "true"
		}
		return "false"
	case core.PlistData:
		data, _ := v.AsData()
		parts := make([]string, len(data))
		for i, b := range data {
			parts[i] = strconv.Itoa(int(b))
		}
		return "[" + strings.Join(parts, " ") + "]"
	case core.PlistArrayType:
		arr := plistArr(v)
		parts := make([]string, len(arr))
		for i, item := range arr {
			parts[i] = GoDisplayValue(item)
		}
		return "[" + strings.Join(parts, " ") + "]"
	case core.PlistDictType:
		dict := plistDict(v)
		sorted := make([]core.PlistMember, len(dict))
		copy(sorted, dict)
		sort.Slice(sorted, func(i, j int) bool { return sorted[i].Key < sorted[j].Key })
		parts := make([]string, len(sorted))
		for i, m := range sorted {
			parts[i] = m.Key + ":" + GoDisplayValue(m.Value)
		}
		return "map[" + strings.Join(parts, " ") + "]"
	case core.PlistDate:
		d, _ := v.AsDate()
		xml, err := FormatRFC3339UTC(plistDateTimestamp(d))
		if err != nil {
			return ""
		}
		xml = strings.TrimSuffix(xml, "Z")
		xml = strings.ReplaceAll(xml, "T", " ")
		return xml + " +0000 UTC"
	case core.PlistUID:
		u, _ := v.AsUID()
		return strconv.FormatUint(u, 10)
	default:
		return ""
	}
}

// ParseReleaseDate 从 Plist 字段解析发布时间。
func ParseReleaseDate(v core.Plist) (core.Timestamp, error) {
	switch v.Type() {
	case core.PlistDate:
		d, _ := v.AsDate()
		return plistDateTimestamp(d), nil
	case core.PlistString:
		s, _ := v.AsString()
		text := TrimUnicode(s)
		if ts, ok := core.ParseRFC3339(text); ok && !strings.ContainsRune(text, ' ') {
			return ts, nil
		}
		if ts, ok := parseNamedDate(text); ok {
			return ts, nil
		}
		if ts, ok := parseISODate(text); ok {
			return ts, nil
		}
		return core.Timestamp{}, core.NewError("invalid IPA release date")
	case core.PlistInteger:
		n, _ := v.AsInteger()
		ts, ok := unixTimestampIfValid(n)
		if !ok {
			return core.Timestamp{}, core.NewError("value out of range").Context("invalid IPA release date timestamp")
		}
		return ts, nil
	case core.PlistReal:
		num, _ := v.AsReal()
		if !math.IsNaN(num) && !math.IsInf(num, 0) {
			var sec int64
			if num >= 9.2233720368547758e18 {
				sec = math.MaxInt64
			} else if num <= -9.2233720368547758e18 {
				sec = math.MinInt64
			} else {
				sec = int64(num)
			}
			ts, ok := unixTimestampIfValid(sec)
			if !ok {
				return core.Timestamp{}, core.NewError("value out of range").Context("invalid IPA release date timestamp")
			}
			return ts, nil
		}
	}
	return core.Timestamp{}, core.NewError("IPA release date has unsupported type")
}

// GoDOSTime 将 MS-DOS 日期/时间解码为 UTC 时间戳。
func GoDOSTime(dosDate, dosTime uint16) core.Timestamp {
	year := int(dosDate>>9) + 1980
	month := int((dosDate >> 5) & 0xf)
	normYear := year
	if month-1 >= 0 {
		normYear += (month - 1) / 12
	} else {
		normYear -= 1
	}
	normMonth := ((month-1)%12+12)%12 + 1
	first := core.FromCivil(core.Civil{Year: normYear, Month: normMonth, Day: 1})
	sec := first + int64(int(dosDate&0x1f)-1)*86400 + int64(dosTime>>11)*3600 +
		int64((dosTime>>5)&0x3f)*60 + int64(dosTime&0x1f)*2
	return core.Timestamp{Seconds: sec, Nanos: 0}
}

// ZipModifiedTime 返回 central directory extra 中最后一个合法修改时间，否则退回 DOS 时间。
func ZipModifiedTime(extra []byte, dosDate, dosTime uint16) core.Timestamp {
	var (
		mod   core.Timestamp
		found bool
	)
	for len(extra) >= 4 {
		id := binary.LittleEndian.Uint16(extra[:2])
		length := int(binary.LittleEndian.Uint16(extra[2:4]))
		if length > len(extra)-4 {
			break
		}
		data := extra[4 : 4+length]
		extra = extra[4+length:]
		var (
			ts core.Timestamp
			ok bool
		)
		if id == 0x5455 && len(data) >= 5 {
			ts, ok = unixTimestampIfValid(int64(int32(binary.LittleEndian.Uint32(data[1:5]))))
		} else if (id == 0x000d || id == 0x5855) && len(data) >= 8 {
			ts, ok = unixTimestampIfValid(int64(int32(binary.LittleEndian.Uint32(data[4:8]))))
		} else if id == 0x000a {
			ts, ok = ntfsCustomModifiedTime(data)
		}
		if ok {
			mod = ts
			found = true
		}
	}
	if found {
		return mod
	}
	return GoDOSTime(dosDate, dosTime)
}

// ParseInfoPlist 从 Info.plist 与 ZIP 条目时间解析版本元数据。
func ParseInfoPlist(data, centralExtra []byte, dosDate, dosTime uint16) (VersionMetadata, error) {
	info, err := core.ParsePlist(data)
	if err != nil {
		return VersionMetadata{}, core.ToError(err).Context("decode IPA Info.plist")
	}
	if info.Type() != core.PlistDictType {
		return VersionMetadata{}, core.NewError("IPA Info.plist is not a dictionary")
	}
	display, ok := plistGet(info, "CFBundleShortVersionString")
	if !ok {
		display, ok = plistGet(info, "bundleShortVersionString")
	}
	if !ok {
		return VersionMetadata{}, core.NewError("IPA Info.plist has no display version")
	}
	displayVersion := TrimUnicode(GoDisplayValue(display))
	if displayVersion == "" {
		return VersionMetadata{}, core.NewError("IPA display version is empty")
	}
	var releaseTS core.Timestamp
	release, hasRelease := plistGet(info, "releaseDate")
	if !hasRelease {
		release, hasRelease = plistGet(info, "ReleaseDate")
	}
	if hasRelease {
		releaseTS, err = ParseReleaseDate(release)
		if err != nil {
			return VersionMetadata{}, err
		}
	} else {
		releaseTS = ZipModifiedTime(centralExtra, dosDate, dosTime)
	}
	formatted, err := FormatRFC3339UTC(releaseTS)
	if err != nil {
		return VersionMetadata{}, err
	}
	return VersionMetadata{DisplayVersion: displayVersion, ReleaseDate: formatted}, nil
}

// ReadVersionMetadataWithSender 通过 HTTP Range 读取远端 IPA 的 Info.plist 版本元数据。
func ReadVersionMetadataWithSender(urlText string, sender Sender) (VersionMetadata, error) {
	u, err := core.ParseURL(urlText)
	if err != nil {
		return VersionMetadata{}, core.ToError(err).Context("invalid IPA download URL")
	}
	if (u.Scheme() != "http" && u.Scheme() != "https") || u.Host() == "" {
		return VersionMetadata{}, core.NewError("unsupported IPA download URL")
	}
	reader, err := newHTTPRangeReader(u, sender)
	if err != nil {
		return VersionMetadata{}, err
	}
	archive, err := core.OpenZipArchive(reader)
	if err != nil {
		return VersionMetadata{}, core.ToError(err).Context("open remote IPA ZIP")
	}
	for i := 0; i < archive.Len(); i++ {
		entry := archive.Entry(i)
		name := core.UTF8Lossy(string(entry.Name))
		if !isMainInfoPlist(name) {
			continue
		}
		data, err := archive.Read(i, -1)
		if err != nil {
			return VersionMetadata{}, core.ToError(err).Context("read IPA Info.plist")
		}
		return ParseInfoPlist(data, entry.CentralExtra, entry.Modified.Date, entry.Modified.Time)
	}
	return VersionMetadata{}, core.NewError("IPA has no top-level app Info.plist")
}

// ReadVersionMetadataFromIPA 使用默认 Transport 读取远端 IPA 版本元数据。
func ReadVersionMetadataFromIPA(urlText string) (VersionMetadata, error) {
	t := NewTransport()
	return ReadVersionMetadataWithSender(urlText, t.Send)
}
