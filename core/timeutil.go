package core

import (
	"fmt"
	"strings"
	"time"
)

// Timestamp 表示 UTC Unix 时间戳（秒 + 纳秒 [0..999999999]）。
type Timestamp struct {
	Seconds int64
	Nanos   int32
}

func (t Timestamp) Before(o Timestamp) bool {
	return t.Seconds < o.Seconds || (t.Seconds == o.Seconds && t.Nanos < o.Nanos)
}

func (t Timestamp) Equal(o Timestamp) bool {
	return t.Seconds == o.Seconds && t.Nanos == o.Nanos
}

func (t Timestamp) ToTime() time.Time {
	return time.Unix(t.Seconds, int64(t.Nanos)).UTC()
}

var monotonicStart = time.Now()

func Now() Timestamp {
	n := time.Now().UTC()
	return Timestamp{Seconds: n.Unix(), Nanos: int32(n.Nanosecond())}
}

func NowUnix() int64 { return time.Now().Unix() }

func NowMillis() int64 { return time.Now().UnixMilli() }

func MonotonicMillis() int64 { return time.Since(monotonicStart).Milliseconds() }

// Civil 表示 proleptic Gregorian UTC 日历时间。
type Civil struct {
	Year   int
	Month  int
	Day    int
	Hour   int
	Minute int
	Second int
}

func daysFromCivil(y int64, m, d uint) int64 {
	if m <= 2 {
		y--
	}
	era := y / 400
	if y < 0 {
		era = (y - 399) / 400
	}
	yoe := uint(y - era*400)
	var mm uint
	if m > 2 {
		mm = m - 3
	} else {
		mm = m + 9
	}
	doy := (153*mm+2)/5 + d - 1
	doe := yoe*365 + yoe/4 - yoe/100 + doy
	return era*146097 + int64(doe) - 719468
}

func civilFromDays(z int64) (y, m, d int) {
	z += 719468
	era := z / 146097
	if z < 0 {
		era = (z - 146096) / 146097
	}
	doe := uint(z - era*146097)
	yoe := (doe - doe/1460 + doe/36524 - doe/146096) / 365
	yy := int64(yoe) + era*400
	doy := doe - (365*yoe + yoe/4 - yoe/100)
	mp := (5*doy + 2) / 153
	d = int(doy - (153*mp+2)/5 + 1)
	if mp < 10 {
		m = int(mp + 3)
	} else {
		m = int(mp - 9)
	}
	if m <= 2 {
		yy++
	}
	y = int(yy)
	return
}

func ToCivil(unixSeconds int64) Civil {
	days := unixSeconds / 86400
	rem := unixSeconds % 86400
	if rem < 0 {
		rem += 86400
		days--
	}
	y, m, d := civilFromDays(days)
	return Civil{
		Year:   y,
		Month:  m,
		Day:    d,
		Hour:   int(rem / 3600),
		Minute: int(rem / 60 % 60),
		Second: int(rem % 60),
	}
}

func FromCivil(c Civil) int64 {
	return daysFromCivil(int64(c.Year), uint(c.Month), uint(c.Day))*86400 +
		int64(c.Hour)*3600 + int64(c.Minute)*60 + int64(c.Second)
}

var (
	monthNames   = [12]string{"Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"}
	weekdayNames = [7]string{"Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"}
)

func monthIndex(name string) int {
	if len(name) < 3 {
		return 0
	}
	p := name[:3]
	for i, m := range monthNames {
		if IEquals(p, m) {
			return i + 1
		}
	}
	return 0
}

func parseDigits(text string, pos, count int) (int, bool) {
	if pos+count > len(text) {
		return 0, false
	}
	v := 0
	for i := 0; i < count; i++ {
		c := text[pos+i]
		if c < '0' || c > '9' {
			return 0, false
		}
		v = v*10 + int(c-'0')
	}
	return v, true
}

func validClock(c Civil) bool {
	return c.Month >= 1 && c.Month <= 12 &&
		c.Day >= 1 && c.Day <= 31 &&
		c.Hour >= 0 && c.Hour <= 23 &&
		c.Minute >= 0 && c.Minute <= 59 &&
		c.Second >= 0 && c.Second <= 60
}

func parseClock(text string, c *Civil) bool {
	if len(text) != 8 || text[2] != ':' || text[5] != ':' {
		return false
	}
	h, ok1 := parseDigits(text, 0, 2)
	m, ok2 := parseDigits(text, 3, 2)
	s, ok3 := parseDigits(text, 6, 2)
	if !ok1 || !ok2 || !ok3 {
		return false
	}
	c.Hour, c.Minute, c.Second = h, m, s
	return true
}

// ParseRFC3339 解析 RFC 3339 / ISO 8601 时间（可选小数秒与 Z/+hh:mm 偏移）。
func ParseRFC3339(text string) (Timestamp, bool) {
	text = TrimASCII(text)
	if len(text) < 19 {
		return Timestamp{}, false
	}
	var c Civil
	var ok bool
	if c.Year, ok = parseDigits(text, 0, 4); !ok || text[4] != '-' {
		return Timestamp{}, false
	}
	if c.Month, ok = parseDigits(text, 5, 2); !ok || text[7] != '-' {
		return Timestamp{}, false
	}
	if c.Day, ok = parseDigits(text, 8, 2); !ok {
		return Timestamp{}, false
	}
	if text[10] != 'T' && text[10] != 't' && text[10] != ' ' {
		return Timestamp{}, false
	}
	if !parseClock(text[11:19], &c) || !validClock(c) {
		return Timestamp{}, false
	}
	pos := 19
	var nanos int32
	if pos < len(text) && text[pos] == '.' {
		pos++
		digits := 0
		var frac int64
		for pos < len(text) && text[pos] >= '0' && text[pos] <= '9' {
			if digits < 9 {
				frac = frac*10 + int64(text[pos]-'0')
				digits++
			}
			pos++
		}
		if digits == 0 {
			return Timestamp{}, false
		}
		for i := digits; i < 9; i++ {
			frac *= 10
		}
		nanos = int32(frac)
	}
	if pos >= len(text) {
		return Timestamp{}, false
	}
	offset := 0
	if text[pos] == 'Z' || text[pos] == 'z' {
		pos++
	} else if text[pos] == '+' || text[pos] == '-' {
		sign := 1
		if text[pos] == '-' {
			sign = -1
		}
		hh, ok1 := parseDigits(text, pos+1, 2)
		if !ok1 || pos+3 >= len(text) || text[pos+3] != ':' {
			return Timestamp{}, false
		}
		mm, ok2 := parseDigits(text, pos+4, 2)
		if !ok2 {
			return Timestamp{}, false
		}
		offset = sign * (hh*60 + mm)
		pos += 6
	} else {
		return Timestamp{}, false
	}
	if pos != len(text) {
		return Timestamp{}, false
	}
	if c.Second == 60 {
		c.Second = 59
	}
	return Timestamp{
		Seconds: FromCivil(c) - int64(offset)*60,
		Nanos:   nanos,
	}, true
}

// FormatRFC3339 按 RFC 3339 格式化时间戳。
func FormatRFC3339(ts Timestamp, fractionDigits, offsetMinutes int, trim bool) string {
	c := ToCivil(ts.Seconds + int64(offsetMinutes)*60)
	out := fmt.Sprintf("%04d-%02d-%02dT%02d:%02d:%02d", c.Year, c.Month, c.Day, c.Hour, c.Minute, c.Second)
	if fractionDigits > 0 {
		if fractionDigits > 9 {
			fractionDigits = 9
		}
		frac := fmt.Sprintf("%09d", ts.Nanos)[:fractionDigits]
		if trim {
			frac = strings.TrimRight(frac, "0")
		}
		if len(frac) > 0 {
			out += "." + frac
		}
	}
	if offsetMinutes == 0 {
		out += "Z"
	} else {
		sign := "+"
		mag := offsetMinutes
		if mag < 0 {
			sign = "-"
			mag = -mag
		}
		out += fmt.Sprintf("%s%02d:%02d", sign, mag/60, mag%60)
	}
	return out
}

// ParseHTTPDate 解析 RFC 1123、RFC 2822、RFC 850、asctime HTTP 日期。
func ParseHTTPDate(text string) (int64, bool) {
	text = TrimASCII(text)
	if idx := strings.Index(text, ", "); idx >= 0 {
		rest := text[idx+2:]
		parts := Split(rest, ' ')
		if len(parts) >= 4 && !strings.Contains(parts[0], "-") {
			var c Civil
			day, okD := ParseI64(parts[0])
			year, okY := ParseI64(parts[2])
			month := monthIndex(parts[1])
			if !okD || !okY || month == 0 || !parseClock(parts[3], &c) {
				return 0, false
			}
			c.Day, c.Month, c.Year = int(day), month, int(year)
			if c.Year < 100 {
				if c.Year >= 50 {
					c.Year += 1900
				} else {
					c.Year += 2000
				}
			}
			if !validClock(c) {
				return 0, false
			}
			offset := int64(0)
			if len(parts) >= 5 {
				zone := parts[4]
				switch zone {
				case "GMT", "UT", "UTC", "Z":
					offset = 0
				default:
					if len(zone) == 5 && (zone[0] == '+' || zone[0] == '-') {
						hh, ok1 := parseDigits(zone, 1, 2)
						mm, ok2 := parseDigits(zone, 3, 2)
						if !ok1 || !ok2 {
							return 0, false
						}
						sign := int64(1)
						if zone[0] == '-' {
							sign = -1
						}
						offset = sign * int64(hh*60+mm)
					} else {
						return 0, false
					}
				}
			}
			return FromCivil(c) - offset*60, true
		}
		if len(parts) >= 2 {
			date := Split(parts[0], '-')
			var c Civil
			if len(date) == 3 && parseClock(parts[1], &c) {
				day, okD := ParseI64(date[0])
				year, okY := ParseI64(date[2])
				month := monthIndex(date[1])
				if !okD || !okY || month == 0 {
					return 0, false
				}
				c.Day, c.Month, c.Year = int(day), month, int(year)
				if len(date[2]) == 2 {
					if c.Year >= 69 {
						c.Year += 1900
					} else {
						c.Year += 2000
					}
				}
				if !validClock(c) {
					return 0, false
				}
				return FromCivil(c), true
			}
		}
		return 0, false
	}
	rawParts := Split(text, ' ')
	var parts []string
	for _, p := range rawParts {
		if p != "" {
			parts = append(parts, p)
		}
	}
	if len(parts) == 5 {
		var c Civil
		month := monthIndex(parts[1])
		day, okD := ParseI64(parts[2])
		year, okY := ParseI64(parts[4])
		if month != 0 && okD && okY && parseClock(parts[3], &c) {
			c.Month, c.Day, c.Year = month, int(day), int(year)
			if !validClock(c) {
				return 0, false
			}
			return FromCivil(c), true
		}
	}
	return 0, false
}

// FormatHTTPDate 按 RFC 1123 GMT 格式输出 HTTP 日期。
func FormatHTTPDate(unixSeconds int64) string {
	c := ToCivil(unixSeconds)
	days := unixSeconds / 86400
	if unixSeconds < 0 {
		days = (unixSeconds - 86399) / 86400
	}
	weekday := int(((days % 7) + 7) % 7)
	return fmt.Sprintf("%s, %02d %s %04d %02d:%02d:%02d GMT",
		weekdayNames[weekday], c.Day, monthNames[c.Month-1], c.Year, c.Hour, c.Minute, c.Second)
}
