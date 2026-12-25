package core

import (
	"bufio"
	"os"
	"strconv"
	"strings"
	"testing"
)

func TestURLEngineAndPercentCoding(t *testing.T) {
	req, err := ParseURL("https://p25-buy.itunes.apple.com/WebObjects/MZFinance.woa/wa/authenticate")
	if err != nil {
		t.Fatal(err)
	}
	next, err := req.Join("/WebObjects/MZFinance.woa/wa/authenticate?retry=1")
	if err != nil {
		t.Fatal(err)
	}
	if next.Origin() != req.Origin() || next.Host() != "p25-buy.itunes.apple.com" {
		t.Fatalf("unexpected next: %s", next.String())
	}
	if q, ok := next.Query(); !ok || q != "retry=1" {
		t.Fatalf("query = %q, %v", q, ok)
	}
	if other, _ := req.Join("https://other.apple.com/x"); other.Origin() != "https://other.apple.com" {
		t.Fatal("join absolute URL failed")
	}
	if itms, _ := req.Join("itms-apps://x/y"); itms.Scheme() != "itms-apps" {
		t.Fatal("join custom scheme failed")
	}
	if req.PortOrDefault() != 443 {
		t.Fatal("default https port mismatch")
	}
	if u, _ := ParseURL("http://h/"); u.PortOrDefault() != 80 {
		t.Fatal("default http port mismatch")
	}
	if u, _ := ParseURL("http://h:8080/"); u.PortOrDefault() != 8080 {
		t.Fatal("explicit port mismatch")
	}
	if u, _ := ParseURL("https://[::1]:8443/"); u.Host() != "[::1]" {
		t.Fatalf("IPv6 host = %q", u.Host())
	}
	if u, _ := ParseURL("file:///tmp/x"); u.Origin() != "null" {
		t.Fatalf("file origin = %q", u.Origin())
	}

	lookup, _ := ParseURL("https://itunes.apple.com/lookup")
	lookup.AppendQueryPair("entity", "software,iPadSoftware")
	lookup.AppendQueryPair("term", "Hello World & Co")
	lookup.AppendQueryPair("country", "us")
	want := "https://itunes.apple.com/lookup?entity=software%2CiPadSoftware&term=Hello+World+%26+Co&country=us"
	if lookup.String() != want {
		t.Fatalf("lookup = %s\nwant     %s", lookup.String(), want)
	}
	pairs := lookup.QueryPairs()
	if len(pairs) != 3 || pairs[1].Value != "Hello World & Co" {
		t.Fatalf("pairs = %+v", pairs)
	}

	if got := PercentEncode("a b/ü~"); got != "a%20b%2F%C3%BC~" {
		t.Fatalf("PercentEncode = %q", got)
	}
	if got := PercentDecode("a%20b+c", true); got != "a b c" {
		t.Fatalf("PercentDecode(plus=true) = %q", got)
	}
	if got := PercentDecode("a%20b+c", false); got != "a b+c" {
		t.Fatalf("PercentDecode(plus=false) = %q", got)
	}
	if _, err := ParseURL("/relative"); err == nil {
		t.Fatal("expected relative URL error")
	}
	if _, ok := TryParseURL("https://example.com:99999/"); ok {
		t.Fatal("expected invalid port rejection")
	}
	if _, ok := TryParseURL("https://bücher.example/"); ok {
		t.Fatal("expected IDNA rejection")
	}
}

func TestURLFixtureVectors(t *testing.T) {
	f, err := os.Open(testDataPath("core/url_cases.tsv"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()

	unescape := func(text string) (string, bool) {
		if text == `\N` {
			return "", false
		}
		var out strings.Builder
		for i := 0; i < len(text); i++ {
			if text[i] == '\\' && i+3 < len(text) && text[i+1] == 'x' {
				v, _ := strconv.ParseUint(text[i+2:i+4], 16, 8)
				out.WriteByte(byte(v))
				i += 3
			} else {
				out.WriteByte(text[i])
			}
		}
		return out.String(), true
	}

	var peCount, pdCount, sCount, qCount int
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for sc.Scan() {
		cols := strings.Split(sc.Text(), "\t")
		if len(cols) == 0 {
			continue
		}
		switch cols[0] {
		case "PE":
			in, _ := unescape(cols[1])
			want, _ := unescape(cols[2])
			if got := PercentEncode(in); got != want {
				t.Fatalf("PercentEncode(%q) = %q, want %q", in, got, want)
			}
			peCount++
		case "PD":
			in, _ := unescape(cols[1])
			plus := cols[2] == "1"
			want, _ := unescape(cols[3])
			if got := PercentDecode(in, plus); got != want {
				t.Fatalf("PercentDecode(%q, %v) = %q, want %q", in, plus, got, want)
			}
			pdCount++
		case "S":
			want, _ := unescape(cols[1])
			var pairs []QueryPair
			for i := 2; i+1 < len(cols); i += 2 {
				k, _ := unescape(cols[i])
				v, _ := unescape(cols[i+1])
				pairs = append(pairs, QueryPair{Key: k, Value: v})
			}
			if got := FormURLEncode(pairs); got != want {
				t.Fatalf("FormURLEncode = %q, want %q", got, want)
			}
			sCount++
		case "Q":
			in, _ := unescape(cols[1])
			u, err := ParseURL(in)
			if err != nil {
				t.Fatalf("ParseURL(%q): %v", in, err)
			}
			got := u.QueryPairs()
			var want []QueryPair
			for i := 2; i+1 < len(cols); i += 2 {
				k, _ := unescape(cols[i])
				v, _ := unescape(cols[i+1])
				want = append(want, QueryPair{Key: k, Value: v})
			}
			if len(got) != len(want) {
				t.Fatalf("QueryPairs(%q) len=%d, want %d", in, len(got), len(want))
			}
			for i := range want {
				if got[i] != want[i] {
					t.Fatalf("QueryPairs(%q)[%d] = %+v, want %+v", in, i, got[i], want[i])
				}
			}
			qCount++
		}
	}
	t.Logf("url vectors: PE=%d PD=%d S=%d Q=%d", peCount, pdCount, sCount, qCount)
}
