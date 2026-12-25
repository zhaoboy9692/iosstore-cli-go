package core

import (
	"bytes"
	"fmt"
	"math"
	"os"
	"strings"
	"testing"
)

func dumpPlistLines(p Plist, depth int, out *strings.Builder) {
	pad := strings.Repeat("  ", depth)
	line := func(text string) {
		if out.Len() > 0 {
			out.WriteByte('\n')
		}
		out.WriteString(pad)
		out.WriteString(text)
	}
	switch p.Type() {
	case PlistDictType:
		line(fmt.Sprintf("dict %d", len(p.dict)))
		for _, m := range p.dict {
			out.WriteByte('\n')
			out.WriteString(pad)
			out.WriteString("  key ")
			out.WriteString(JSONQuote(m.Key))
			dumpPlistLines(m.Value, depth+1, out)
		}
	case PlistArrayType:
		line(fmt.Sprintf("array %d", len(p.arr)))
		for _, item := range p.arr {
			dumpPlistLines(item, depth+1, out)
		}
	case PlistString:
		line("string " + JSONQuote(p.s))
	case PlistInteger:
		line(fmt.Sprintf("int %d", p.i))
	case PlistReal:
		line(fmt.Sprintf("real %016x", math.Float64bits(p.f)))
	case PlistBool:
		if p.b {
			line("bool true")
		} else {
			line("bool false")
		}
	case PlistData:
		line("data " + HexLower(p.data))
	case PlistDate:
		line(fmt.Sprintf("date %s %016x", p.ToJSON().Str(""), math.Float64bits(p.date.SecondsSince2001)))
	case PlistUID:
		line(fmt.Sprintf("uid %d", p.uid))
	}
}

func dumpPlist(p Plist) string {
	var out strings.Builder
	dumpPlistLines(p, 0, &out)
	return out.String()
}

func TestPlistXMLAndBinaryRoundTrip(t *testing.T) {
	p := PlistDictValue(
		PlistMember{Key: "Author", Value: PlistStringValue("William Shakespeare")},
		PlistMember{Key: "Lines", Value: PlistArrayValue(PlistStringValue("It is a tale"), PlistDataValue([]byte{0, 1, 2}))},
		PlistMember{Key: "Empty", Value: PlistArrayValue()},
		PlistMember{Key: "EmptyDict", Value: PlistDictValue()},
		PlistMember{Key: "EmptyData", Value: PlistDataValue(nil)},
		PlistMember{Key: "Height", Value: PlistRealValue(1.6)},
		PlistMember{Key: "Comment", Value: PlistStringValue("2 < 3 & 'q' \"d\"\r\n")},
		PlistMember{Key: "Birthdate", Value: PlistDateFromApple(-619446474.0)},
		PlistMember{Key: "IsTrue", Value: PlistBoolValue(true)},
		PlistMember{Key: "Count", Value: PlistIntValue(42)},
		PlistMember{Key: "Neg", Value: PlistIntValue(-1234567890123)},
		PlistMember{Key: "Unicode", Value: PlistStringValue("中文😀")},
	)

	xmlBytes, err := p.ToXML()
	if err != nil {
		t.Fatal(err)
	}
	parsedXML, err := ParsePlist(xmlBytes)
	if err != nil {
		t.Fatal(err)
	}
	if !parsedXML.Equal(p) {
		t.Fatalf("XML roundtrip mismatch:\n got:\n%s\n want:\n%s", dumpPlist(parsedXML), dumpPlist(p))
	}

	binBytes := p.ToBinary()
	parsedBin, err := ParsePlist(binBytes)
	if err != nil {
		t.Fatal(err)
	}
	if parsedBin.StringOrInt("Author") != "William Shakespeare" ||
		parsedBin.StringOrInt("Count") != "42" ||
		parsedBin.StringOrInt("Unicode") != "中文😀" {
		t.Fatalf("binary roundtrip mismatch: %s", dumpPlist(parsedBin))
	}
}

func TestPlistJSONBridgeAndLargeData(t *testing.T) {
	j, err := ParseJSON(`{"a":1,"b":true,"c":[1.5,"hi"],"d":{"nested":-7}}`)
	if err != nil {
		t.Fatal(err)
	}
	p, err := PlistFromJSON(j)
	if err != nil {
		t.Fatal(err)
	}
	back := p.ToJSON()
	if !back.Equal(j) {
		t.Fatalf("JSON bridge mismatch: got %s want %s", back.Dump(), j.Dump())
	}

	// 大数组与 4 字节引用/偏移
	items := make(PlistArray, 70000)
	for i := range items {
		items[i] = PlistIntValue(int64(i * 3))
	}
	bin := Plist{typ: PlistArrayType, arr: items}.ToBinary()
	parsed, err := ParsePlistBinary(bin)
	if err != nil {
		t.Fatal(err)
	}
	arr, ok := parsed.AsArray()
	if !ok || len(arr) != 70000 {
		t.Fatalf("large array len=%d", len(arr))
	}
	if v, ok := arr[69999].AsInteger(); !ok || v != 209997 {
		t.Fatalf("arr[69999] = %d, %v", v, ok)
	}

	// 大数据
	big := make([]byte, 70000)
	for i := range big {
		big[i] = byte(i * 31)
	}
	dp := PlistDictValue(PlistMember{Key: "data", Value: PlistDataValue(big)})
	dBack, err := ParsePlistBinary(dp.ToBinary())
	if err != nil {
		t.Fatal(err)
	}
	if got, ok := dBack.Get("data").AsData(); !ok || !bytes.Equal(got, big) {
		t.Fatal("large data binary roundtrip failed")
	}
	dx, err := dp.ToXML()
	if err != nil {
		t.Fatal(err)
	}
	dxBack, err := ParsePlistXML(dx)
	if err != nil {
		t.Fatal(err)
	}
	if got, ok := dxBack.Get("data").AsData(); !ok || !bytes.Equal(got, big) {
		t.Fatal("large data XML roundtrip failed")
	}
}

func TestPlistJSONCasesFixture(t *testing.T) {
	raw, err := os.ReadFile(testDataPath("core/plist/json_cases.json"))
	if err != nil {
		t.Fatal(err)
	}
	cases, err := ParseJSON(string(raw))
	if err != nil {
		t.Fatal(err)
	}
	arr, _ := cases.AsArray()
	checked := 0
	for _, item := range arr {
		dumpVal := item.GetValue("dump")
		if dumpVal.IsNull() {
			continue
		}
		wantDump := dumpVal.Str("")
		if strings.Contains(wantDump, "18446744073709551615") {
			continue
		}
		j, err := ParseJSON(item.GetValue("json").Str(""))
		if err != nil {
			t.Fatal(err)
		}
		p, err := PlistFromJSON(j)
		if err != nil {
			t.Fatalf("%s: PlistFromJSON failed: %v", item.GetValue("name").Str(""), err)
		}
		if got := dumpPlist(p); got != wantDump {
			t.Fatalf("%s: dump mismatch\ngot:\n%s\nwant:\n%s", item.GetValue("name").Str(""), got, wantDump)
		}
		checked++
	}
	if checked == 0 {
		t.Fatal("no plist json_cases checked")
	}
	t.Logf("plist json_cases matched: %d", checked)
}
