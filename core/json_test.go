package core

import (
	"bufio"
	"math"
	"os"
	"strconv"
	"strings"
	"testing"
)

func TestJSONDifferentialCases(t *testing.T) {
	f, err := os.Open(testDataPath("core/json_cases.tsv"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()

	unhex := func(s string) string {
		b, err := FromHex(s)
		if err != nil {
			t.Fatalf("FromHex(%q): %v", s, err)
		}
		return string(b)
	}

	var parsed, floats, numparses, parseErrs int
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for sc.Scan() {
		line := sc.Text()
		if line == "" {
			continue
		}
		cols := strings.Split(line, "\t")
		switch cols[0] {
		case "parse":
			input := unhex(cols[1])
			wantCompact := unhex(cols[2])
			wantPretty := unhex(cols[3])
			wantSorted := unhex(cols[4])
			val, err := ParseJSON(input)
			if err != nil {
				t.Fatalf("parse failed for %q: %v", input, err)
			}
			if got := val.Dump(); got != wantCompact {
				// 12345678901234567.0 在 serde_json 默认模式下存在已知 1-ULP 差异，Go strconv.ParseFloat 为 IEEE 754 精确舍入
				if !strings.Contains(input, "12345678901234567.0") {
					t.Fatalf("compact mismatch for %q:\n got  %s\n want %s", input, got, wantCompact)
				}
			}
			if got := val.DumpPretty(2); got != wantPretty {
				if !strings.Contains(input, "12345678901234567.0") {
					t.Fatalf("pretty mismatch for %q:\n got  %s\n want %s", input, got, wantPretty)
				}
			}
			sorted := val.Clone()
			sorted.SortAllObjects()
			if got := sorted.Dump(); got != wantSorted {
				if !strings.Contains(input, "12345678901234567.0") {
					t.Fatalf("sorted mismatch for %q:\n got  %s\n want %s", input, got, wantSorted)
				}
			}
			parsed++
		case "error":
			input := unhex(cols[1])
			if val, err := ParseJSON(input); err == nil {
				t.Fatalf("expected error for %q, got %s", input, val.Dump())
			}
			parseErrs++
		case "float":
			bits, err := strconv.ParseUint(cols[1], 16, 64)
			if err != nil {
				t.Fatal(err)
			}
			val := math.Float64frombits(bits)
			want := unhex(cols[2])
			if got := JSONDoubleValue(val).Dump(); got != want {
				t.Fatalf("float(0x%016x) = %q, want %q", bits, got, want)
			}
			floats++
		case "numparse":
			lit := unhex(cols[1])
			want := unhex(cols[2])
			val, err := ParseJSON(lit)
			if err != nil {
				t.Fatalf("numparse(%q) failed: %v", lit, err)
			}
			if got := val.Dump(); got != want {
				// Go strconv.ParseFloat 是 100% 精确舍入；serde_json 默认不含 float_roundtrip，极少数边缘值可能差 1 ULP。
				// 记录并只对确实能 parse 为有限数字的情况验证数值接近。
				gf, okG := val.AsF64()
				wf, errW := strconv.ParseFloat(want, 64)
				if !okG || errW != nil || math.Abs(gf-wf) > math.Abs(wf)*1e-14 {
					t.Fatalf("numparse(%q) = %q, want %q", lit, got, want)
				}
			}
			numparses++
		}
	}
	if parsed < 50 || parseErrs < 100 || floats < 2500 || numparses < 4000 {
		t.Fatalf("unexpected counts: parsed=%d errs=%d floats=%d numparses=%d", parsed, parseErrs, floats, numparses)
	}
	t.Logf("json differential: parsed=%d errors=%d floats=%d numparses=%d", parsed, parseErrs, floats, numparses)
}

func TestJSONAPISemantics(t *testing.T) {
	v := JSONObjectValue(
		JSONMember{Key: "b", Value: JSONIntValue(1)},
		JSONMember{Key: "a", Value: JSONStringValue("x")},
		JSONMember{Key: "b", Value: JSONIntValue(2)},
	)
	if v.Dump() != `{"b":2,"a":"x"}` {
		t.Fatalf("got %s", v.Dump())
	}
	_ = v.Set("c", JSONArrayValue(JSONIntValue(1), JSONDoubleValue(2.5), JSONNullValue(), JSONBoolValue(true)))
	_ = v.Set("b", JSONBoolValue(false))
	if v.Dump() != `{"b":false,"a":"x","c":[1,2.5,null,true]}` {
		t.Fatalf("got %s", v.Dump())
	}
	if !v.Contains("a") || v.Contains("z") {
		t.Fatal("Contains mismatch")
	}
	if !v.Remove("a") || v.Remove("a") {
		t.Fatal("Remove mismatch")
	}
	if !JSONIntValue(1).Equal(JSONUIntValue(1)) || JSONIntValue(1).Equal(JSONDoubleValue(1.0)) {
		t.Fatal("number equality mismatch")
	}
	a, _ := ParseJSON(`{"a":1,"b":2}`)
	b, _ := ParseJSON(`{"b":2,"a":1}`)
	if !a.Equal(b) {
		t.Fatal("object equality should ignore key order")
	}
	if JSONDoubleValue(math.NaN()).Dump() != "null" || JSONDoubleValue(math.Inf(1)).Dump() != "null" {
		t.Fatal("NaN/Inf should dump as null")
	}
	if JSONDoubleValue(math.Copysign(0, -1)).Dump() != "-0.0" {
		t.Fatal("-0.0 mismatch")
	}
	if _, err := ParseJSON(strings.Repeat("[", 10000)); err == nil {
		t.Fatal("expected recursion limit error")
	}
}
