package sap

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

// ---------------------------------------------------------------------------
// Fixtures recovered from /tmp/sap_step1_work/base/ (see tools/sap_step1_rsa_tail.py)
// ---------------------------------------------------------------------------

// 256B stack state table at guest 0x5000007fedf8 (base run), 64 x u32le.
var step1TestSeed64 = [256]byte{
	0x72, 0x87, 0xce, 0x87, 0x2d, 0x39, 0xc6, 0x09, 0x33, 0xc9, 0x05, 0xde, 0x8f, 0xd5, 0xd5, 0x61,
	0x68, 0x34, 0xed, 0x2e, 0x26, 0x8b, 0x86, 0x77, 0x8c, 0xb1, 0x0c, 0x1d, 0xa3, 0x7c, 0xfc, 0xa4,
	0x8e, 0x91, 0x3c, 0xb8, 0x79, 0x4a, 0x71, 0x4f, 0xd9, 0x25, 0x9a, 0x2e, 0xe8, 0x48, 0x86, 0x62,
	0x6e, 0xb4, 0xa1, 0xab, 0x0a, 0x2d, 0x56, 0x97, 0x99, 0xd7, 0x95, 0x45, 0xe0, 0x58, 0x51, 0x52,
	0x92, 0x47, 0xb8, 0xf0, 0x50, 0x80, 0xca, 0x21, 0xe3, 0x03, 0x03, 0xa8, 0x79, 0x47, 0x1b, 0x56,
	0xbb, 0x68, 0x9d, 0xc3, 0xf7, 0x21, 0xb4, 0x00, 0x5a, 0x8e, 0xa0, 0x74, 0x2a, 0x4f, 0x0b, 0xa2,
	0x74, 0xfe, 0x2d, 0x07, 0x1c, 0xc7, 0x20, 0xaa, 0xf7, 0x3e, 0x9b, 0x4f, 0x6a, 0xd3, 0x94, 0xfc,
	0x26, 0x07, 0xff, 0x4c, 0x0a, 0x27, 0x84, 0x3c, 0x54, 0x84, 0xed, 0xf7, 0x06, 0xdf, 0xe3, 0x5e,
	0x2f, 0xe8, 0x89, 0x19, 0x47, 0x2a, 0x1c, 0xe3, 0x2d, 0xbc, 0x1f, 0x7f, 0x4a, 0xfe, 0x43, 0x26,
	0x1e, 0x51, 0x5f, 0x86, 0x55, 0x17, 0xcc, 0xcd, 0xa3, 0x3d, 0x6b, 0x1c, 0xda, 0xce, 0xdf, 0x0c,
	0xc7, 0x14, 0xb3, 0x4f, 0x7b, 0xdd, 0x37, 0x91, 0xbb, 0x1a, 0x9d, 0xbc, 0x4a, 0x6b, 0x60, 0xc0,
	0xd0, 0x76, 0xc2, 0xe7, 0x65, 0xb8, 0x42, 0x9b, 0x26, 0x3c, 0xaa, 0x97, 0x49, 0x20, 0x08, 0x9d,
	0x37, 0xa1, 0x5c, 0x1f, 0xc8, 0x43, 0xb3, 0xd3, 0x5c, 0x28, 0x9b, 0x77, 0xdc, 0x7d, 0x13, 0xf6,
	0x2c, 0x53, 0x94, 0x00, 0x05, 0x69, 0x62, 0x00, 0xe5, 0x3f, 0xa2, 0xae, 0xc0, 0x52, 0x49, 0x82,
	0x40, 0x02, 0xf6, 0xdc, 0xaa, 0x8c, 0x48, 0x76, 0x31, 0x56, 0xb5, 0x94, 0x9a, 0xc0, 0xa9, 0x51,
	0x8c, 0x3a, 0x3b, 0xa2, 0x9a, 0x75, 0x3c, 0xd6, 0x8e, 0x1f, 0x41, 0x62, 0x75, 0x0b, 0xc3, 0xd5,
}

// tag16 source slice (guest 0x5000007ffaf0 + 0x124 .. 0x133).
var step1TestTag16 = [16]byte{
	0x40, 0x74, 0x20, 0x74, 0x21, 0x34, 0xc6, 0xbd,
	0x0a, 0xb2, 0xe1, 0x62, 0x63, 0x3c, 0xcc, 0x33,
}

// 48B pre-image buffer (guest 0x400000000d0e) in forward order idx 0..47.
var step1TestPre48 = [48]byte{
	173, 15, 30, 157, 235, 172, 11, 21, 217, 117, 77, 46, 220, 173, 107, 246,
	137, 65, 126, 220, 213, 60, 51, 203, 39, 156, 214, 81, 19, 69, 229, 147,
	143, 231, 47, 203, 147, 68, 54, 122, 254, 252, 156, 130, 65, 132, 85, 53,
}

// 48B rolling state column "w2" in forward order idx 0..47.
var step1TestW2 = [48]byte{
	108, 89, 108, 149, 45, 13, 47, 4, 161, 104, 73, 0, 181, 152, 254, 38,
	108, 89, 108, 149, 45, 13, 47, 4, 161, 104, 73, 0, 181, 152, 254, 38,
	108, 89, 108, 149, 45, 13, 47, 4, 161, 104, 73, 0, 181, 152, 254, 38,
}

// 5 x u32 state for field20. w3=0x2f is folded into the enc() mask (see
// analysis §7.3 -- equivalent to mask=0x5A on this sample); w5=0xffffffac,
// w6=0xa9.
var step1TestField20Words = [5]Step1Field20Word{
	{W13: 0x55b836ed, W5: 0xffffffac, W6: 0xa9},
	{W13: 0xd35ef2fc, W5: 0xffffffac, W6: 0xa9},
	{W13: 0x4d4b3f5c, W5: 0xffffffac, W6: 0xa9},
	{W13: 0xda74fa79, W5: 0xffffffac, W6: 0xa9},
	{W13: 0xe148ca70, W5: 0xffffffac, W6: 0xa9},
}

// Leaf certificate serial -- header bytes [2:10].
var step1TestSerial = [8]byte{0x4a, 0x74, 0x3f, 0xd1, 0x93, 0x3b, 0x63, 0x90}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

func step1LoadRequest(t *testing.T) []byte {
	t.Helper()
	p := filepath.Join("..", "..", "analysis", "samples", "setup-request.bin")
	b, err := os.ReadFile(p)
	if err != nil {
		t.Skipf("optional read setup-request.bin: %v", err)
	}
	if len(b) != 354 {
		t.Fatalf("setup-request.bin: want 354 bytes, got %d", len(b))
	}
	return b
}

func xor2DArray256(in [256]byte) [256]byte {
	var out [256]byte
	for i, b := range in {
		out[i] = b ^ 0x2D
	}
	return out
}

// ---------------------------------------------------------------------------
// enc() bijection property
// ---------------------------------------------------------------------------

func TestStep1EncByteBijection(t *testing.T) {
	seen := make(map[byte]byte, 256)
	for i := 0; i < 256; i++ {
		y := Step1EncByte(byte(i))
		if prev, dup := seen[y]; dup {
			t.Fatalf("Step1EncByte not injective: t=0x%02x and t=0x%02x both map to 0x%02x", prev, i, y)
		}
		seen[y] = byte(i)
	}
	// Round-trip every value through Step1DecByte.
	for i := 0; i < 256; i++ {
		y := Step1EncByte(byte(i))
		got := Step1DecByte(y)
		if got != byte(i) {
			t.Fatalf("Step1DecByte(Step1EncByte(0x%02x)) = 0x%02x", i, got)
		}
	}
}

// ---------------------------------------------------------------------------
// field256 round-trip + 0-diff against the captured request
// ---------------------------------------------------------------------------

func TestStep1Field256MatchesRequest(t *testing.T) {
	req := step1LoadRequest(t)

	raw := EncodeField256FromSeed64(step1TestSeed64)
	onWire := xor2DArray256(raw)

	want := req[10:266]
	if !bytes.Equal(onWire[:], want) {
		diff := 0
		for i := range onWire {
			if onWire[i] != want[i] {
				diff++
			}
		}
		t.Fatalf("field256 mismatch: %d / 256 bytes differ", diff)
	}

	// Bijection: decoding the raw (NOT the ^0x2d form) must return SEED64.
	gotSeed := DecodeSeed64FromField256(raw)
	if gotSeed != step1TestSeed64 {
		t.Fatalf("DecodeSeed64FromField256 did not invert EncodeField256FromSeed64")
	}
}

// ---------------------------------------------------------------------------
// field48 0-diff against the captured request
// ---------------------------------------------------------------------------

func TestStep1Field48MatchesRequest(t *testing.T) {
	req := step1LoadRequest(t)

	in := Step1Field48Inputs{
		Pre: step1TestPre48,
		W13: 0x00027422,
		W14: 0x7B,
		W2:  step1TestW2,
	}
	got := EncodeField48(in)
	want := req[286:334]
	if !bytes.Equal(got[:], want) {
		diff := 0
		for i := range got {
			if got[i] != want[i] {
				diff++
			}
		}
		t.Fatalf("field48 mismatch: %d / 48 bytes differ (got %x want %x)", diff, got, want)
	}
}

// ---------------------------------------------------------------------------
// field20 0-diff against the captured request
// ---------------------------------------------------------------------------

func TestStep1Field20MatchesRequest(t *testing.T) {
	req := step1LoadRequest(t)

	got := EncodeField20(step1TestField20Words)
	want := req[334:354]
	if !bytes.Equal(got[:], want) {
		t.Fatalf("field20 mismatch: got %x want %x", got, want)
	}
}

// ---------------------------------------------------------------------------
// Whole-message 354B reassembly and round-trip parse
// ---------------------------------------------------------------------------

func TestStep1WirePure(t *testing.T) {
	req := step1LoadRequest(t)

	// Header invariants.
	if req[0] != 0x01 || req[1] != 0x08 {
		t.Fatalf("bad header: %02x %02x", req[0], req[1])
	}
	if !bytes.Equal(req[282:286], []byte{0x00, 0x00, 0x00, 0x30}) {
		t.Fatalf("bad length prefix: %x", req[282:286])
	}

	// Re-derive every field from the pure-Go encoder.
	raw := EncodeField256FromSeed64(step1TestSeed64)
	field256 := xor2DArray256(raw)

	f48 := EncodeField48(Step1Field48Inputs{
		Pre: step1TestPre48,
		W13: 0x00027422,
		W14: 0x7B,
		W2:  step1TestW2,
	})

	f20 := EncodeField20(step1TestField20Words)

	built := BuildStep1Request(step1TestSerial, field256, step1TestTag16, f48, f20)

	if !bytes.Equal(built[:], req) {
		diff := 0
		for i := range built {
			if built[i] != req[i] {
				diff++
			}
		}
		t.Fatalf("full 354B reassembly: %d / 354 bytes differ", diff)
	}

	// Parse the captured request and confirm every parsed field matches the
	// independently-computed values.
	parsed, err := ParseStep1Request(req)
	if err != nil {
		t.Fatalf("ParseStep1Request: %v", err)
	}
	if parsed.Serial != step1TestSerial {
		t.Fatalf("parsed.Serial = %x, want %x", parsed.Serial, step1TestSerial)
	}
	if parsed.Field256 != field256 {
		t.Fatalf("parsed.Field256 mismatch")
	}
	if parsed.Tag16 != step1TestTag16 {
		t.Fatalf("parsed.Tag16 = %x, want %x", parsed.Tag16, step1TestTag16)
	}
	if parsed.Field48 != f48 {
		t.Fatalf("parsed.Field48 mismatch")
	}
	if parsed.Field20 != f20 {
		t.Fatalf("parsed.Field20 mismatch")
	}

	// Parse -> Build round trip is byte-identical.
	rebuilt := BuildStep1Request(parsed.Serial, parsed.Field256, parsed.Tag16, parsed.Field48, parsed.Field20)
	if !bytes.Equal(rebuilt[:], req) {
		t.Fatalf("parse->build round trip is not byte-identical")
	}
}

func TestStep1ParseRejectsBadInput(t *testing.T) {
	if _, err := ParseStep1Request(nil); err == nil {
		t.Fatalf("ParseStep1Request(nil) should error")
	}
	if _, err := ParseStep1Request(make([]byte, 353)); err == nil {
		t.Fatalf("ParseStep1Request(353B) should error")
	}
	req := step1LoadRequest(t)
	bad := append([]byte(nil), req...)
	bad[0] = 0x02
	if _, err := ParseStep1Request(bad); err == nil {
		t.Fatalf("ParseStep1Request should reject bad header byte 0")
	}
	bad2 := append([]byte(nil), req...)
	bad2[285] = 0x31
	if _, err := ParseStep1Request(bad2); err == nil {
		t.Fatalf("ParseStep1Request should reject bad length prefix")
	}
}
