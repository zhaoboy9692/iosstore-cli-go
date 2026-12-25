package sap

import (
	"bytes"
	"encoding/binary"
	"os"
	"reflect"
	"testing"
)

const (
	signatureSamplePath  = "../../analysis/samples/signature.bin"
	setupReplySamplePath = "../../analysis/samples/setup-reply.bin"
)

func TestSignEnvelopePureSampleRoundTrip(t *testing.T) {
	raw, err := os.ReadFile(signatureSamplePath)
	if err != nil {
		t.Skipf("optional read signature sample: %v", err)
	}
	if len(raw) != 501 {
		t.Fatalf("signature sample length = %d, want 501", len(raw))
	}

	env, err := ParseSignEnvelope(raw)
	if err != nil {
		t.Fatalf("ParseSignEnvelope: %v", err)
	}
	if env.Version != 2 {
		t.Errorf("Version = %d, want 2", env.Version)
	}
	if len(env.Blob2) != 256 || len(env.Blob3) != 25 || len(env.Blob4) != 159 {
		t.Errorf("blob lengths = (%d, %d, %d), want (256, 25, 159)",
			len(env.Blob2), len(env.Blob3), len(env.Blob4))
	}
	if env.PaddingLen != 7 {
		t.Errorf("PaddingLen = %d, want 7", env.PaddingLen)
	}
	if got := binary.BigEndian.Uint32(raw[33:37]); got != 464 {
		t.Errorf("body length = %d, want 464", got)
	}
	if !bytes.Equal(raw[len(raw)-env.PaddingLen:], make([]byte, env.PaddingLen)) {
		t.Error("sample padding is not all zero")
	}

	rebuilt, err := BuildSignEnvelope(*env)
	if err != nil {
		t.Fatalf("BuildSignEnvelope: %v", err)
	}
	if !bytes.Equal(rebuilt, raw) {
		t.Fatalf("501-byte sample rebuild differs: got %d bytes, want %d", len(rebuilt), len(raw))
	}

	reparsed, err := ParseSignEnvelope(rebuilt)
	if err != nil {
		t.Fatalf("parse rebuilt sample: %v", err)
	}
	if !reflect.DeepEqual(reparsed, env) {
		t.Errorf("round-trip envelope = %#v, want %#v", reparsed, env)
	}
}

func TestSignEnvelopePureBlob4FromReply(t *testing.T) {
	signature, err := os.ReadFile(signatureSamplePath)
	if err != nil {
		t.Skipf("optional read signature sample: %v", err)
	}
	reply, err := os.ReadFile(setupReplySamplePath)
	if err != nil {
		t.Fatalf("read setup-reply sample: %v", err)
	}

	env, err := ParseSignEnvelope(signature)
	if err != nil {
		t.Fatalf("ParseSignEnvelope: %v", err)
	}
	blob4, err := ExtractBlob4FromReply(reply)
	if err != nil {
		t.Fatalf("ExtractBlob4FromReply: %v", err)
	}
	if len(blob4) != 159 {
		t.Fatalf("blob4 length = %d, want 159", len(blob4))
	}
	if !bytes.Equal(blob4, env.Blob4) {
		t.Error("reply trailer differs from signature blob4")
	}

	blob4[0] ^= 0xff
	if bytes.Equal(blob4, reply[len(reply)-159:]) {
		t.Error("ExtractBlob4FromReply aliases the reply buffer")
	}
	if _, err := ExtractBlob4FromReply(make([]byte, 158)); err == nil {
		t.Error("ExtractBlob4FromReply accepted a short reply")
	}
}

func TestSignEnvelopePureVariableBlob3Padding(t *testing.T) {
	var nonce, tag [16]byte
	for i := range nonce {
		nonce[i] = byte(i)
		tag[i] = byte(i + 16)
	}
	blob2 := makePattern(256, 0x20)
	blob4 := makePattern(159, 0x80)

	for blob3Len := 0; blob3Len <= 64; blob3Len++ {
		t.Run(testPaddingName(blob3Len), func(t *testing.T) {
			blob3 := makePattern(blob3Len, 0x40)
			wantPadding := (-blob3Len) & 15
			env := SignEnvelope{
				Version: 2,
				Nonce:   nonce,
				Tag:     tag,
				Blob2:   blob2,
				Blob3:   blob3,
				Blob4:   blob4,
			}
			raw, err := BuildSignEnvelope(env)
			if err != nil {
				t.Fatalf("BuildSignEnvelope: %v", err)
			}
			wantBodyLen := 17 + len(blob2) + len(blob3) + len(blob4) + wantPadding
			if got, want := len(raw), 37+wantBodyLen; got != want {
				t.Fatalf("envelope length = %d, want %d", got, want)
			}
			if got := int(binary.BigEndian.Uint32(raw[33:37])); got != wantBodyLen {
				t.Errorf("encoded body length = %d, want %d", got, wantBodyLen)
			}
			if wantPadding > 0 && !bytes.Equal(raw[len(raw)-wantPadding:], make([]byte, wantPadding)) {
				t.Errorf("last %d bytes are not zero padding", wantPadding)
			}

			parsed, err := ParseSignEnvelope(raw)
			if err != nil {
				t.Fatalf("ParseSignEnvelope: %v", err)
			}
			if parsed.PaddingLen != wantPadding {
				t.Errorf("PaddingLen = %d, want %d", parsed.PaddingLen, wantPadding)
			}
			env.PaddingLen = wantPadding
			if !reflect.DeepEqual(parsed, &env) {
				t.Errorf("round-trip envelope = %#v, want %#v", parsed, &env)
			}
		})
	}

	for _, test := range []struct {
		blob3Len int
		padding  int
	}{{25, 7}, {30, 2}} {
		env := SignEnvelope{
			Version: 2,
			Nonce:   nonce,
			Tag:     tag,
			Blob2:   blob2,
			Blob3:   make([]byte, test.blob3Len),
			Blob4:   blob4,
		}
		raw, err := BuildSignEnvelope(env)
		if err != nil {
			t.Fatalf("BuildSignEnvelope(blob3=%d): %v", test.blob3Len, err)
		}
		if len(raw) != 501 {
			t.Errorf("blob3=%d: envelope length = %d, want 501", test.blob3Len, len(raw))
		}
		parsed, err := ParseSignEnvelope(raw)
		if err != nil {
			t.Fatalf("ParseSignEnvelope(blob3=%d): %v", test.blob3Len, err)
		}
		if parsed.PaddingLen != test.padding {
			t.Errorf("blob3=%d: PaddingLen = %d, want %d", test.blob3Len, parsed.PaddingLen, test.padding)
		}
	}
}

func TestSignEnvelopePureRejectsMalformedInput(t *testing.T) {
	raw, err := os.ReadFile(signatureSamplePath)
	if err != nil {
		t.Skipf("optional read signature sample: %v", err)
	}

	tests := []struct {
		name   string
		mutate func([]byte) []byte
	}{
		{"outer version", func(b []byte) []byte { b[0] = 1; return b }},
		{"truncated", func(b []byte) []byte { return b[:len(b)-1] }},
		{"trailing byte", func(b []byte) []byte {
			b = append(b, 0)
			return b
		}},
		{"unaligned body", func(b []byte) []byte { binary.BigEndian.PutUint32(b[33:37], 463); return b }},
		{"inner version", func(b []byte) []byte { b[37] = 2; return b }},
		{"field one", func(b []byte) []byte { binary.BigEndian.PutUint32(b[38:42], 2); return b }},
		{"truncated blob", func(b []byte) []byte { binary.BigEndian.PutUint32(b[42:46], 0xffffffff); return b }},
		{"wrong blob2 size", func(b []byte) []byte { binary.BigEndian.PutUint32(b[42:46], 255); return b }},
		{"nonzero padding", func(b []byte) []byte { b[len(b)-1] = 1; return b }},
		{"nonminimal padding", func(b []byte) []byte {
			b = append(b, make([]byte, 16)...)
			binary.BigEndian.PutUint32(b[33:37], uint32(len(b)-37))
			return b
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			mutated := test.mutate(bytes.Clone(raw))
			if _, err := ParseSignEnvelope(mutated); err == nil {
				t.Error("ParseSignEnvelope accepted malformed input")
			}
		})
	}

	valid, err := ParseSignEnvelope(raw)
	if err != nil {
		t.Fatalf("ParseSignEnvelope: %v", err)
	}
	buildTests := []struct {
		name string
		env  SignEnvelope
	}{
		{"wrong version", func() SignEnvelope { e := *valid; e.Version = 3; return e }()},
		{"short blob2", func() SignEnvelope { e := *valid; e.Blob2 = e.Blob2[:255]; return e }()},
		{"short blob4", func() SignEnvelope { e := *valid; e.Blob4 = e.Blob4[:158]; return e }()},
		{"wrong padding", func() SignEnvelope { e := *valid; e.PaddingLen = 6; return e }()},
	}
	for _, test := range buildTests {
		t.Run(test.name, func(t *testing.T) {
			if _, err := BuildSignEnvelope(test.env); err == nil {
				t.Error("BuildSignEnvelope accepted invalid input")
			}
		})
	}
}

func makePattern(n int, start byte) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = start + byte(i)
	}
	return b
}

func testPaddingName(blob3Len int) string {
	const digits = "0123456789"
	if blob3Len < 10 {
		return "blob3_" + string(digits[blob3Len])
	}
	return "blob3_" + string(digits[blob3Len/10]) + string(digits[blob3Len%10])
}
