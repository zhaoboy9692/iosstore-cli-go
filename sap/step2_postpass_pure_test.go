package sap

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"testing"
)

// Expected SHA-256 of each post-pass heap block, recorded from
// tools/sap_step2_pure.py --selftest (which is byte-for-byte 0-diff
// against the captured heap_after.bin / mem_events.bin).
const (
	step2PostKey               = 0x95CB2148
	step2PostExpectBF0SHA      = "f119977599804cb607541fd0f7ef62fb87983e8368488e3cbc7ea432b9f62e18"
	step2PostExpectE30SHA      = "4f2a812339a3b106daf315d46860b3f8de89fc77b1f859fc5bdf562d06ab7366"
	step2PostExpectA80SHA      = "f218763972d4facb1cdc83e988acbc840303100dac54d5c5d5d11225154c94b0"
	step2PostExpectAB0PreSHA   = "2cc568452564d35ceb1f4c418b795cb0fe8f891d1056d6c33d67a12353c697aa"
	step2PostExpectAB0LateSHA  = "57a5c2cb90115888b39bedd0e852039287cb14cb76ceb7a8138131a84d37feda"
	step2PostExpectAC0SHA      = "ec1de2e6d049f0e2720455d6c5b88d907d37bb18855f84defd61047b0ed75c90"
	step2PostExpectDec1248SHA  = "6e3070a821bb7001e736ede3360336767c8ed81a49d845c9fe45410cb43791ea"
)

func step2PostSHA256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func TestStep2PostPassPure(t *testing.T) {
	reply := readFixture(t, "setup-reply.bin")
	if len(reply) != Step2ReplyTotalLen {
		t.Fatalf("setup-reply.bin length = %d, want %d", len(reply), Step2ReplyTotalLen)
	}

	res, err := UnpackSetupReplyPostPass(reply, step2PostKey)
	if err != nil {
		t.Fatalf("UnpackSetupReplyPostPass: %v", err)
	}

	cases := []struct {
		name string
		got  []byte
		want string
	}{
		{"BF0", res.BF0[:], step2PostExpectBF0SHA},
		{"E30", res.E30[:], step2PostExpectE30SHA},
		{"A80", res.A80[:], step2PostExpectA80SHA},
		{"AB0Pre", res.AB0Pre[:], step2PostExpectAB0PreSHA},
		{"AB0Late", res.AB0Late[:], step2PostExpectAB0LateSHA},
		{"AC0", res.AC0[:], step2PostExpectAC0SHA},
		{"Dec1248", res.Dec1248[:], step2PostExpectDec1248SHA},
	}
	for _, c := range cases {
		got := step2PostSHA256Hex(c.got)
		if got != c.want {
			t.Errorf("%s sha256 = %s, want %s", c.name, got, c.want)
		}
	}

	// AC0 must be exactly trailer ^ 0x2D.
	trailer := reply[21+Step2PayloadLen:]
	for j := 0; j < Step2ReplyTrailerLen; j++ {
		if res.AC0[j] != trailer[j]^0x2D {
			t.Errorf("AC0[%d] = %#x, want %#x", j, res.AC0[j], trailer[j]^0x2D)
			break
		}
	}

	// Dec1248 must be 256-period.
	for i := 0; i < step2PostDecLen; i++ {
		if res.Dec1248[i] != res.Dec1248[i%256] {
			t.Errorf("Dec1248 not 256-period at %d: %#x vs %#x",
				i, res.Dec1248[i], res.Dec1248[i%256])
			break
		}
	}

	// Deterministic re-run produces identical bytes.
	res2, err := UnpackSetupReplyPostPass(reply, step2PostKey)
	if err != nil {
		t.Fatalf("UnpackSetupReplyPostPass second call: %v", err)
	}
	if !bytes.Equal(res.BF0[:], res2.BF0[:]) ||
		!bytes.Equal(res.E30[:], res2.E30[:]) ||
		!bytes.Equal(res.A80[:], res2.A80[:]) ||
		!bytes.Equal(res.AB0Pre[:], res2.AB0Pre[:]) ||
		!bytes.Equal(res.AB0Late[:], res2.AB0Late[:]) ||
		!bytes.Equal(res.AC0[:], res2.AC0[:]) ||
		!bytes.Equal(res.Dec1248[:], res2.Dec1248[:]) {
		t.Fatalf("UnpackSetupReplyPostPass not deterministic")
	}
}

func TestStep2PostPassDeriveDirect(t *testing.T) {
	reply := readFixture(t, "setup-reply.bin")
	payload := reply[21 : 21+Step2PayloadLen]
	trailer := reply[21+Step2PayloadLen:]

	p1, err := Step2Pass1(payload)
	if err != nil {
		t.Fatalf("Step2Pass1: %v", err)
	}
	p2, err := Step2Pass2CBC(p1)
	if err != nil {
		t.Fatalf("Step2Pass2CBC: %v", err)
	}
	p3, err := Step2Pass3(p2)
	if err != nil {
		t.Fatalf("Step2Pass3: %v", err)
	}

	res, err := DeriveStep2PostPass(p3, trailer, step2PostKey)
	if err != nil {
		t.Fatalf("DeriveStep2PostPass: %v", err)
	}
	if got := step2PostSHA256Hex(res.BF0[:]); got != step2PostExpectBF0SHA {
		t.Errorf("BF0 sha256 = %s, want %s", got, step2PostExpectBF0SHA)
	}
	if got := step2PostSHA256Hex(res.Dec1248[:]); got != step2PostExpectDec1248SHA {
		t.Errorf("Dec1248 sha256 = %s, want %s", got, step2PostExpectDec1248SHA)
	}
}

func TestStep2PostPassBadLengths(t *testing.T) {
	goodP3 := make([]byte, Step2PayloadLen)
	goodTrailer := make([]byte, Step2ReplyTrailerLen)

	cases := []struct {
		name    string
		p3      []byte
		trailer []byte
	}{
		{"nil p3", nil, goodTrailer},
		{"nil trailer", goodP3, nil},
		{"short p3", make([]byte, Step2PayloadLen-1), goodTrailer},
		{"long p3", make([]byte, Step2PayloadLen+1), goodTrailer},
		{"short trailer", goodP3, make([]byte, Step2ReplyTrailerLen-1)},
		{"long trailer", goodP3, make([]byte, Step2ReplyTrailerLen+1)},
		{"zero-length both", nil, nil},
	}
	for _, c := range cases {
		if _, err := DeriveStep2PostPass(c.p3, c.trailer, step2PostKey); err == nil {
			t.Errorf("%s: expected error, got nil", c.name)
		}
	}
}

func TestStep2PostPassUnpackBadReply(t *testing.T) {
	reply := readFixture(t, "setup-reply.bin")

	cases := []struct {
		name  string
		reply []byte
	}{
		{"nil", nil},
		{"empty", []byte{}},
		{"short", reply[:Step2ReplyTotalLen-1]},
		{"long", append(append([]byte(nil), reply...), 0x00)},
		{"only header", reply[:21]},
	}
	for _, c := range cases {
		if _, err := UnpackSetupReplyPostPass(c.reply, step2PostKey); err == nil {
			t.Errorf("%s: expected error, got nil", c.name)
		}
	}

	// Bad magic.
	badMagic := append([]byte(nil), reply...)
	badMagic[0] = 0x03
	if _, err := UnpackSetupReplyPostPass(badMagic, step2PostKey); err == nil {
		t.Errorf("bad magic: expected error, got nil")
	}

	// Bad inner length field.
	badLen := append([]byte(nil), reply...)
	badLen[17], badLen[18], badLen[19], badLen[20] = 0, 0, 0, 0
	if _, err := UnpackSetupReplyPostPass(badLen, step2PostKey); err == nil {
		t.Errorf("bad length field: expected error, got nil")
	}

	// Bad trailer magic.
	badTrailerMagic := append([]byte(nil), reply...)
	badTrailerMagic[21+Step2PayloadLen] = 0x02
	if _, err := UnpackSetupReplyPostPass(badTrailerMagic, step2PostKey); err == nil {
		t.Errorf("bad trailer magic: expected error, got nil")
	}
}
