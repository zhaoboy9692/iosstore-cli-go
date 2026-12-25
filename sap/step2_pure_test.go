package sap

import (
	"bytes"
	"crypto/aes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"strings"
	"sync"
	"testing"
)

const (
	step2ExpectedG0         = "400ce0f6b6000aa8ed556f1e5d106296"
	step2ExpectedGSeq       = "9414f17a14b8dcc7617925797d260708"
	step2ExpectedG0XORIV    = "180c905cd6a31dfc13a92cab467576f6"
	step2ExpectedGSeqXORIV  = "cc1481d0741bcb939f8566cc66431368"
	step2ExpectedPass1SHA   = "d0bc2d0354c25e03f306be0ead23a37411787adcb9be616275eecdadcec82d61"
	step2ExpectedPass2SHA   = "3094034e9d84a0aa68bdd7fd853563b4b6778370c3800d7e9c8897e30a61d46d"
	step2ExpectedPayloadSHA = "5cc1dab3472dbc65554d034e210761ba2f3d75fd90ad848b99fb7a75b4c46376"
	step2ExpectedPass3SHA   = "919b505d7a80f92c29566a89470eb14bdc0c860d558e0fa52c231aa0854103a1"
)

// Fixtures from tools/sap_pass2_aes_extract.py --selftest.
const step2TestPass1B64 = `
T05vxUGDPdx644PU3F8rUc6hrBW+56ThIv8Lvy8CCRMONyyqpjNXgLF4xKcRmzgaqxGHTYSjHOsfxt4z3nlTZGdiARcmW7jgXxcF
SYhoW/LcP078E+IcKHQM+y4OHESF//sczgQZbWfswgdNt0pRZ2zWUV0AYzO9IPrzxCXNKoVh7s4gWM2OHVe1OP0M78OewXkzE7WH
jh7uoZcN607PKoGd5dRSvKz9oatwrjNFyiksI5wnky+WKw5R2m1KdFvtGsshmaYwVWUJXoY+Pz8WchIBH49gKlQpVFr+rY1GrlGa
6deT1vPm8FM0+1hmdsfX8zKpeGEfP4USQDJg/L1t8pSqY9HJSLQLf1Jcz4nh0GzJFaXB1Tg2hhDz3H8HazgTOkKrBo7apPcwWE+P
uHsWdc1yX4IRB7YP69yYpItOtsifcpiZp5K2hZiI1M/Ea1ugWKPDJjeIXbNGhlNm80o0T+bbigMiRkvuR+prRCHCY0VZf037qE8x
zNylLSQmY4hQfkwVLy/XxkgSCuTrNGqa1tpzSksl40jufA/ydB4eskfcYfFUZv0WzQdsi4KIzF0W/L1cjfNuJf/20x7RV91UcSf0
ljfD4yxx+GQ6sPmCqb0AyRkUHS2mgX2wqwipc7IcXCaqgQyqw/Z5GJkskVTN8Hs6B1LuqX3zWwZQY+gnxT30Pw6Lsy9wufw0Jiil
V7wZ812k50KRGbGMYZqcfNp77vH4KgY9qDwZrUloTYHYDa7rcBMAfXFOHOXM5KxrK/wgw+B8CZBBjhkxWTdVSjyvhWOaNf1AYqav
nBZfS6Hb3EsQolBweD0E7ItJiLOEDEKieZmSxFA6LA6drjkovuGCeNNnuzxN+uyWLqyTsJIh3B5yXm3su1iaUwPjrYgLokoxa1BT
PFWZ6m+pKO9L9O7naayKaDIGKKPq6eL0/XsnzJF2J80mh5Pd49r6qpJt2V6aJv76CH+mbbSNz7s/m5mCVg6J0dqutlLwF2M0oB8q
sr+DUyC8i78XZQe8QywpzS7V6m1YexX0nOEk83/aFP9KoHsnYrc614XwHUO40rJnFAOvpsxvS0ZHEMkhuzZZA8+EjCLb20QGNGet
H+RgjssMr+k3BEpd5c8FBsQwJqycxYRZJ6LggtaJ8gAAqhToGKWpCwS8zvOHJVl0h6fp3iB+uxSXZrrP8UYNTz1WQ+bUQq8i/4Kp
ScSmvkiO+podiw/R8eA4d2HZD6Ytz/Oip/gSCbo+rTOnXmwFdBN1Ol7oBtTrEITZtgNf0KOuX15o8werRCeSpIOSW7W/V8tFU24s
GPJOBKIao96bdGQ65+P7nq+BG2DfXO7fsqmRejnYt8DoTMaIoGntKE9XlEOGZE364SctLPROBy+OBmC4Kek1igFqDdiGd8UQ0fqf
jxiHSBtNCo6EtTRz37JlaWnMbhn9e197QUSaQH6kgpo3j9oH/ra8FhWC93pKcdNPxwrP/cA9P9zTBEPlFabhKINidkW3Jg/CeaIj
n23BEr2ZjkNdHF67+AUdq9RQcFh4NjvXUc79g9b4qH+8cjZ909FvZDeZ3ks0CrQiI0DifT5iVTKAvwzWJG4MYT+eQFQpzE4V8tXb
JxZry9m3jAoGiNzsSldAfrWET7McUgBrBha4Mt4d8B+ye30aNEMxq3kN+UaG80Mg
`

const step2TestPass2B64 = `
crsnG0xYOdZUkNzNW/D4Cs3njBgAO42PrHb7pM9rPByVgkp7/m4gkv0X4jVUNzgUAVpYc4wHF+iA6Ymi2dGIfzi39LgF0iIgLDK7
CT/5dCuQ3ssBWDBHiS6I52v4ksBTJHgXeQgHlo2IDLDdj/zfHi8Oe99PwnzeYPVOoTdDLZapDvpCuFvv11Tzcuk75sKoxIM4ns1j
U+9R0y9Jqh/+ILnrPnLHIRZUtq/NsMeAMQtxhlN5KQNLVUJccyw6dRRS83uTj5f9B59bmqKSy4eMBO16Fzp5ViEeXhBAVPbvL6hF
Mb5GHhdg81jeEnOIyKcGK1IPn7H3uCMV9ezhuRQ5FTtelWIBOSrhZmUpqX7ISyDSfFbJX3dcXg2KXtWoNTFZjXm5gwGJVdpGbxMD
FsO+1Hci6lX2Eb5+sREi1VGcoVIFoFYnBHWlie79Yu/Lh4wEoQsFsmLDFnmIo+ZaFy0q79JycO/9x8FAC/SWp2N2UW9FVZ+4jkWZ
FuCkNAf8s5kM33eQgcvq+ofShMqAGTyeL62qxNAJnHnughY56w2HlMymignu9SFPNAyFlOWRUrNoHwc3MY/m24euT8gJZvfz1Bv+
sGSwPs79pJ+TKXpP0384555AeVYhHvvO1LPO7KGs3bIjfGDTO7h945t4fSu0r8qzuV6yBrHWk41WOO6G6gINFt28HvI54YAGh2X0
1ljrKTcq7h1dFIfNn17C8O1TbJ0gPKSnKR/DgViQwVWDZLOg02Qdq1l0Mt4FC3/sIEmzxC0WloB2yzLhgyzPDSrW/pEILipokA9k
lU5duldVUiUa0kmvSzD72aI7bl2ticMn1ixQRNsXhjBBv+A/JOB9ZXK7JUsr4Pga/5+F1n/Kv5qWtrb/CZ8+APbvXLnjUcFLTfk7
YAJjk7EmWXPL0PXMVa1lyL3ckxi94Da9HcsanY5f1LdSFQMFSBjbQRWrDxwpABEMtHNozDAxK/hPMVhMPoSsRuoNKbKDov+YSw9N
J0/OQo1SFvzZGCEEE4w9rUL9OUixJ6q9mqdcWxOdD2+ZOcx7BK9crkc+PuPyTaIJXO+UXmY/ZTP+SXZ89/2CwNjp3QxOFrYWu+UR
6Sw4X6mhqjK54x2eZnagyBsKrj9ZvWvSmgAzbXYi3EHjO1TX1NX0Pb/7hcB05LktZX7GbMJaWj0iovOw1ewL9JfPv1RHt+JUEpb7
S/5ZXNjoXirmxGgcjgw/seB7d35j3Qt+p/4XJHxNXLeGhfS/PI8M8MjnZF3sevjX0/TGFZSMhLpI6OzwFBqhjJs5f/vHIhcKd+JQ
ObStmmgx9MFNNADwc71JMqPV2+CmJG6Yrkuj3vsGHNLRF79sETVgpJ3Ls5N9OA1mI2xGABN07RRKLjSqnxLkQXY4zgWkxMN1xcRB
WynoLo8+xCP1RYtNfd1yPBKbEDRHxurmli4Yz6QXHTX8hWYrECEgalHN23yBVWNQf/m3y1BTAXOJUAX0MG08h6aR0cLGaMDrY75t
GEyttw78Pt/42C7b0ukm6iOE9mGcpN3j9cC8NhveTcVzOGPHSMdhAdUmYMM2L7lpyIE8BUvDaQmvt3Zy5u1r1VvFwuEtleIh5xN6
IQxXQ30GQPHHAvTl1DQ5H3WGozYAO42PnuWfbx9RGdtB3zrXEkQs3/0X4iXZ0Yo/
`

func step2DecodeB64(t *testing.T, s string) []byte {
	t.Helper()
	b, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(s), ""))
	if err != nil {
		t.Fatalf("base64 decode: %v", err)
	}
	return b
}

func step2Hex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("hex decode %q: %v", s, err)
	}
	return b
}

func step2SHA256Hex(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

func TestStep2PureBlockGStandardAES(t *testing.T) {
	raw16 := mustHex16(t, "04ac018be1bf30dafe678b23a1cbc3fc")
	nonce := mustHex16(t, "31c842df6cf7ebb77b07a72645e4daa2")

	var key [16]byte
	for i := 0; i < 16; i++ {
		key[i] = raw16[i] ^ step2AESKeyMask[i]
	}
	c, err := aes.NewCipher(key[:])
	if err != nil {
		t.Fatalf("aes.NewCipher: %v", err)
	}

	var x uint64 = 0x9e3779b97f4a7c15
	nextByte := func() byte {
		x ^= x << 13
		x ^= x >> 7
		x ^= x << 17
		return byte(x >> 24)
	}
	for i := 0; i < 256; i++ {
		var blk, masked, want [16]byte
		for j := range blk {
			blk[j] = nextByte()
			masked[j] = blk[j] ^ step2AESInputMask[j]
		}
		c.Decrypt(want[:], masked[:])
		for j := range want {
			want[j] ^= step2AESOutputMask[j] ^ nonce[j]
		}
		if got := Step2Pass2BlockG(blk); got != want {
			t.Fatalf("block %d mismatch vs standard AES-128-Decrypt: got=%x want=%x", i, got, want)
		}
		if gotDyn := step2Pass2BlockAES(raw16, blk[:], nonce); gotDyn != want {
			t.Fatalf("block %d mismatch vs dynamic AES helper: got=%x want=%x", i, gotDyn, want)
		}
	}

	// Concurrent evaluation must be race-free and deterministic.
	var wg sync.WaitGroup
	var seq [16]byte
	copy(seq[:], step2Hex(t, "00112233445566778899aabbccddeeff"))
	wantSeq := Step2Pass2BlockG(seq)
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for n := 0; n < 32; n++ {
				if got := Step2Pass2BlockG(seq); got != wantSeq {
					t.Errorf("concurrent G mismatch: got=%x want=%x", got, wantSeq)
					return
				}
			}
		}()
	}
	wg.Wait()
}

func TestStep2PureBlockGVectors(t *testing.T) {
	var zero [16]byte
	seqBytes := step2Hex(t, "00112233445566778899aabbccddeeff")
	var seq [16]byte
	copy(seq[:], seqBytes)

	g0 := Step2Pass2BlockG(zero)
	if got, want := hex.EncodeToString(g0[:]), step2ExpectedG0; got != want {
		t.Fatalf("G(00..00) = %s, want %s", got, want)
	}
	gseq := Step2Pass2BlockG(seq)
	if got, want := hex.EncodeToString(gseq[:]), step2ExpectedGSeq; got != want {
		t.Fatalf("G(0011..eeff) = %s, want %s", got, want)
	}

	g0IV := g0
	for j := range g0IV {
		g0IV[j] ^= Step2Pass2IV[j]
	}
	if got, want := hex.EncodeToString(g0IV[:]), step2ExpectedG0XORIV; got != want {
		t.Fatalf("G(00..00)^IV = %s, want %s", got, want)
	}
	gseqIV := gseq
	for j := range gseqIV {
		gseqIV[j] ^= Step2Pass2IV[j]
	}
	if got, want := hex.EncodeToString(gseqIV[:]), step2ExpectedGSeqXORIV; got != want {
		t.Fatalf("G(0011..eeff)^IV = %s, want %s", got, want)
	}
}

func TestStep2PurePass2CBC78Blocks(t *testing.T) {
	p1 := step2DecodeB64(t, step2TestPass1B64)
	p2 := step2DecodeB64(t, step2TestPass2B64)
	if len(p1) != Step2PayloadLen || len(p2) != Step2PayloadLen {
		t.Fatalf("fixture lengths = %d/%d, want %d", len(p1), len(p2), Step2PayloadLen)
	}
	if got := step2SHA256Hex(p1); got != step2ExpectedPass1SHA {
		t.Fatalf("pass1 fixture sha256 = %s, want %s", got, step2ExpectedPass1SHA)
	}
	got, err := Step2Pass2CBC(p1)
	if err != nil {
		t.Fatalf("Step2Pass2CBC: %v", err)
	}
	if len(got) != Step2PayloadLen {
		t.Fatalf("output length = %d, want %d", len(got), Step2PayloadLen)
	}
	if !bytes.Equal(got, p2) {
		for i := range got {
			if got[i] != p2[i] {
				t.Fatalf("pass2 first diff at byte %d: got %02x want %02x", i, got[i], p2[i])
			}
		}
	}
	if sha := step2SHA256Hex(got); sha != step2ExpectedPass2SHA {
		t.Fatalf("pass2 output sha256 = %s, want %s", sha, step2ExpectedPass2SHA)
	}
	// Determinism: a fresh evaluation must be identical.
	again, err := Step2Pass2CBC(p1)
	if err != nil {
		t.Fatalf("Step2Pass2CBC replay: %v", err)
	}
	if !bytes.Equal(again, got) {
		t.Fatal("pass2 replay differs from first run")
	}
}

func TestStep2PureEndToEndSetupReply(t *testing.T) {
	reply := readFixture(t, "setup-reply.bin")
	if len(reply) != 1428 {
		t.Fatalf("setup-reply.bin length = %d, want 1428", len(reply))
	}
	if reply[0] != 0x02 {
		t.Fatalf("reply magic = %#x, want 0x02", reply[0])
	}
	if got := int(reply[17])<<24 | int(reply[18])<<16 | int(reply[19])<<8 | int(reply[20]); got != 1248 {
		t.Fatalf("reply length field = %d, want 1248", got)
	}
	if reply[21+1248] != 0x01 {
		t.Fatalf("reply trailer type = %#x, want 0x01", reply[21+1248])
	}
	payload := reply[21 : 21+Step2PayloadLen]
	if got := step2SHA256Hex(payload); got != step2ExpectedPayloadSHA {
		t.Fatalf("payload sha256 = %s, want %s", got, step2ExpectedPayloadSHA)
	}

	p1, err := Step2Pass1(payload)
	if err != nil {
		t.Fatalf("Step2Pass1: %v", err)
	}
	if got := step2SHA256Hex(p1); got != step2ExpectedPass1SHA {
		t.Fatalf("pass1 sha256 = %s, want %s", got, step2ExpectedPass1SHA)
	}
	if want := step2DecodeB64(t, step2TestPass1B64); !bytes.Equal(p1, want) {
		t.Fatal("pass1 output differs from reference pass1 fixture")
	}

	p2, err := Step2Pass2CBC(p1)
	if err != nil {
		t.Fatalf("Step2Pass2CBC: %v", err)
	}
	if got := step2SHA256Hex(p2); got != step2ExpectedPass2SHA {
		t.Fatalf("pass2 sha256 = %s, want %s", got, step2ExpectedPass2SHA)
	}

	p3, err := Step2Pass3(p2)
	if err != nil {
		t.Fatalf("Step2Pass3: %v", err)
	}
	if got := step2SHA256Hex(p3); got != step2ExpectedPass3SHA {
		t.Fatalf("pass3 sha256 = %s, want %s", got, step2ExpectedPass3SHA)
	}
}

func TestStep2PureLengthValidation(t *testing.T) {
	if _, err := Step2Pass1(make([]byte, 1247)); err == nil {
		t.Fatal("Step2Pass1 accepted short payload")
	}
	if _, err := Step2Pass1(make([]byte, 1249)); err == nil {
		t.Fatal("Step2Pass1 accepted long payload")
	}
	if _, err := Step2Pass2CBC(make([]byte, 1247)); err == nil {
		t.Fatal("Step2Pass2CBC accepted short input")
	}
	if _, err := Step2Pass2CBC(make([]byte, 1249)); err == nil {
		t.Fatal("Step2Pass2CBC accepted long input")
	}
	if _, err := Step2Pass3(make([]byte, 1247)); err == nil {
		t.Fatal("Step2Pass3 accepted short input")
	}
	if _, err := Step2Pass3(make([]byte, 1249)); err == nil {
		t.Fatal("Step2Pass3 accepted long input")
	}
}

func TestStep2PurePass3TableLayout(t *testing.T) {
	tbl, err := loadStep2Pass3Table()
	if err != nil {
		t.Fatalf("load pass3 table: %v", err)
	}
	if len(tbl) != 4096 {
		t.Fatalf("pass3 table length = %d, want 4096", len(tbl))
	}
	// Round-trip through a one-byte change must alter exactly one output byte
	// per changed input byte.
	in := make([]byte, Step2PayloadLen)
	for i := range in {
		in[i] = byte(i*37 + 11)
	}
	a, err := Step2Pass3(in)
	if err != nil {
		t.Fatalf("Step2Pass3: %v", err)
	}
	mut := append([]byte(nil), in...)
	mut[5] ^= 0xff
	b, err := Step2Pass3(mut)
	if err != nil {
		t.Fatalf("Step2Pass3 mutated: %v", err)
	}
	diff := 0
	for i := range a {
		if a[i] != b[i] {
			diff++
			if i != 5 {
				t.Fatalf("unexpected diff at byte %d", i)
			}
		}
	}
	if diff != 1 {
		t.Fatalf("diff count = %d, want 1", diff)
	}
}
