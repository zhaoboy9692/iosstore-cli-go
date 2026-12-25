// Pure-Go, zero-CGO SAP step2 post-pass heap block derivation.
//
// Pure-Go SAP step-2 post-pass key derivation.
// After the 1248-byte reply payload has been
// unwrapped by Step2Pass1 -> Step2Pass2CBC -> Step2Pass3 (p3), the guest
// materialises five heap buffers from p3 and the 159-byte reply trailer:
//
//	heap 0xbf0..0xe30    576B   y(p3[0x40+i],  0x5E0+i) ^ 0x5A
//	heap 0xe30..0x1070   576B   y(p3[0x284+i], 0x824+i) ^ 0x5A
//	heap 0xa80..0xab0     48B   three 16-byte zt(y(...)) blocks
//	heap 0xab0..0xac0     16B   pre-overwrite: zt(y(p3[1224+k], 0xA68+k))
//	                       16B   late-overwrite: pure constant sequence
//	heap 0xac0..0xb5f    159B   trailer ^ 0x2D
//
// plus the 1248-byte 256-period sequence written to heap 0x5a0..0xa80
// during pass3 (dec1248).
//
// All formulas are plain integer/byte arithmetic.  The three 259-byte
// static table slices T22/T28/T26 (highest index hi+3 == 258) are embedded
// verbatim from the reference Python script.
package sap

import (
	"encoding/binary"
	"fmt"
	"sync"
)

const (
	// Step2ReplyTrailerLen is the fixed trailer (blob4) length.
	Step2ReplyTrailerLen = 159
	// Step2ReplyTotalLen is the full on-wire reply size:
	// 1 magic + 16 nonce + 4 length + 1248 payload + 159 trailer.
	Step2ReplyTotalLen = 21 + Step2PayloadLen + Step2ReplyTrailerLen

	step2ReplyMagic        = 0x02
	step2ReplyTrailerMagic = 0x01

	step2PostMul    uint32 = 0x84EDB2EB
	step2PostXorMul uint32 = 0xFFFFFFDB // == -37 mod 2^32
	step2PostTableLen      = 259

	step2PostBF0Len  = 576
	step2PostE30Len  = 576
	step2PostA80Len  = 48
	step2PostAB0Len  = 16
	step2PostAC0Len  = Step2ReplyTrailerLen
	step2PostDecLen  = Step2PayloadLen
	step2PostDecBase uint32 = 0x7FF8C0
	step2PostDecOff  uint32 = 0x4DF
)

// step2PostT22B64, step2PostT28B64, step2PostT26B64 are the 259-byte
// static table slices at AMS file offsets 0x984280 / 0x988500 / 0x949910.
// Static post-pass lookup table (base64).
const step2PostT22B64 = "lP+K8NtaxRa1EZBpW62SKTZfEIJeNRdaQleRuIYqH4xMKGJJzzLf0G4a1nCFtGm30jAJ7BHLpwLGAB0U/m+70C5DCcHSg4Runjuw+Wi4VOv6DdDDnc1O29QwINsnL/2ApEj2MjF8FlRVuzaIbYWMFgcwrtAS7YeiFS1D2CjzhoGSkhz7Hfi4hyPHPrFMgtCTbEwtHv8FuJPNBGlcfz8kDllAyGSvirBRmYsASh0F975rEX+Iw2TzvaUoYHBUt0XzUZ4dEckz7USNgHA1L0gYee7kG+sMdwr8nG2flLfHWaxrvpKhjZiYYBB97RjHjZtztrHciN8c5Ky1VT2WjW//Gt+hAw=="
const step2PostT28B64 = "CHL0d7ZgE6fpd1GypXSItWa/nYkalOPOSMj7xWFfDf3HxY+rwNYQt0CMH7DnB4FRMuDaC3+6SINOqxix3bAvOm2VKF2tgyWz9UIB+pQLD94DOH9rAiuLihJarsTBRwqyF+8JhbvSBakz2ObrEvwZJ43x6QJ5hbJFFeGxJvMAwhZQY6c+YuGx7qhXbtwhI2dExHbog7GWtpY+xy+ICleLbVFwsj5+8kqWHXCCKwisedDLdsOmVHK0Ue9Ljz5eE1e/HZ/LQbCOs39nZAbYvyKZb3B+pCXKBRrAyIAmE7vM5/kSBFteC+BSGmPXKgXrmY+EszX3hMAPA2SMihnP8fQPJXmtKw=="
const step2PostT26B64 = "yyRKvC33iolMfl0vM19KdxIZ1yMbcha6S/BJ9fvJE3xnUyJTJYw9vfHEbxfogFkGM16GyalTk8FKTiWMJ12z201IPb3aB98160W+ho4lvgHELm1qNiqc2fHzllwZpbUcTBqt+cbH6gbvbpSdJ/gLfaWcxUft2njV1JducydiybxSzwUCIaHOBcp+lydvrN8us9dsrKvPDWzvpeuseeH4PG/OCrEd5FrykiV73+EQ2ueJdB7q7oIqpD2GzsVE/aA8WJFup9O1hNB6SKgkjXQwxcdDXZLxVLmqAbU9k8zec6+bHLESrhlQ4GNCeVKudCp0a4mSDE5jMu67JiaGtiFlnSlMnA=="

var (
	step2PostOnce sync.Once
	step2PostT22  []byte
	step2PostT28  []byte
	step2PostT26  []byte
	step2PostErr  error
)

func loadStep2PostTables() error {
	step2PostOnce.Do(func() {
		t22, err := decodeStep2B64(step2PostT22B64)
		if err != nil {
			step2PostErr = fmt.Errorf("sap: decode step2 post-pass T22: %w", err)
			return
		}
		t28, err := decodeStep2B64(step2PostT28B64)
		if err != nil {
			step2PostErr = fmt.Errorf("sap: decode step2 post-pass T28: %w", err)
			return
		}
		t26, err := decodeStep2B64(step2PostT26B64)
		if err != nil {
			step2PostErr = fmt.Errorf("sap: decode step2 post-pass T26: %w", err)
			return
		}
		if len(t22) != step2PostTableLen || len(t28) != step2PostTableLen || len(t26) != step2PostTableLen {
			step2PostErr = fmt.Errorf("sap: step2 post-pass table lengths %d/%d/%d, want %d each",
				len(t22), len(t28), len(t26), step2PostTableLen)
			return
		}
		step2PostT22, step2PostT28, step2PostT26 = t22, t28, t26
	})
	return step2PostErr
}

// step2PostCore is the shared SipHash-style LCG core:
//
//	a = (((key ^ w) & 0x7fffffff) * 0x84edb2eb) & 0xffffffff
//	a ^= a >> 16
//	a  = (a * 0x84edb2eb) & 0xffffffff
//	return hi = (a >> 24) & 0xff, a
func step2PostCore(key, w uint32) (hi byte, a uint32) {
	a = ((key ^ w) & 0x7FFFFFFF) * step2PostMul
	a ^= a >> 16
	a *= step2PostMul
	return byte(a >> 24), a
}

// step2PostY is the post-pass byte mixer:
//
//	y(src, addr) = src ^ T22[hi] ^ T28[hi+1] ^ T26[hi+3]
//	               ^ ((hi * 0xffffffdb) & 0xff) ^ (a & 0xff)
//
// hi+3 <= 258, so no index wraparound is applied.
func step2PostY(src byte, addr uint32, key uint32) byte {
	hi, a := step2PostCore(key, addr)
	h := int(hi)
	return src ^ step2PostT22[h] ^ step2PostT28[h+1] ^ step2PostT26[h+3] ^
		byte(uint32(hi)*step2PostXorMul) ^ byte(a)
}

// step2PostZT is the final zt() transform used by the a80/ab0 blocks:
//
//	z  = (((y^0x53)+0x20) ^ ((y^0xc0)-0x73) ^ ((y^0xc9)-0x7a)) & 0xff
//	zt = (z + 0x16) & 0xff
func step2PostZT(y byte) byte {
	a := (y ^ 0x53) + 0x20
	b := (y ^ 0xC0) - 0x73
	c := (y ^ 0xC9) - 0x7A
	return (a ^ b ^ c) + 0x16
}

// Step2PostPassResult carries every derived heap block that the step-2
// guest materialises after pass3.
type Step2PostPassResult struct {
	// BF0 is heap 0xbf0..0xe30 (576B), from p3[0x40:0x280].
	BF0 [step2PostBF0Len]byte
	// E30 is heap 0xe30..0x1070 (576B), from p3[0x284:0x4c4].
	E30 [step2PostE30Len]byte
	// A80 is heap 0xa80..0xab0 (48B): three 16-byte zt(y(...)) blocks.
	A80 [step2PostA80Len]byte
	// AB0Pre is heap 0xab0..0xac0 (16B) before the late overwrite.
	AB0Pre [step2PostAB0Len]byte
	// AB0Late is heap 0xab0..0xac0 (16B) final constant overwrite.
	AB0Late [step2PostAB0Len]byte
	// AC0 is heap 0xac0..0xb5f (159B) = trailer ^ 0x2D.
	AC0 [step2PostAC0Len]byte
	// Dec1248 is the 256-period sequence written to heap 0x5a0..0xa80.
	Dec1248 [step2PostDecLen]byte
}

// DeriveStep2PostPass reproduces the post-pass heap blocks from the
// 1248-byte pass3 output p3 and the 159-byte reply trailer.
func DeriveStep2PostPass(p3 []byte, trailer []byte, postKey uint32) (*Step2PostPassResult, error) {
	if len(p3) != Step2PayloadLen {
		return nil, fmt.Errorf("sap: step2 post-pass expects p3 of %d bytes, got %d", Step2PayloadLen, len(p3))
	}
	if len(trailer) != Step2ReplyTrailerLen {
		return nil, fmt.Errorf("sap: step2 post-pass expects trailer of %d bytes, got %d", Step2ReplyTrailerLen, len(trailer))
	}
	if err := loadStep2PostTables(); err != nil {
		return nil, err
	}

	r := &Step2PostPassResult{}

	for i := 0; i < step2PostBF0Len; i++ {
		r.BF0[i] = step2PostY(p3[0x40+i], uint32(0x5E0+i), postKey) ^ 0x5A
	}
	for i := 0; i < step2PostE30Len; i++ {
		r.E30[i] = step2PostY(p3[0x284+i], uint32(0x824+i), postKey) ^ 0x5A
	}

	a80Blocks := [3][2]uint32{
		{4, 0x5A4},
		{24, 0x5B8},
		{44, 0x5CC},
	}
	for bi, blk := range a80Blocks {
		src0, addr0 := blk[0], blk[1]
		for k := uint32(0); k < 16; k++ {
			y := step2PostY(p3[src0+k], addr0+k, postKey)
			r.A80[bi*16+int(k)] = step2PostZT(y)
		}
	}

	for k := 0; k < step2PostAB0Len; k++ {
		y := step2PostY(p3[1224+k], uint32(0xA68+k), postKey)
		r.AB0Pre[k] = step2PostZT(y)
	}

	for i := 0; i < step2PostAB0Len; i++ {
		x := uint32(0xC0 + i)
		r.AB0Late[15-i] = byte(((x ^ 0xBA) * (x + 0x11)) & 0xFF)
	}

	for j := 0; j < step2PostAC0Len; j++ {
		r.AC0[j] = trailer[j] ^ 0x2D
	}

	for p := 0; p < step2PostDecLen; p++ {
		x8 := step2PostDecBase + (step2PostDecOff - uint32(p))
		r.Dec1248[p] = byte(((x8 ^ 0xBA) * (x8 + 0x11)) & 0xFF)
	}

	return r, nil
}

// UnpackSetupReplyPostPass runs the full step-2 chain on a 1428-byte
// setup reply: Step2Pass1 -> Step2Pass2CBC -> Step2Pass3 ->
// DeriveStep2PostPass, returning every post-pass heap block in one call.
//
// Layout (all offsets relative to the reply start):
//
//	[0]        magic 0x02
//	[1:17]     16-byte nonce
//	[17:21]    big-endian uint32 payload length == 1248
//	[21:1269]  1248-byte encrypted payload
//	[1269]     trailer magic 0x01
//	[1269:1428] 159-byte trailer (== signature blob4)
func UnpackSetupReplyPostPass(setupReply []byte, postKey uint32) (*Step2PostPassResult, error) {
	if len(setupReply) != Step2ReplyTotalLen {
		return nil, fmt.Errorf("sap: step2 reply must be %d bytes, got %d", Step2ReplyTotalLen, len(setupReply))
	}
	if setupReply[0] != step2ReplyMagic {
		return nil, fmt.Errorf("sap: step2 reply magic = %#x, want %#x", setupReply[0], step2ReplyMagic)
	}
	if n := binary.BigEndian.Uint32(setupReply[17:21]); n != Step2PayloadLen {
		return nil, fmt.Errorf("sap: step2 reply payload length = %d, want %d", n, Step2PayloadLen)
	}
	if setupReply[21+Step2PayloadLen] != step2ReplyTrailerMagic {
		return nil, fmt.Errorf("sap: step2 reply trailer magic = %#x, want %#x",
			setupReply[21+Step2PayloadLen], step2ReplyTrailerMagic)
	}

	payload := setupReply[21 : 21+Step2PayloadLen]
	trailer := setupReply[21+Step2PayloadLen:]

	p1, err := Step2Pass1(payload)
	if err != nil {
		return nil, err
	}
	p2, err := Step2Pass2CBC(p1)
	if err != nil {
		return nil, err
	}
	p3, err := Step2Pass3(p2)
	if err != nil {
		return nil, err
	}
	return DeriveStep2PostPass(p3, trailer, postKey)
}
