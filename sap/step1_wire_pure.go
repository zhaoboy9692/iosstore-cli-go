// Pure-Go, zero-CGO SAP step1 (354B) output-side wire encoder/decoder.
//
// Pure-Go SAP step-1 RSA envelope and tail codec.
// Every formula below implements the
// /tmp/sap_step1_work trace and is re-evaluated here with plain integer
// arithmetic -- no emulation, no CGO, standard library only.
//
// Layout of setup-request.bin (354B):
//
//     [0:10]    01 08 | 8B leaf certificate serial
//     [10:266]  256B  "RSA field" -- NOT RSA. See EncodeField256FromSeed64.
//     [266:282] 16B   tag16 (verbatim copy of a source slice)
//     [282:286] 4B    u32be(48) length prefix of the 48B field
//     [286:334] 48B   field48
//     [334:354] 20B   field20
package sap

import "fmt"

// ---------------------------------------------------------------------------
// Universal SAP byte encoder
// ---------------------------------------------------------------------------

// Step1EncByte is the universal SAP step1 byte encoder:
//
//	enc(t) = (t - (0x5A & (t << 1)) + 0x2D) & 0xFF
//
// It is a bijection on 0..255 (single mask 0x5A variant).
func Step1EncByte(t byte) byte {
	return Step1EncByteMask(t, 0x5A)
}

// Step1EncByteMask is the generalised encoder with an arbitrary mask byte.
// Matches the assembly:
//
//	and w5, w5, w11, lsl #1
//	sub w11, w11, w5
//	add w5, w11, #0x2d
func Step1EncByteMask(t byte, mask byte) byte {
	return (t - (mask & (t << 1)) + 0x2D) & 0xFF
}

// Step1DecByte is the inverse of Step1EncByte. Because enc() is a bijection on
// [0,256), the inverse exists and is unique for every y. This uses the same
// brute-force search as the reference Python (enc_inv); the cost is at most
// 256 Step1EncByte calls and no table needs to be stored.
func Step1DecByte(y byte) byte {
	for t := 0; t < 256; t++ {
		if Step1EncByte(byte(t)) == y {
			return byte(t)
		}
	}
	// enc() is a proven bijection, so this is unreachable. Keep the panic as a
	// safety net rather than silently returning 0.
	panic(fmt.Sprintf("sap.Step1DecByte: enc() not surjective for y=0x%02x", y))
}

// ---------------------------------------------------------------------------
// field256: SEED64 <-> 256B state-table permutation
// ---------------------------------------------------------------------------

// step1W14Xor is the constant x14 held across all 256 iterations of the
// field256 derivation.
const step1W14Xor uint32 = 0xB9429971

// EncodeField256FromSeed64 transforms a 256B stack state table (64 little-endian
// u32 words) into the 256B "raw" field that -- after XOR 0x2d -- lands at
// request[10:266]. The map is a fixed per-position byte transform and is a
// bijection; there is NO modular exponentiation here.
//
//	group g (output bytes 4g..4g+3) consumes seed word index 63-g.
//	Within a group, output byte 4g+j consumes bits [8*(3-j) .. 8*(3-j)+7]
//	of (word ^ step1W14Xor).
func EncodeField256FromSeed64(seed64 [256]byte) [256]byte {
	var out [256]byte
	for g := 0; g < 64; g++ {
		// Read source word (63-g) as little-endian u32.
		si := (63 - g) * 4
		w := uint32(seed64[si]) |
			uint32(seed64[si+1])<<8 |
			uint32(seed64[si+2])<<16 |
			uint32(seed64[si+3])<<24
		w ^= step1W14Xor
		for j := 0; j < 4; j++ {
			shift := uint(8 * (3 - j))
			t := byte((w >> shift) & 0xFF)
			out[4*g+j] = Step1EncByte(t)
		}
	}
	return out
}

// DecodeSeed64FromField256 is the inverse of EncodeField256FromSeed64. Given
// the raw 256B field (BEFORE XOR 0x2d), it reconstructs the original SEED64
// table. Used as a bijection round-trip proof and as a decoder when tooling
// needs to inspect the internal state.
func DecodeSeed64FromField256(field256 [256]byte) [256]byte {
	var seed [256]byte
	for g := 0; g < 64; g++ {
		var w uint32
		for j := 0; j < 4; j++ {
			shift := uint(8 * (3 - j))
			t := Step1DecByte(field256[4*g+j])
			w |= uint32(t) << shift
		}
		w ^= step1W14Xor
		si := (63 - g) * 4
		seed[si] = byte(w)
		seed[si+1] = byte(w >> 8)
		seed[si+2] = byte(w >> 16)
		seed[si+3] = byte(w >> 24)
	}
	return seed
}

// ---------------------------------------------------------------------------
// field48: 7-input XOR with two embedded 16B static tables
// ---------------------------------------------------------------------------

// The two 16B static tables at guest 0x1a2da13a0 (T1) and 0x1a2da1386 (T2).
// Index is taken modulo 16 (the trace confirmed 48 = 3*16 iterations cycle
// through the full table three times).
var step1T1 = [16]byte{
	0x5d, 0x56, 0x7c, 0xaf, 0xc9, 0x8b, 0x14, 0xcb,
	0xbf, 0xd3, 0xf6, 0x46, 0xac, 0xd9, 0x63, 0x66,
}

var step1T2 = [16]byte{
	0xde, 0x73, 0x61, 0xd0, 0x55, 0x87, 0xf5, 0x37,
	0x40, 0x14, 0x2e, 0xee, 0xe7, 0xc4, 0x86, 0xf8,
}

// Step1Field48Inputs carries the per-iteration arithmetic state consumed by the
// 7-input XOR. All values are truncated to a single byte during the XOR.
//
//	formula (per output index idx in 0..47):
//	  field48[idx] = ( pre[idx]
//	                 ^ byte(w13)
//	                 ^ byte(3 * w17)
//	                 ^ w2
//	                 ^ T1[idx % 16]
//	                 ^ (T2[idx % 16] ^ w14)
//	                 ) & 0xFF
//
// In the trace, w13 is constant across all 48 iterations, w17 = idx, w14 is
// constant 0x7B, and w2 is a per-iteration rolling state. They are surfaced as
// parameters here so the function stays a pure function of its inputs.
type Step1Field48Inputs struct {
	// Pre is the 48B pre-image buffer (guest 0x400000000d0e).
	Pre [48]byte
	// W13 is the per-iteration constant folded into every output byte
	// (0x00027422 in the base sample). Only the low byte is used.
	W13 uint32
	// W14 is the byte XORed against T2 entries (0x7B in the base sample).
	W14 byte
	// W2 is the per-iteration rolling state (T48 column "w2"). Only the low
	// byte is used; supply all 48 entries in forward order (idx 0..47).
	W2 [48]byte
}

// EncodeField48 applies the 7-input XOR formula to produce the 48B field that
// lands at request[286:334].
func EncodeField48(in Step1Field48Inputs) [48]byte {
	var out [48]byte
	for idx := 0; idx < 48; idx++ {
		t1 := step1T1[idx%16]
		t2 := step1T2[idx%16]
		w17 := byte(idx % 16) // w17 cycles 0..15 (idx mod 16) in the trace
		v := in.Pre[idx] ^
			byte(in.W13) ^
			byte(3*uint32(w17)) ^
			in.W2[idx] ^
			t1 ^
			(t2 ^ in.W14)
		out[idx] = v
	}
	return out
}

// ---------------------------------------------------------------------------
// field20: 5 x u32 words -> 20B buffer via per-byte enc() then ^0x2d
// ---------------------------------------------------------------------------

// Step1Field20Word carries the per-word arithmetic state for field20.
type Step1Field20Word struct {
	// W13 is the source word.
	W13 uint32
	// W5 is the XOR key applied to byte 2 ((w13 >> 8) & 0xFF ^ (W5 & 0xFF)).
	W5 uint32
	// W6 is XORed against the full word before taking the low byte for byte 3
	// (no enc() on this byte).
	W6 uint32
}

// EncodeField20Pre renders the 20B buffer that, after XOR 0x2d, becomes
// request[334:354]. Exactly 5 words are consumed, one per 4-byte output group.
//
//	byte0 = enc(((w13 >> 24) & 0xFF) ^ 0x59)
//	byte1 = enc(((w13 >> 16) & 0xFF) ^ 0x8F)
//	byte2 = enc(((w13 >>  8) & 0xFF) ^ (W5 & 0xFF))
//	byte3 = (w13 ^ W6) & 0xFF          // no enc()
func EncodeField20Pre(words [5]Step1Field20Word) [20]byte {
	var buf [20]byte
	for i, w := range words {
		off := i * 4
		w13 := w.W13
		buf[off+0] = Step1EncByte(byte((w13>>24)&0xFF) ^ 0x59)
		buf[off+1] = Step1EncByte(byte((w13>>16)&0xFF) ^ 0x8F)
		buf[off+2] = Step1EncByte(byte((w13>>8)&0xFF) ^ byte(w.W5))
		buf[off+3] = byte(w13 ^ w.W6)
	}
	return buf
}

// EncodeField20 is EncodeField20Pre followed by the per-byte XOR 0x2d that the
// final copy-out loop applies. The result is exactly request[334:354].
func EncodeField20(words [5]Step1Field20Word) [20]byte {
	pre := EncodeField20Pre(words)
	var out [20]byte
	for i, b := range pre {
		out[i] = b ^ 0x2D
	}
	return out
}

// ---------------------------------------------------------------------------
// 354B wire assembly / parsing
// ---------------------------------------------------------------------------

// Step1RequestSize is the canonical length of the SAP step1 setup-request.
const Step1RequestSize = 354

// Step1Request is the parsed form of the 354B wire message. The field256 slice
// is the on-the-wire form (i.e. raw256 ^ 0x2d), matching what sits at
// request[10:266].
type Step1Request struct {
	Serial   [8]byte
	Field256 [256]byte
	Tag16    [16]byte
	Field48  [48]byte
	Field20  [20]byte
}

// BuildStep1Request assembles the 354B wire message. `field256` MUST already
// be the on-wire form (i.e. EncodeField256FromSeed64(seed) with each byte
// XORed by 0x2D -- or taken verbatim from a captured request). `field20` is
// likewise the on-wire form (see EncodeField20).
func BuildStep1Request(
	serial [8]byte,
	field256 [256]byte,
	tag16 [16]byte,
	field48 [48]byte,
	field20 [20]byte,
) [Step1RequestSize]byte {
	var out [Step1RequestSize]byte
	out[0] = 0x01
	out[1] = 0x08
	copy(out[2:10], serial[:])
	copy(out[10:266], field256[:])
	copy(out[266:282], tag16[:])
	// u32be(48) length prefix.
	out[282] = 0x00
	out[283] = 0x00
	out[284] = 0x00
	out[285] = 0x30
	copy(out[286:334], field48[:])
	copy(out[334:354], field20[:])
	return out
}

// ParseStep1Request validates and slices a 354B wire message. Returns an error
// if the length or any of the constant markers (header bytes 0/1, length
// prefix) mismatch.
func ParseStep1Request(raw []byte) (Step1Request, error) {
	var r Step1Request
	if len(raw) != Step1RequestSize {
		return r, fmt.Errorf("sap.ParseStep1Request: want %d bytes, got %d", Step1RequestSize, len(raw))
	}
	if raw[0] != 0x01 || raw[1] != 0x08 {
		return r, fmt.Errorf("sap.ParseStep1Request: bad header %02x %02x", raw[0], raw[1])
	}
	if raw[282] != 0x00 || raw[283] != 0x00 || raw[284] != 0x00 || raw[285] != 0x30 {
		return r, fmt.Errorf("sap.ParseStep1Request: bad length prefix %02x %02x %02x %02x",
			raw[282], raw[283], raw[284], raw[285])
	}
	copy(r.Serial[:], raw[2:10])
	copy(r.Field256[:], raw[10:266])
	copy(r.Tag16[:], raw[266:282])
	copy(r.Field48[:], raw[286:334])
	copy(r.Field20[:], raw[334:354])
	return r, nil
}

// Xor2D returns a copy of the input with every byte XORed by 0x2D. Convenience
// helper for the final copy-out applied to field256 and field20.
func Xor2D(b []byte) []byte {
	out := make([]byte, len(b))
	for i, v := range b {
		out[i] = v ^ 0x2D
	}
	return out
}
