// Pure-Go, zero-CGO SAP step1 MT19937 -> 24 refill tables -> field256 implementation.
//
// Pipeline:
//
//	(r1, r2, r3, tvSec, tvUsec)
//	  -> MT19937 (624 words)
//	  -> 24 refill tables (19 static + 5 dynamic: tbl16/19/21/22/23)
//	  -> RunStep1Ring (579 refill passes + 189 SEED64 passes)
//	  -> EncodeField256FromSeed64 ^ 0x2D
//	  -> field256 (256B)
//
// Standard library only (math/big, compress/zlib, encoding/base64, crypto/sha256).
// Zero CGO, zero external dependencies, concurrency-safe (immutable static tables
// initialized once via sync.Once).
package sap

import (
	"bytes"
	"compress/zlib"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"math/big"
	"math/bits"
	"sync"
)

const (
	step1KConst uint32 = 0xB9429971
	step1B0Mask uint32 = 0x598FAC84

	step1StaticBlobSHA256 = "6a40e1c1aef0e1e0beee53de6cab00d6cb386e0507b2003b7da4360a5d0265c9"
)

var (
	step1StaticIndices  = [19]int{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 17, 18, 20}
	step1DynamicIndices = [5]int{16, 19, 21, 22, 23}
)

// step1StaticBlobB64 holds the zlib-compressed static read-only blob (magic "SAPM1",
// 5637B raw -> 5196B zlib -> base64):
//
//	"SAPM1"(5B) || 19 x 256B static refill tables || AB2(256B) || AB_L(256B) || SPN_LUT(256B)
const step1StaticBlobB64 = "" +
	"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" +
	"PcxwVZqZ/wPgbQ+Q"

type step1StaticData struct {
	tbls   [24][256]byte
	ab2    [256]byte
	abL    [256]byte
	spnLUT [256]byte
	modN   *big.Int
	powR   *big.Int
}

var (
	step1StaticOnce sync.Once
	step1Static     step1StaticData
	step1StaticErr  error
)

func loadStep1StaticData() (*step1StaticData, error) {
	step1StaticOnce.Do(func() {
		compressed, err := base64.StdEncoding.DecodeString(step1StaticBlobB64)
		if err != nil {
			step1StaticErr = fmt.Errorf("sap: decode static blob base64: %w", err)
			return
		}
		zr, err := zlib.NewReader(bytes.NewReader(compressed))
		if err != nil {
			step1StaticErr = fmt.Errorf("sap: open static blob zlib: %w", err)
			return
		}
		raw, err := io.ReadAll(zr)
		closeErr := zr.Close()
		if err != nil {
			step1StaticErr = fmt.Errorf("sap: decompress static blob: %w", err)
			return
		}
		if closeErr != nil {
			step1StaticErr = fmt.Errorf("sap: close static blob zlib: %w", closeErr)
			return
		}
		if len(raw) < 5 || string(raw[:5]) != "SAPM1" {
			step1StaticErr = fmt.Errorf("sap: invalid static blob magic")
			return
		}
		sum := sha256.Sum256(raw)
		if hex.EncodeToString(sum[:]) != step1StaticBlobSHA256 {
			step1StaticErr = fmt.Errorf("sap: static blob sha256 mismatch")
			return
		}
		pos := 5
		for _, idx := range step1StaticIndices {
			copy(step1Static.tbls[idx][:], raw[pos:pos+256])
			pos += 256
		}
		copy(step1Static.ab2[:], raw[pos:pos+256])
		copy(step1Static.abL[:], raw[pos+256:pos+512])
		copy(step1Static.spnLUT[:], raw[pos+512:pos+768])
		if pos+768 != len(raw) {
			step1StaticErr = fmt.Errorf("sap: static blob trailing bytes: got %d want %d", len(raw), pos+768)
			return
		}
		step1Static.modN = step1TblToBigInt(step1Static.tbls[18])
		step1Static.powR = new(big.Int).Lsh(big.NewInt(1), 2048)
	})
	if step1StaticErr != nil {
		return nil, step1StaticErr
	}
	return &step1Static, nil
}

// Small input-invariant constants on the tbl16 path.
var (
	step1Head20 = [20]byte{
		0xf7, 0x14, 0x8e, 0xc3, 0x73, 0x46, 0x66, 0x20, 0x1f, 0x78,
		0x92, 0xc2, 0xb8, 0x4d, 0x35, 0xbd, 0x82, 0xf5, 0x2a, 0x24,
	}
	step1StTail44 = [44]byte{
		0x2d, 0x2d, 0x2d, 0x2d, 0xad, 0x2d, 0x2d, 0x2d, 0x2d, 0x2d,
		0x2d, 0x2d, 0x2d, 0x2d, 0x2d, 0x2d, 0x2d, 0x2d, 0x2d, 0x2d,
		0x2d, 0x2d, 0x2d, 0x2d, 0x2d, 0x2d, 0x2d, 0x2d, 0x2d, 0x2d,
		0x2d, 0x2d, 0x2d, 0x2d, 0x2d, 0x2d, 0x2d, 0x2d, 0x2d, 0x2d,
		0x2d, 0x2d, 0x2d, 0xed,
	}
	step1Inst2Pad = [21]byte{
		0x2d, 0x2d, 0x2d, 0x2d, 0xad, 0x2d, 0x2d, 0x2d, 0x2d, 0x2d,
		0x2d, 0x2d, 0x2d, 0x2d, 0x2d, 0x2d, 0x2d, 0x2d, 0x2d, 0x2a,
		0x55,
	}
	step1IVState = [5]uint32{0x3eca8f85, 0xb642070d, 0xc135707a, 0x49bdf8f2, 0x9a5d4d74}
	step1POrd    = [5]int{0, 1, 3, 2, 4}
)

// ---------------------------------------------------------------------------
// B0 block compression (standard FIPS 180-4 SHA-1 with XOR-masked state)
// ---------------------------------------------------------------------------

// step1B0Compress executes a standard 80-round SHA-1 block compression over
// XOR-masked state words (mask = step1B0Mask = 0x598FAC84).
// Input state order is (A, B, D, C, E); output state order is (A, B, C, D, E).
func step1B0Compress(state [5]uint32, msg [64]byte) [5]uint32 {
	var w [80]uint32
	for i := 0; i < 16; i++ {
		w[i] = binary.BigEndian.Uint32(msg[4*i : 4*i+4])
	}
	for i := 16; i < 80; i++ {
		w[i] = bits.RotateLeft32(w[i-3]^w[i-8]^w[i-14]^w[i-16], 1)
	}

	h0 := state[0] ^ step1B0Mask
	h1 := state[1] ^ step1B0Mask
	h3 := state[2] ^ step1B0Mask // input slot 2 is D
	h2 := state[3] ^ step1B0Mask // input slot 3 is C
	h4 := state[4] ^ step1B0Mask

	a, b, c, d, e := h0, h1, h2, h3, h4
	for i := 0; i < 80; i++ {
		var f, k uint32
		switch {
		case i < 20:
			f = (b & c) | ((^b) & d)
			k = 0x5A827999
		case i < 40:
			f = b ^ c ^ d
			k = 0x6ED9EBA1
		case i < 60:
			f = (b & c) | (b & d) | (c & d)
			k = 0x8F1BBCDC
		default:
			f = b ^ c ^ d
			k = 0xCA62C1D6
		}
		t := bits.RotateLeft32(a, 5) + f + e + k + w[i]
		e, d, c, b, a = d, c, bits.RotateLeft32(b, 30), a, t
	}

	return [5]uint32{
		(h0 + a) ^ step1B0Mask,
		(h1 + b) ^ step1B0Mask,
		(h2 + c) ^ step1B0Mask,
		(h3 + d) ^ step1B0Mask,
		(h4 + e) ^ step1B0Mask,
	}
}

// ---------------------------------------------------------------------------
// MT19937 scalar primitives (SAP step1 variant with per-step key XOR + twist)
// ---------------------------------------------------------------------------

func step1MTSeed(r1, r2, r3, tvSec, tvUsec uint32) [624]uint32 {
	var mt [624]uint32
	mt[0] = r1
	for i := 1; i < 624; i++ {
		p := mt[i-1]
		mt[i] = 1812433253*(p^(p>>30)) + uint32(i)
	}
	key := [4]uint32{r3, tvUsec, tvSec, r2}
	for n := 0; n < 624; n++ {
		i := n + 1
		j := n & 3
		if n != 0 {
			if j == 0 {
				key[j] ^= 0x200
			} else {
				key[j] ^= 0x201
			}
		}
		if i == 624 {
			mt[0] = mt[623]
			i = 1
		}
		p := mt[i-1]
		mt[i] = (mt[i] ^ ((p ^ (p >> 30)) * 1664525)) + key[j] + uint32(j)
	}
	i := 2
	for n := 0; n < 623; n++ {
		p := mt[i-1]
		mt[i] = (mt[i] ^ ((p ^ (p >> 30)) * 1566083941)) - uint32(i)
		i++
		if i == 624 {
			mt[0] = mt[623]
			i = 1
		}
	}
	mt[0] = 0x80000000
	return mt
}

func step1MTTwist(st *[624]uint32) {
	for i := 0; i < 624; i++ {
		y := (st[i] & 0x80000000) | (st[(i+1)%624] & 0x7FFFFFFF)
		v := st[(i+397)%624] ^ (y >> 1)
		if (y & 1) != 0 {
			v ^= 0x9908B0DF
		}
		st[i] = v
	}
}

func step1MTTemperWord(y uint32) uint32 {
	y ^= y >> 11
	y ^= (y << 7) & 0x9D2C5680
	y ^= (y << 15) & 0xEFC60000
	y ^= y >> 18
	return y
}

func step1MTStream(r1, r2, r3, tvSec, tvUsec uint32) [624]uint32 {
	st := step1MTSeed(r1, r2, r3, tvSec, tvUsec)
	var out [624]uint32
	for k := 0; k < 624; k++ {
		step1MTTwist(&st)
		out[k] = step1MTTemperWord(st[k])
	}
	return out
}

// ---------------------------------------------------------------------------
// Dynamic refill tables (tbl16 / tbl19 / tbl21 / tbl22 / tbl23)
// ---------------------------------------------------------------------------

func step1Hsh(w uint32) uint32 {
	w &= 0x7FFFFFFF
	w *= 0x84EDB2EB
	w ^= w >> 16
	return w * 0x84EDB2EB
}

func step1Emit4(w uint32) [4]byte {
	e := func(v uint32) byte {
		return byte(v - (0x14 & (v << 1)) + 0x0A)
	}
	return [4]byte{
		e(0x59 ^ (w >> 24)),
		e((w >> 16) ^ 0xFFFFFF8F),
		e((w >> 8) ^ 0xFFFFFFAC),
		byte(w ^ 0x8E),
	}
}

func step1TblToBigInt(blob [256]byte) *big.Int {
	var be [256]byte
	for i := 0; i < 64; i++ {
		w := binary.LittleEndian.Uint32(blob[4*i:4*i+4]) ^ step1KConst
		binary.BigEndian.PutUint32(be[4*(63-i):4*(63-i)+4], w)
	}
	return new(big.Int).SetBytes(be[:])
}

func step1BigIntToTbl(val *big.Int) [256]byte {
	var be [256]byte
	val.FillBytes(be[:])
	var out [256]byte
	for i := 0; i < 64; i++ {
		w := binary.BigEndian.Uint32(be[4*(63-i):4*(63-i)+4]) ^ step1KConst
		binary.LittleEndian.PutUint32(out[4*i:4*i+4], w)
	}
	return out
}

func step1PermuteState(st [5]uint32) [5]uint32 {
	return [5]uint32{
		st[step1POrd[0]],
		st[step1POrd[1]],
		st[step1POrd[2]],
		st[step1POrd[3]],
		st[step1POrd[4]],
	}
}

func step1ComputeTbl16(T *[624]uint32, sd *step1StaticData) [256]byte {
	// 1. Warm-up emitter2 skip count K_skip
	seedE2 := T[12]
	saltE2 := seedE2 | (((^T[seedE2&0x3E]) & 0xFFFF) << 16)
	rem, idx, e, kSkip := 1024, 128, 0, 0
	for rem > 0 {
		tb := byte(T[idx] >> uint(8*(e&3)))
		salt := step1WarmupSaltBase - uint32(1024-rem)
		h := step1Hsh(saltE2 ^ salt)
		o := h >> 24
		pre := byte(uint32(tb) ^ h ^ (o * 0x2F) ^ uint32(sd.ab2[o]))
		if (pre ^ 0x35) == 0x35 {
			kSkip++
		} else {
			rem--
		}
		e++
		if (e & 3) == 0 {
			idx++
		}
	}
	sOff := 128 + (1024+kSkip+3)/4

	// 2. late20 (20B)
	seedL := T[21]
	var late20 [20]byte
	rem = 20
	e = 0
	for rem > 0 {
		tb := byte(T[sOff+30+(e>>2)] >> uint(8*(e&3)))
		salt := step1Late20SaltBase + uint32(rem-1)
		h := step1Hsh(seedL ^ salt)
		o := h >> 24
		pre := byte(uint32(tb) ^ h ^ (o * 0x2F) ^ uint32(sd.abL[o]))
		late20[rem-1] = pre ^ 0x12
		if pre != 0x12 {
			rem--
		}
		e++
	}

	// 3. da0 (235B): 12 rounds of B0 compression (state reset to IV each round)
	var st [64]byte
	for i := 0; i < 20; i++ {
		st[i] = Step1EncByte(late20[i])
	}
	copy(st[20:], step1StTail44[:])
	ent := step1PermuteState(step1IVState)
	var daOut [240]byte
	for k := 0; k < 12; k++ {
		st[0x17] = byte((0x21FBDB20 + uint32(k)) ^ 0x0D)
		var msg [64]byte
		for i := 0; i < 64; i++ {
			msg[i] = st[i] ^ 0x2D
		}
		state := step1B0Compress(ent, msg)
		for i, v := range state {
			em := step1Emit4(v)
			copy(daOut[k*20+i*4:k*20+i*4+4], em[:])
		}
	}
	var da0 [235]byte
	for i := 0; i < 235; i++ {
		da0[i] = daOut[i] ^ 0x0A
	}

	// 4. cb0 (235B): 199B static head + 36B dynamic SPN tail
	saltSPN := T[15]
	var salts [84]uint32
	pos := 0
	for rep := 0; rep < 4; rep++ {
		for k := 0; k < 16; k++ {
			salts[pos] = step1SPNSaltBase16 - uint32(k)
			pos++
		}
	}
	for k := 0; k < 20; k++ {
		salts[pos] = step1SPNSaltBase20 - uint32(k)
		pos++
	}
	var spn [84]byte
	for n, salt := range salts {
		word := T[sOff+9+(n>>2)]
		sh := uint((n & 3) * 8)
		m := step1Hsh(saltSPN ^ salt)
		off := (m >> 24) & 0xFF
		acc := (word >> sh) ^ m ^ (off * 0xFFFFFFB7)
		spn[n] = byte(acc ^ uint32(sd.spnLUT[off]) ^ 0x4B)
	}
	var cb0 [235]byte
	copy(cb0[:20], step1Head20[:])
	for i := 20; i < 198; i++ {
		cb0[i] = 0x2D
	}
	cb0[198] = 0x2C
	for j := 0; j < 16; j++ {
		cb0[199+j] = Step1EncByte(spn[47-j])
	}
	cb0[199+16] = Step1EncByte(spn[83])
	for j := 0; j < 19; j++ {
		cb0[199+17+j] = Step1EncByte(spn[82-j])
	}

	// 5. e90 -> chained 4-round B0 compression (instance 2) -> B (20B)
	var e90 [235]byte
	var encE90 [235]byte
	for i := 0; i < 235; i++ {
		e90[i] = Step1EncByte(da0[i]) ^ cb0[i]
		encE90[i] = Step1EncByte(e90[i])
	}
	sB := step1IVState
	for _, off := range [3]int{0x00, 0x40, 0x80} {
		var msg [64]byte
		for i := 0; i < 64; i++ {
			msg[i] = encE90[off+i] ^ 0x2D
		}
		sB = step1B0Compress(step1PermuteState(sB), msg)
	}
	var stB [64]byte
	copy(stB[:43], encE90[0xC0:0xEB])
	copy(stB[43:], step1Inst2Pad[:])
	var msgB [64]byte
	for i := 0; i < 64; i++ {
		msgB[i] = stB[i] ^ 0x2D
	}
	sB = step1B0Compress(step1PermuteState(sB), msgB)
	var bBytes [20]byte
	for i, v := range sB {
		em := step1Emit4(v)
		for j := 0; j < 4; j++ {
			bBytes[i*4+j] = em[j] ^ 0x0A
		}
	}

	// 6. build-time src (256B) -> tbl16 (256B)
	var src [256]byte
	src[0] = 0x2D
	for k := 1; k < 0x15; k++ {
		src[k] = late20[k-1] ^ bBytes[k-1] ^ 0x2D
	}
	for i := 0; i < 235; i++ {
		src[0x15+i] = e90[i] ^ 0x2D
	}
	var out16 [256]byte
	for j := 0; j < 64; j++ {
		acc := uint32(0x0A80BC70)
		for l := 0; l < 4; l++ {
			t := uint32(src[255-4*j-l]^0x2D) << uint(8*l)
			acc = (acc & ^t) | (t & 0xF57F438F)
		}
		binary.LittleEndian.PutUint32(out16[4*j:4*j+4], acc^0xB3C22501)
	}
	return out16
}

// DeriveStep1RefillTables derives all 24 x 256B SAP step1 refill tables
// (19 static + 5 dynamic: tbl16/19/21/22/23) purely in Go from the 5 input
// words (r1, r2, r3, tvSec, tvUsec). Safe for concurrent use.
func DeriveStep1RefillTables(r1, r2, r3, tvSec, tvUsec uint32) ([24][256]byte, error) {
	sd, err := loadStep1StaticData()
	if err != nil {
		return [24][256]byte{}, err
	}

	T := step1MTStream(r1, r2, r3, tvSec, tvUsec)
	tbl16 := step1ComputeTbl16(&T, sd)

	var tbls [24][256]byte
	for _, idx := range step1StaticIndices {
		tbls[idx] = sd.tbls[idx]
	}
	tbls[16] = tbl16

	M := step1TblToBigInt(tbl16)
	N := sd.modN
	R := sd.powR

	// tbl19 = (M * R) mod N
	tmp := new(big.Int).Mul(M, R)
	tmp.Mod(tmp, N)
	tbl19 := step1BigIntToTbl(tmp)

	// tbl21 = (M^65536 mod N * R) mod N
	mPow65536 := new(big.Int).Exp(M, big.NewInt(65536), N)
	tmp.Mul(mPow65536, R)
	tmp.Mod(tmp, N)
	tbl21 := step1BigIntToTbl(tmp)

	// tbl22 = (K ^ 1) || tbl19[4:]
	var tbl22 [256]byte
	binary.LittleEndian.PutUint32(tbl22[0:4], step1KConst^1)
	copy(tbl22[4:], tbl19[4:])

	// tbl23 = (M^65537 mod N * R) mod N
	mPow65537 := new(big.Int).Mul(mPow65536, M)
	mPow65537.Mod(mPow65537, N)
	tmp.Mul(mPow65537, R)
	tmp.Mod(tmp, N)
	tbl23 := step1BigIntToTbl(tmp)

	tbls[19] = tbl19
	tbls[21] = tbl21
	tbls[22] = tbl22
	tbls[23] = tbl23
	return tbls, nil
}

// BuildStep1Field256Pure executes the full pure-Go zero-emulation chain from
// (r1, r2, r3, tvSec, tvUsec) to the wire field256 (256B, post-XOR 0x2D):
//
//	DeriveStep1RefillTables -> RunStep1Ring -> EncodeField256FromSeed64 -> XOR 0x2D.
//
// Safe for concurrent use.
func BuildStep1Field256Pure(r1, r2, r3, tvSec, tvUsec uint32) ([256]byte, error) {
	tbls, err := DeriveStep1RefillTables(r1, r2, r3, tvSec, tvUsec)
	if err != nil {
		return [256]byte{}, err
	}

	var tableWords [Step1RefillTableCount][64]uint32
	for i := 0; i < Step1RefillTableCount; i++ {
		tableWords[i] = Step1BytesToWords(tbls[i])
	}

	seed64Words, _, _ := RunStep1Ring(tableWords)
	seed64Bytes := Step1WordsToBytes(seed64Words)
	field256 := EncodeField256FromSeed64(seed64Bytes)
	for i := range field256 {
		field256[i] ^= 0x2D
	}
	return field256, nil
}
