// Pure-Go, zero-CGO, zero-emulation full SAP step1 354B setup-request and
// step2 raw16/postKey derivation.
//
// Pure-Go SAP step-1 setup request builder.
//
// Pipeline:
//
//	(r1, r2, r3, tvSec, tvUsec)
//	  -> MT19937 stream T[0..623]
//	  -> emitter2 warm-up skip count K_skip -> sOff
//	  -> 5 skip-aware SPN key-material blocks (b1, b2, aesKey, tag16, hmacKey)
//	     and dynamic late20 cursor
//	  -> skip-aware tbl16 -> 24 refill tables -> RunStep1Ring
//	     -> EncodeField256FromSeed64 ^ 0x2D -> field256 (256B)
//	  -> field48 = AES-128-CBC(key=aesKey, iv=tag16, pt48)
//	  -> field20 = HMAC-SHA1(key=hmacKey, msg=field48)
//	  -> req354  = HDR10 || field256 || tag16 || u32be(48) || field48 || field20
//	  -> raw16   = b1 ^ step1Raw16Mask
//	  -> postKey = DeriveStep2PostKey(r1, r2, r3, tvSec, tvUsec)
//
// Standard library only (crypto/aes, crypto/cipher, crypto/hmac, crypto/sha1,
// encoding/binary, fmt, math/big). Zero CGO, concurrency-safe.
package sap

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha1"
	"encoding/binary"
	"fmt"
	"math/big"
)

var (
	// step1BundledCertSerial is the 8B leaf certificate serial in HDR10
	// (01 08 || 4a 74 3f d1 93 3b 63 90) bound to the bundled Apple setup-cert.bin.
	step1BundledCertSerial = [8]byte{0x4a, 0x74, 0x3f, 0xd1, 0x93, 0x3b, 0x63, 0x90}

	// step1Raw16Mask is the static 16B XOR mask separating b1 from ctx heap[0x4c8:0x4d8]
	// (raw16 consumed by SAP step2).
	step1Raw16Mask = [16]byte{
		0x0a, 0x38, 0x94, 0x52, 0xbe, 0x53, 0xf4, 0x31,
		0x55, 0x7c, 0xb4, 0x89, 0xf3, 0x64, 0x3a, 0x27,
	}

	// step1Pad11 is the deterministic 11B stack-address-derived plaintext tail at
	// sp+0x258 (stack_base=0x7ff808): d59bc78de15fb371bd034f.
	step1Pad11 = [11]byte{
		0xd5, 0x9b, 0xc7, 0x8d, 0xe1, 0x5f, 0xb3, 0x71, 0xbd, 0x03, 0x4f,
	}
)

type step1SPN84Blocks struct {
	b1        [16]byte
	b2        [16]byte
	aesKey    [16]byte
	tag16     [16]byte
	hmacKey   [20]byte
	late20Cur int
	skips     [5]int
}

// step1Emit2SOff runs the warm-up emitter2 non-zero byte stream (1024 bytes)
// and returns the post-warmup MT19937 word cursor sOff.
const (
	step1WarmupSaltBase uint32 = 0x007FFDAF
	step1SPNSaltBase16  uint32 = 0x007FFC23
	step1SPNSaltBase20  uint32 = 0x007FFC37
	step1Late20SaltBase uint32 = 0x007FF4E4
)

func step1Emit2SOff(T *[624]uint32, sd *step1StaticData) int {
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
	return 128 + (1024+kSkip+3)/4
}

// step1GenSPNBlock emits len(dst) non-zero SPN bytes (skipping 0x00), reverses
// them into dst, and returns the advanced MT19937 cursor and skip count.
func step1GenSPNBlock(T *[624]uint32, sd *step1StaticData, curIdx int, saltSPN, saltTop uint32, dst []byte) (int, int) {
	count := len(dst)
	k, e, skips := 0, 0, 0
	for k < count {
		salt := saltTop - uint32(k)
		word := T[curIdx+(e>>2)]
		sh := uint((e & 3) * 8)
		m := step1Hsh(saltSPN ^ salt)
		off := (m >> 24) & 0xFF
		acc := (word >> sh) ^ m ^ (off * 0xFFFFFFB7)
		b := byte(acc ^ uint32(sd.spnLUT[off]) ^ 0x4B)
		e++
		if b == 0 {
			skips++
		} else {
			dst[count-1-k] = b
			k++
		}
	}
	return curIdx + (e+3)/4, skips
}

// step1DeriveSPN84FromMT derives the 5 skip-aware SPN key-material blocks and
// the resulting late20 MT19937 cursor.
func step1DeriveSPN84FromMT(T *[624]uint32, sd *step1StaticData) step1SPN84Blocks {
	sOff := step1Emit2SOff(T, sd)
	saltSPN := T[15]
	cur := sOff + 9

	var out step1SPN84Blocks
	cur, out.skips[0] = step1GenSPNBlock(T, sd, cur, saltSPN, step1SPNSaltBase16, out.b1[:])
	cur, out.skips[1] = step1GenSPNBlock(T, sd, cur, saltSPN, step1SPNSaltBase16, out.b2[:])
	cur, out.skips[2] = step1GenSPNBlock(T, sd, cur, saltSPN, step1SPNSaltBase16, out.aesKey[:])
	cur, out.skips[3] = step1GenSPNBlock(T, sd, cur, saltSPN, step1SPNSaltBase16, out.tag16[:])
	cur, out.skips[4] = step1GenSPNBlock(T, sd, cur, saltSPN, step1SPNSaltBase20, out.hmacKey[:])
	out.late20Cur = cur
	return out
}

// step1ComputeTbl16SkipAware constructs tbl16 using the skip-aware aesKey,
// hmacKey, and dynamic late20Cur, reusing step1_mt2refill_pure.go static tables
// and B0 SHA-1 block compression.
func step1ComputeTbl16SkipAware(T *[624]uint32, sd *step1StaticData, spn *step1SPN84Blocks) [256]byte {
	// 1. late20 (20B) starting at dynamic cursor late20Cur
	seedL := T[21]
	var late20 [20]byte
	rem, e := 20, 0
	for rem > 0 {
		tb := byte(T[spn.late20Cur+(e>>2)] >> uint(8*(e&3)))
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

	// 2. da0 (235B): 12 rounds of B0 compression (state reset to IV each round)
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

	// 3. cb0 (235B): 199B static head + enc_byte(aesKey || hmacKey)
	var cb0 [235]byte
	copy(cb0[:20], step1Head20[:])
	for i := 20; i < 198; i++ {
		cb0[i] = 0x2D
	}
	cb0[198] = 0x2C
	for j := 0; j < 16; j++ {
		cb0[199+j] = Step1EncByte(spn.aesKey[j])
	}
	for j := 0; j < 20; j++ {
		cb0[199+16+j] = Step1EncByte(spn.hmacKey[j])
	}

	// 4. e90 -> chained 4-round B0 compression (instance 2) -> B (20B)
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

	// 5. build-time src (256B) -> tbl16 (256B)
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

// step1Field256FromTbl16 derives the remaining 4 dynamic refill tables
// (tbl19/21/22/23) from tbl16, runs RunStep1Ring, and encodes wire field256.
func step1Field256FromTbl16(tbl16 [256]byte, sd *step1StaticData) [256]byte {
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
	return field256
}

// DeriveStep1Raw16Pure derives ctx heap[0x4c8:0x4d8] (16B raw16 consumed by
// SAP step2) purely in Go from (r1, r2, r3, tvSec, tvUsec). Safe for
// concurrent use.
func DeriveStep1Raw16Pure(r1, r2, r3, tvSec, tvUsec uint32) ([16]byte, error) {
	sd, err := loadStep1StaticData()
	if err != nil {
		return [16]byte{}, err
	}
	T := step1MTStream(r1, r2, r3, tvSec, tvUsec)
	spn := step1DeriveSPN84FromMT(&T, sd)
	var raw16 [16]byte
	for i := 0; i < 16; i++ {
		raw16[i] = spn.b1[i] ^ step1Raw16Mask[i]
	}
	return raw16, nil
}

// BuildStep1SetupRequestPure builds the complete 354B SAP step1 setup-request,
// the 16B step2 raw16 key material, and the step2 postKey purely in Go from
// (r1, r2, r3, tvSec, tvUsec). Safe for concurrent use.
func BuildStep1SetupRequestPure(r1, r2, r3, tvSec, tvUsec uint32) (req354 [354]byte, raw16 [16]byte, postKey uint32, err error) {
	sd, err := loadStep1StaticData()
	if err != nil {
		return [354]byte{}, [16]byte{}, 0, err
	}

	T := step1MTStream(r1, r2, r3, tvSec, tvUsec)
	spn := step1DeriveSPN84FromMT(&T, sd)

	// 1. Skip-aware field256 via static tables + B0 SSA + RunStep1Ring.
	tbl16 := step1ComputeTbl16SkipAware(&T, sd, &spn)
	field256 := step1Field256FromTbl16(tbl16, sd)

	// 2. raw16 = b1 ^ step1Raw16Mask
	for i := 0; i < 16; i++ {
		raw16[i] = spn.b1[i] ^ step1Raw16Mask[i]
	}

	// 3. field48 = AES-128-CBC(key=aesKey, iv=tag16, pt48)
	var pt48 [48]byte
	pt48[0] = 0x02
	pt48[4] = 0x01
	copy(pt48[5:21], spn.b1[:])
	copy(pt48[21:37], spn.b2[:])
	copy(pt48[37:48], step1Pad11[:])

	block, err := aes.NewCipher(spn.aesKey[:])
	if err != nil {
		return [354]byte{}, [16]byte{}, 0, fmt.Errorf("sap: aes.NewCipher: %w", err)
	}
	var field48 [48]byte
	cipher.NewCBCEncrypter(block, spn.tag16[:]).CryptBlocks(field48[:], pt48[:])

	// 4. field20 = HMAC-SHA1(key=hmacKey, msg=field48)
	mac := hmac.New(sha1.New, spn.hmacKey[:])
	_, _ = mac.Write(field48[:])
	var field20 [20]byte
	copy(field20[:], mac.Sum(nil))

	// 5. Assemble 354B wire request and derive step2 postKey.
	req354 = BuildStep1Request(step1BundledCertSerial, field256, spn.tag16, field48, field20)
	postKey = DeriveStep2PostKey(r1, r2, r3, tvSec, tvUsec)
	return req354, raw16, postKey, nil
}
