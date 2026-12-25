// Pure-Go, zero-CGO FairPlay KBSync generator.
//
// Produces the 212-byte KBSync request blob used by App Store entitlement
// download endpoints:
//
//	[0:4]     Fixed 4-byte format header (0x00040003)
//	[4:16]    12-byte random nonce
//	[16:192]  176-byte AES-128-CBC encrypted inner TLV payload
//	[192:212] 20-byte HMAC-SHA1 integrity tag over bytes [0:192]
package fairplay

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/md5"
	"crypto/rand"
	"crypto/sha1"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/bits"
)

const (
	// KBSyncBlobLen is the fixed length of a generated KBSync blob.
	KBSyncBlobLen = 212
	// KBSyncHeaderMagic is the big-endian 4-byte header prefix of a KBSync blob.
	KBSyncHeaderMagic uint32 = 0x00040003
	// KBSyncDefaultTxType is the default StoreAgent transaction type (1).
	KBSyncDefaultTxType uint32 = 1
	// KBSyncMinHWLen and KBSyncMaxHWLen bound accepted hardware identifier sizes.
	KBSyncMinHWLen = 1
	KBSyncMaxHWLen = 20

	kbsyncHeaderLen    = 4
	kbsyncNonceLen     = 12
	kbsyncBodyLen      = 176
	kbsyncPrefixLen    = kbsyncHeaderLen + kbsyncNonceLen + kbsyncBodyLen // 192
	kbsyncMACLen       = 20
	kbsyncPrimAStateN  = 319
	kbsyncPrimALFSRCnt = 256
)

// Fixed 16-byte CBC initialization vector for the 176-byte KBSync payload.
var kbsyncFixedIV = [16]byte{
	0x93, 0x4d, 0xb6, 0x40, 0xfb, 0x20, 0x35, 0xa1,
	0x35, 0xf9, 0x8d, 0xd6, 0xbb, 0xdf, 0xb2, 0xab,
}

// KDF template and per-stage 64-byte tables.
var kbsyncTpl255 = [255]byte{
	0x0e, 0x55, 0xbe, 0x77, 0xca, 0x3c, 0x41, 0x4c, 0xd8, 0x31, 0x46, 0xe0, 0xc5, 0xef, 0x0a, 0x50,
	0x07, 0x8c, 0x8a, 0x76, 0xe2, 0x2f, 0xe6, 0xe3, 0xd3, 0x7f, 0x3d, 0x0e, 0xe4, 0x0e, 0xc2, 0x03,
	0xa5, 0xb4, 0x60, 0x1f, 0xbd, 0x14, 0x2f, 0x61, 0x68, 0xe5, 0x8b, 0x89, 0x3b, 0x25, 0x50, 0x21,
	0x09, 0xe9, 0x4e, 0x3b, 0xd6, 0x3d, 0xf4, 0xe1, 0xb8, 0x64, 0x8c, 0xe7, 0xd1, 0x12, 0x1f, 0x7c,
	0x63, 0xe0, 0x16, 0x56, 0xa9, 0xf1, 0x75, 0x61, 0x3a, 0x1a, 0x93, 0x3f, 0xbd, 0x8c, 0x05, 0x1d,
	0x50, 0x24, 0x6e, 0xe2, 0x39, 0x2b, 0x96, 0x92, 0xba, 0xd1, 0xc8, 0x2c, 0x91, 0x48, 0x0d, 0x5b,
	0x1c, 0x0c, 0x29, 0x5d, 0x78, 0xd1, 0xe1, 0x55, 0x65, 0xe6, 0xdf, 0xa9, 0x5e, 0x65, 0x51, 0x58,
	0x31, 0x0d, 0x53, 0x43, 0x30, 0xea, 0x77, 0xb2, 0xbd, 0x66, 0xc8, 0xfc, 0x56, 0x83, 0xda, 0x45,
	0x9d, 0x14, 0x4b, 0xed, 0x2c, 0x81, 0x28, 0xb1, 0xff, 0xae, 0x71, 0xb2, 0x72, 0xc4, 0xeb, 0xec,
	0x2a, 0x88, 0x74, 0xac, 0xda, 0x32, 0x42, 0xa9, 0xd4, 0x35, 0x90, 0x44, 0xa0, 0x7f, 0xe0, 0xa5,
	0xe8, 0xa8, 0x75, 0xa2, 0xb0, 0x70, 0x2d, 0x5f, 0xd1, 0x16, 0x18, 0x69, 0x9c, 0x8f, 0xac, 0x5e,
	0x61, 0x8f, 0xfd, 0x3f, 0x69, 0x6f, 0xc0, 0xbd, 0x6e, 0xa6, 0xd1, 0x37, 0x27, 0xa3, 0x0a, 0xe8,
	0xaf, 0xa0, 0x25, 0x22, 0x72, 0xc7, 0x6a, 0xf1, 0xb1, 0x80, 0x87, 0x7f, 0x8b, 0xbf, 0xff, 0xa7,
	0x17, 0x28, 0x15, 0xa5, 0xe1, 0x64, 0x1e, 0x1f, 0xa5, 0x4b, 0xd8, 0xc6, 0x4e, 0x83, 0x58, 0x92,
	0x75, 0x8f, 0x05, 0xc4, 0x20, 0x16, 0x75, 0xc0, 0x87, 0x03, 0x0e, 0xc7, 0x17, 0x79, 0xdd, 0xe5,
	0x99, 0xa2, 0xac, 0x6b, 0xf1, 0x43, 0x23, 0xff, 0xb1, 0x1a, 0x5d, 0xe4, 0x1f, 0x73, 0x45,
}

var kbsyncPrimAT0 = [64]byte{
	0xe0, 0xfa, 0xb9, 0xd2, 0xc5, 0x3a, 0x1a, 0x34, 0xb9, 0xcc, 0x20, 0x2a, 0xc8, 0x13, 0x8e, 0x0d,
	0xfb, 0x85, 0xe9, 0x92, 0xbe, 0xb5, 0x5e, 0x49, 0xe7, 0x48, 0x48, 0x3a, 0x7a, 0xef, 0x1b, 0x50,
	0xe2, 0xb6, 0xb6, 0x2a, 0x2d, 0x01, 0xbd, 0x95, 0x8f, 0xec, 0x0d, 0xe1, 0x73, 0xf8, 0x38, 0x9b,
	0xce, 0xd0, 0x93, 0x88, 0x97, 0x24, 0x85, 0xf8, 0xa9, 0x33, 0x50, 0x1e, 0xce, 0xdd, 0x8b, 0x24,
}

var kbsyncPrimAInA = [64]byte{
	0x64, 0x1d, 0x00, 0xdd, 0xe5, 0x20, 0x3d, 0xea, 0x56, 0x8b, 0x76, 0x96, 0x29, 0x1c, 0x60, 0x7e,
	0x92, 0xcb, 0xa4, 0xed, 0xf0, 0x0e, 0x12, 0xe3, 0xe2, 0xe1, 0x37, 0xde, 0x88, 0x47, 0x9f, 0x89,
	0x4f, 0x2a, 0xad, 0x7f, 0x98, 0x78, 0x2c, 0xa1, 0x5c, 0x4e, 0xec, 0x5f, 0xf9, 0x66, 0xac, 0xac,
	0xb8, 0x1e, 0x1f, 0xd8, 0x14, 0x11, 0x05, 0x77, 0x25, 0xcd, 0x23, 0x1d, 0x84, 0xdc, 0xb0, 0xa0,
}

var kbsyncPrimAInB = [64]byte{
	0x3a, 0x0d, 0xa0, 0x3a, 0x44, 0x32, 0x60, 0x41, 0x72, 0x5c, 0xda, 0x0b, 0xed, 0xb6, 0x6e, 0x48,
	0x59, 0xcb, 0x47, 0x34, 0xe3, 0x82, 0x92, 0xfa, 0xc1, 0xd1, 0xae, 0x00, 0x2b, 0x89, 0x4a, 0x0d,
	0x24, 0x96, 0xb7, 0xf0, 0xbf, 0xaa, 0xe2, 0x42, 0xca, 0x46, 0xd3, 0x9b, 0x35, 0xfb, 0x8e, 0x35,
	0xf6, 0x7e, 0xb7, 0x5a, 0xe3, 0xde, 0x63, 0xb8, 0x77, 0xda, 0x49, 0x3c, 0x81, 0x79, 0x89, 0xc0,
}

// KDF mixing mask, AES-128-ECB derivation key, and session MAC key mask.
var (
	kbsyncMD5Mask  = [16]byte{0x0e, 0x14, 0x63, 0x5d, 0xc4, 0x26, 0xfc, 0xd7, 0x60, 0xc7, 0x3a, 0x14, 0xde, 0xc4, 0x16, 0xdc}
	kbsyncAESKey   = [16]byte{0xfd, 0x48, 0xa2, 0x07, 0xaa, 0x9f, 0xf2, 0xe2, 0xe0, 0x1b, 0x83, 0xf0, 0x84, 0xfc, 0xb2, 0xfb}
	kbsyncKMACMask = [16]byte{0x02, 0xc1, 0x40, 0xa3, 0x9e, 0xaf, 0xbd, 0x1a, 0x71, 0x1d, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d}
)

type kbsyncPlaintextRandom struct {
	TagNoise    [7]uint32
	SessionID31 uint32
	Salt48NZ    [48]byte
	Ephemeral16 [16]byte
}

func kbsyncMaj8(a, b, c byte) byte {
	return (a & b) | (a & c) | (b & c)
}

func kbsyncRor8NonZero(v, r byte) byte {
	r &= 7
	if r == 0 {
		return 0
	}
	return bits.RotateLeft8(v, -int(r))
}

func kbsyncPrimANLFSR(B *[kbsyncPrimAStateN]byte) {
	for i := uint32(0); i < 4*kbsyncPrimAStateN; i++ {
		c := bits.RotateLeft8(B[(i-13)%kbsyncPrimAStateN], 3)
		b := bits.RotateLeft8(B[(i-57)%kbsyncPrimAStateN], 5)
		a := bits.RotateLeft8(B[(i-155)%kbsyncPrimAStateN], 7)
		idx := i % kbsyncPrimAStateN
		B[idx] = (B[idx] ^ c) + b - a
	}
}

func kbsyncPrimAInject(B *[kbsyncPrimAStateN]byte, inA, inB *[64]byte) [16]byte {
	T := &kbsyncPrimAT0
	b := *B

	lk1 := inB[b[18]&0x3f]
	inA[7] = ((b[25] >> 1) & 0x43) ^ 0x3c // live: read by dynamic inA[...&0x3f] lookups before overwrite
	u1 := (lk1*lk1 + 0xcc) ^ 0x3c
	inA[55] = (u1 & 0x09) | (kbsyncMaj8(u1, b[138], 0xb0) & 0xf6)

	lk2 := inA[b[179]&0x3f]
	s150 := (2 * b[150] * b[150]) ^ 0x18
	inB[15] = ^((s150 & lk2) | (b[237] & ^s150)) + 0x49

	lk3 := inB[b[195]&0x3f]
	lk3Sq := lk3 * lk3
	inB[47] = (lk3Sq*lk3Sq + 0xb5) ^ 0x80

	lk4 := T[b[33]&0x3f]
	inB[0] = 0x11
	inB[23] = b[174] + 0xfa // live: read by dynamic inB[...&0x3f] lookups before overwrite

	lk5 := inA[u1&0x3f]
	inA[61] = 0xec
	lk6 := inA[b[167]&0x3f]
	w8 := kbsyncMaj8(kbsyncMaj8(b[234], b[20], 0x14), (lk6&0x18)^0xe7, 0xe1) + 0x29
	inA[12] = w8

	lk7 := inB[b[201]&0x3f]
	lk8 := inA[b[171]&0x3f]
	inB[43] = (lk8 & 0x40) + ((lk7 / 3) & 0x3f) + 0x9b

	lk9 := inB[b[196]&0x3f]
	lk10 := T[b[117]&0x3f]
	inB[32] = b[89] + 0x24

	m64 := kbsyncMaj8(kbsyncMaj8(b[202], b[200], 0x72), lk4+b[112], 0xa1) ^ 0x3c
	lk11 := inB[(0xff-m64)&0x3f]
	B[70] = b[70] + kbsyncMaj8(lk11+0xe2, 24*b[174], 0x7a)
	B[58] = ((b[154] + 0x18) & 0xe7) ^ 0x18
	B[230] = b[230] + 0xd6

	inA[19] = inA[b[38]&0x3f]
	inA[25] = 0xe1 - b[156]
	lk13 := T[b[29]&0x3f]
	lk14 := T[b[153]&0x3f]
	lk15 := T[b[173]&0x3f]
	w16 := ((lk14 & 0xd6) ^ 0xfe) + ((lk15 & 0xe7) ^ 0xe7) + 0xb1
	inB[26] = w16
	inA[41] = 0xb6 * b[240]

	lk16 := inB[u1&0x3f]
	B[192] = (lk16 & 0x90) ^ 0x03
	inB[34] = 0x22
	inA[33] = 0xcc
	lk17 := T[b[217]&0x3f]
	inA[32] = 0x47
	lk18 := inA[b[253]&0x3f]
	B[104] = b[104] + ((lk18 & 0x0a) | (kbsyncRor8NonZero(b[249]^s150, lk17) & 0xf0))

	inB[48] = 0xf2
	lk19 := inB[b[163]&0x3f]
	lk20 := inA[((b[128]+0x07)&0x3f)^0x1f]
	lk21 := inB[b[3]&0x3f]
	B[222] = b[222] - ((kbsyncMaj8(lk21, b[80], 0x88)*((lk20&0xe7)|(lk19&0x18)) + 0xb9) ^ 0x80) + 0x39

	inA[51] = 0x87
	inA[7] = 0xe2
	inB[8] = (b[232] & 0xa5) + 0xcc
	lk22 := inA[b[8]&0x3f]
	p28 := (lk10 & 0x98) | ((lk9 & 0x23) ^ 0x21)
	inB[26] = (kbsyncMaj8(b[23], lk22, 0xa3) + (((p28 ^ 0x7d) & b[67]) | (p28 & 0x04))) ^ w16

	lk23 := inB[b[61]&0x3f]
	lk24 := inA[b[25]&0x3f]
	lk25 := T[b[98]&0x3f]
	B[189] = b[189] + (((lk24 & lk23) ^ (lk25 & 0x78)) ^ 0x01) + 0x80

	lk26 := inA[b[55]&0x3f]
	w30 := (lk26^1)*(lk26^1) + 0x89
	inB[62] = w30
	lk27 := inA[b[202]&0x3f]
	q218 := (b[218] / 3) & 0x7d
	lk28 := T[(0x39-q218)&0x3f]
	inA[48] = 0xa0 - ((lk28 ^ 0x61) & 0x06) - (lk27 & 0xe1)

	B[22] = b[22] - b[87]
	lk29 := inA[b[200]&0x3f]
	B[76] = b[76] ^ kbsyncMaj8(lk29>>1, w30, 0x14)

	lk30 := inA[(3*lk5*lk5+0x36)&0x3f]
	inB[37] = 0xaa - lk30
	B[253] = b[253] + ((b[75] & 0xbe) ^ 0x26) + 0x40
	inB[23] = b[148]

	lk31 := T[b[168]&0x3f]
	lk32 := T[b[252]&0x3f]
	inB[50] = ((((lk32 ^ 0x61) & 0xa4) ^ 0x8d) - ^kbsyncMaj8(b[161], lk31, w8)) ^ 0xb7

	lk33 := T[b[236]&0x3f]
	w38 := (lk33 ^ 0x7f) + 0x5b
	inB[57] = w38
	inA[18] = (((((b[235]*b[41] + 0x80) ^ 0x57) & 0x85) ^ 0x13) | 0x48) ^ 0x32
	inA[10] = 0x76 - b[30]

	lk34 := inA[b[116]&0x3f]
	inB[18] = 0x47 - lk34
	lk35 := inB[((b[128]+0x07)&0x3f)^0x1f]
	B[78] = b[78] + (lk35 & 0x7a) + 0x01

	lk37 := T[(b[36]&0x3c)|(((b[36]&0x03)^0x3c)&0xe2)]
	B[160] = b[160] ^ lk37
	B[103] = b[103] + 0x51

	lk38 := T[b[211]&0x3f]
	q38 := w38 / 3
	inA[23] = (((lk38 ^ 0x36) & ^q38) | (q38 & 0x49)) ^ 0xd5
	lk39 := T[b[185]&0x3f]
	lk40 := inA[b[120]&0x3f]
	inB[28] = 0xf8

	return [16]byte{
		(b[249] ^ s150) + 0xd9,
		0xdd - m64,
		0xa1,
		(0x5e - b[128]) - (lk13 / 15) + 0x43,
		0xa1,
		(lk9 & 0x23) - (lk10 & 0x98) + 0xf9,
		0xa1,
		0xa1,
		0x3b,
		0xf6,
		0x3b - kbsyncRor8NonZero(0xbd, (lk39&0xbd)|(lk40&0x42)),
		^q218 + 0x3c,
		0x3b,
		b[130] + 0x3b,
		0x3b,
		3*lk5*lk5 + 0xda + u1 + 0xc4,
	}
}

func kbsyncPrimAFold(out *[16]byte, B *[kbsyncPrimAStateN]byte, inA, inB *[64]byte) {
	for i := 0; i < 64; i++ {
		out[i&15] ^= inA[i]
	}
	for i := 0; i < 64; i++ {
		out[i&15] ^= inB[i]
	}
	for i := 0; i < kbsyncPrimAStateN; i++ {
		out[i&15] ^= B[i]
	}
}

func kbsyncPrimALFSR(out *[16]byte) {
	for i := uint32(0); i < kbsyncPrimALFSRCnt; i++ {
		out[i&15] ^= bits.RotateLeft8(out[(i-7)&15], 1) ^
			bits.RotateLeft8(out[(i-0x25)&15], 6) ^
			bits.RotateLeft8(out[(i-0xb1)&15], 5)
	}
}

func deriveKBSyncCont255(hw []byte, nonce [12]byte) ([255]byte, error) {
	var cont [255]byte
	if len(hw) < KBSyncMinHWLen || len(hw) > KBSyncMaxHWLen {
		return cont, fmt.Errorf("kbsync: invalid hardware id length %d (want %d..%d)", len(hw), KBSyncMinHWLen, KBSyncMaxHWLen)
	}
	cont = kbsyncTpl255
	for i, b := range hw {
		cont[i] ^= b
	}
	for i := 0; i < kbsyncNonceLen; i++ {
		cont[len(hw)+i] ^= nonce[i]
	}
	for i := 0; i < len(hw)+8; i++ {
		cont[i] += byte((i ^ 1) - ((i + 0x37) ^ 0xf3))
	}

	tileLen := len(hw) + 20
	var B [kbsyncPrimAStateN]byte
	for i := range B {
		B[i] = cont[i%tileLen]
	}
	kbsyncPrimANLFSR(&B)
	inA := kbsyncPrimAInA
	inB := kbsyncPrimAInB
	out := kbsyncPrimAInject(&B, &inA, &inB)
	kbsyncPrimAFold(&out, &B, &inA, &inB)
	kbsyncPrimALFSR(&out)
	copy(cont[0:16], out[:])
	return cont, nil
}

// deriveKBSyncKeys derives the per-request AES-128-CBC key and HMAC-SHA1 key
// from (hw, dsid, nonce).
func deriveKBSyncKeys(hw []byte, dsid uint64, nonce [12]byte) (kAES, kMAC [16]byte, err error) {
	cont255, err := deriveKBSyncCont255(hw, nonce)
	if err != nil {
		return kAES, kMAC, err
	}
	var md5In [8 + 255]byte
	binary.BigEndian.PutUint64(md5In[0:8], dsid)
	copy(md5In[8:], cont255[:])
	digest := md5.Sum(md5In[:])

	var aesIn [16]byte
	for i := range aesIn {
		aesIn[i] = digest[i] ^ kbsyncMD5Mask[i]
	}
	block, err := aes.NewCipher(kbsyncAESKey[:])
	if err != nil {
		return kAES, kMAC, err
	}
	block.Encrypt(kAES[:], aesIn[:])
	for i := range kMAC {
		kMAC[i] = kAES[i] ^ kbsyncKMACMask[i]
	}
	return kAES, kMAC, nil
}

func fillKBSyncNonZero(r io.Reader, dst []byte) error {
	var b [1]byte
	for i := 0; i < len(dst); {
		if _, err := io.ReadFull(r, b[:]); err != nil {
			return err
		}
		if b[0] != 0 {
			dst[i] = b[0]
			i++
		}
	}
	return nil
}

func fillKBSyncPlaintextRandom(r io.Reader) (kbsyncPlaintextRandom, error) {
	var out kbsyncPlaintextRandom
	var buf [32]byte
	if _, err := io.ReadFull(r, buf[:]); err != nil {
		return out, err
	}
	for i := 0; i < 7; i++ {
		out.TagNoise[i] = binary.BigEndian.Uint32(buf[i*4:])
	}
	out.SessionID31 = binary.BigEndian.Uint32(buf[28:32]) & 0x7fffffff
	if err := fillKBSyncNonZero(r, out.Ephemeral16[:]); err != nil {
		return out, err
	}
	if err := fillKBSyncNonZero(r, out.Salt48NZ[:]); err != nil {
		return out, err
	}
	return out, nil
}

// encodeKBSyncObfU32 encodes (bitWidth, value) in bit-width-tagged format:
// bits[31..27] = bitWidth, bits[width-1..0] = value, middle bits = noise.
func encodeKBSyncObfU32(bitWidth, value, noise uint32) uint32 {
	lowMask := (uint32(1) << bitWidth) - 1
	noiseMask := ((uint32(1) << 27) - 1) & ^lowMask
	return (bitWidth << 27) | (noise & noiseMask) | (value & lowMask)
}

func buildKBSyncPlaintext176(arg2, txType uint32, rnd kbsyncPlaintextRandom) ([kbsyncBodyLen]byte, error) {
	var pt [kbsyncBodyLen]byte
	for _, b := range rnd.Salt48NZ {
		if b == 0 {
			return pt, errors.New("kbsync: salt must not contain zero bytes")
		}
	}
	binary.BigEndian.PutUint32(pt[0:4], 156)
	pt[4], pt[5], pt[6], pt[7] = 0x06, 0x08, 0x01, 0x00
	binary.BigEndian.PutUint32(pt[8:12], arg2)
	binary.BigEndian.PutUint32(pt[12:16], 1)
	binary.BigEndian.PutUint32(pt[16:20], 0)
	binary.BigEndian.PutUint32(pt[20:24], txType)
	binary.BigEndian.PutUint32(pt[24:28], 116)
	pt[28] = 0x01
	binary.BigEndian.PutUint32(pt[29:33], encodeKBSyncObfU32(3, 6, rnd.TagNoise[0]))

	// TLV #1: tag=0x184be410, len=1, val=0x02
	binary.BigEndian.PutUint32(pt[33:37], 0x184be410)
	binary.BigEndian.PutUint32(pt[37:41], encodeKBSyncObfU32(1, 1, rnd.TagNoise[1]))
	pt[41] = 0x02

	// TLV #2: tag=0x92da105c, len=52 = SessionID31(4B) || Salt48NZ(48B)
	binary.BigEndian.PutUint32(pt[42:46], 0x92da105c)
	binary.BigEndian.PutUint32(pt[46:50], encodeKBSyncObfU32(6, 52, rnd.TagNoise[2]))
	binary.BigEndian.PutUint32(pt[50:54], rnd.SessionID31&0x7fffffff)
	copy(pt[54:102], rnd.Salt48NZ[:])

	// TLV #3: tag=0x1b94cbe1, len=1, val=0x01
	binary.BigEndian.PutUint32(pt[102:106], 0x1b94cbe1)
	binary.BigEndian.PutUint32(pt[106:110], encodeKBSyncObfU32(1, 1, rnd.TagNoise[3]))
	pt[110] = 0x01

	// TLV #4: tag=0xe403dd27, len=1, val=0x01
	binary.BigEndian.PutUint32(pt[111:115], 0xe403dd27)
	binary.BigEndian.PutUint32(pt[115:119], encodeKBSyncObfU32(1, 1, rnd.TagNoise[4]))
	pt[119] = 0x01

	// TLV #5: tag=0xb4f8409a, len=4, val=1
	binary.BigEndian.PutUint32(pt[120:124], 0xb4f8409a)
	binary.BigEndian.PutUint32(pt[124:128], encodeKBSyncObfU32(3, 4, rnd.TagNoise[5]))
	binary.BigEndian.PutUint32(pt[128:132], 1)

	// TLV #6: tag=0x48223fa7, len=4, val=2
	binary.BigEndian.PutUint32(pt[132:136], 0x48223fa7)
	binary.BigEndian.PutUint32(pt[136:140], encodeKBSyncObfU32(3, 4, rnd.TagNoise[6]))
	binary.BigEndian.PutUint32(pt[140:144], 2)

	// Ephemeral 16B non-zero key material + 16B zero padding block.
	copy(pt[144:160], rnd.Ephemeral16[:])
	return pt, nil
}

func encryptKBSyncCBC176(kAES [16]byte, pt [kbsyncBodyLen]byte) ([kbsyncBodyLen]byte, error) {
	var ct [kbsyncBodyLen]byte
	block, err := aes.NewCipher(kAES[:])
	if err != nil {
		return ct, err
	}
	cipher.NewCBCEncrypter(block, kbsyncFixedIV[:]).CryptBlocks(ct[:], pt[:])
	return ct, nil
}

func decryptKBSyncCBC176(kAES [16]byte, ct [kbsyncBodyLen]byte) ([kbsyncBodyLen]byte, error) {
	var pt [kbsyncBodyLen]byte
	block, err := aes.NewCipher(kAES[:])
	if err != nil {
		return pt, err
	}
	cipher.NewCBCDecrypter(block, kbsyncFixedIV[:]).CryptBlocks(pt[:], ct[:])
	return pt, nil
}

func computeKBSyncMAC(kMAC [16]byte, prefix192 []byte) ([kbsyncMACLen]byte, error) {
	var out [kbsyncMACLen]byte
	if len(prefix192) != kbsyncPrefixLen {
		return out, errors.New("kbsync: prefix must be 192 bytes")
	}
	h := hmac.New(sha1.New, kMAC[:])
	h.Write(prefix192)
	copy(out[:], h.Sum(nil))
	return out, nil
}

func verifyKBSyncMAC(kMAC [16]byte, blob []byte) bool {
	if len(blob) != KBSyncBlobLen {
		return false
	}
	want, err := computeKBSyncMAC(kMAC, blob[:kbsyncPrefixLen])
	if err != nil {
		return false
	}
	return subtle.ConstantTimeCompare(want[:], blob[kbsyncPrefixLen:]) == 1
}

func generateKBSyncDeterministic(hw []byte, dsid uint64, arg2, txType uint32, nonce [12]byte, rnd kbsyncPlaintextRandom) ([]byte, error) {
	if len(hw) < KBSyncMinHWLen || len(hw) > KBSyncMaxHWLen {
		return nil, fmt.Errorf("kbsync: invalid hardware id length %d (want %d..%d)", len(hw), KBSyncMinHWLen, KBSyncMaxHWLen)
	}
	if dsid == 0 {
		return nil, errors.New("kbsync: requires a nonzero account DSID")
	}
	kAES, kMAC, err := deriveKBSyncKeys(hw, dsid, nonce)
	if err != nil {
		return nil, err
	}
	pt, err := buildKBSyncPlaintext176(arg2, txType, rnd)
	if err != nil {
		return nil, err
	}
	ct, err := encryptKBSyncCBC176(kAES, pt)
	if err != nil {
		return nil, err
	}
	out := make([]byte, KBSyncBlobLen)
	binary.BigEndian.PutUint32(out[0:4], KBSyncHeaderMagic)
	copy(out[4:16], nonce[:])
	copy(out[16:192], ct[:])
	mac, err := computeKBSyncMAC(kMAC, out[:kbsyncPrefixLen])
	if err != nil {
		return nil, err
	}
	copy(out[192:212], mac[:])
	return out, nil
}

// GenerateKBSync generates a 212-byte FairPlay KBSync blob using crypto/rand
// and the default StoreAgent transaction type (1).
func GenerateKBSync(hw []byte, dsid uint64) ([]byte, error) {
	return GenerateKBSyncWithTx(hw, dsid, KBSyncDefaultTxType, rand.Reader)
}

// GenerateKBSyncWithTx generates a 212-byte FairPlay KBSync blob for the given
// hardware identifier (1..20 bytes), nonzero DSID, transaction type (typically
// 0 or 1), and random source (nil defaults to crypto/rand.Reader).
func GenerateKBSyncWithTx(hw []byte, dsid uint64, txType uint32, rng io.Reader) ([]byte, error) {
	if len(hw) < KBSyncMinHWLen || len(hw) > KBSyncMaxHWLen {
		return nil, fmt.Errorf("kbsync: invalid hardware id length %d (want %d..%d)", len(hw), KBSyncMinHWLen, KBSyncMaxHWLen)
	}
	if dsid == 0 {
		return nil, errors.New("kbsync: requires a nonzero account DSID")
	}
	if rng == nil {
		rng = rand.Reader
	}
	var nonce [kbsyncNonceLen]byte
	if _, err := io.ReadFull(rng, nonce[:]); err != nil {
		return nil, fmt.Errorf("kbsync: read nonce: %w", err)
	}
	ptRnd, err := fillKBSyncPlaintextRandom(rng)
	if err != nil {
		return nil, fmt.Errorf("kbsync: read payload entropy: %w", err)
	}
	return generateKBSyncDeterministic(hw, dsid, 0, txType, nonce, ptRnd)
}
