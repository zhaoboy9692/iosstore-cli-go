// Pure-Go, zero-CGO CoreADI EndProvisioning (375B PTM + 16B tk + session -> 493B adi.pb).
//
// Textbook Go standard library cryptography (crypto/aes, crypto/cipher, crypto/sha256,
// plus ComputeSPIMTag and adipb_crypto.go primitives):
//   - Stage 1:
//       1. Validate PTM 375B structure (version=4, payloadLen=320) and 20B tag via ComputeSPIMTag.
//       2. Decrypt session a9f0[240] (spim[8:248]) with AES-128-CBC(efKA9F0, efIVA9F0) -> plain240[240].
//       3. Extract 4 row-wise GF(2) 8x8 matrices A[0..3] from plain240[176:240] and recover the
//          11 standard AES-128 round keys rk[0..10] from plain240[0:176] via R_r^-1 = S_r^-1 * A_r^-1.
//       4. Compute aaf0 = AES-128-Encrypt-10Rounds(tk, rk[0..10]) and K_ptm = AES-128-Encrypt(efKF110, aaf0).
//       5. Decrypt PTM inner 320B with AES-128-CBC(K_ptm, ptm[4:20], ptm[24:344]) -> (N3[272], digest32[32], ptmTimeSec).
//   - Gate 1: Constant-time comparison of digest32 vs session.Digest; returns -45006 on mismatch.
//   - Gate 2: Timestamp window check |timeSec - ptmTimeSec| <= 90; returns -45036 if out of window.
//   - Stage 2:
//       1. Read session.SerN1 and session.N2 directly from ADIProvisionSession.
//       2. Assemble 432B plainSer432 (fixed TLV headers + serN1[60] + N3[272] + AES-CBC-Enc(Store, N2^otpF2N2Mask)).
//       3. Deterministically derive f2=17 header bytes + 16B IV, bind (deviceID, f2Hdr) -> (K_tag, K_L3)
//          via deriveADIPBCont255Pure / deriveADIPBKTagFromCont255 / deriveADIPBKL3FromUnmH1,
//          encrypt plainSer432 with AES-128-CBC(K_L3, IV), and append 20B trailer via ComputeADIPBTagWithKey.
//
// Zero SSA, zero VM, zero embedded blobs, zero CGO, completely race-free.
package adi

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"sync"
)

// ADIProvisionSession carries the typed provisioning session state exported by
// StartProvisioningWithSessionPure and consumed by EndProvisioningPure.
type ADIProvisionSession struct {
	SPIMBody [240]byte // spim[8:248]
	Digest   [32]byte  // 32B session digest verified against PTM
	SerN1    [60]byte  // serialized N1 generated in StartProvisioning
	N2       [32]byte  // 32B session N2 secret
	Entropy  [64]byte  // 64B session entropy slice for deterministic IV/f2 derivation
}

const (
	efPTMLen        = 375
	efTKLen         = 16
	efDeviceIDLen   = 16
	efMaxMallocSize = uint64(0x100000)
	efTimeWindowSec = int64(90)
	efOutF2Len      = 17
	efOutADIPBLen   = 476 + efOutF2Len // 493 bytes
)

// ---------------------------------------------------------------------------
// Static CoreADI EndProvisioning cryptographic constants (libCoreADI.so)
// ---------------------------------------------------------------------------
var (
	// AES-128-CBC key and IV for decrypting spim[8:248] (240B -> plain240[240]).
	efKA9F0  = [16]byte{0x5b, 0x9c, 0x0d, 0x23, 0x43, 0xa4, 0xf2, 0xa1, 0xa1, 0x28, 0xe1, 0x0d, 0x95, 0xfa, 0xa9, 0x0a}
	efIVA9F0 = [16]byte{0xdc, 0x8e, 0xb0, 0x99, 0xf5, 0xe5, 0x5f, 0x7c, 0x31, 0x7d, 0x1d, 0xbf, 0x37, 0xc7, 0x01, 0x6a}

	// AES-128-ECB key for K_ptm = AES-128-Encrypt(efKF110, aaf0).
	efKF110 = [16]byte{0x87, 0xfd, 0x49, 0x51, 0x71, 0xc6, 0x5b, 0x9a, 0x87, 0x1e, 0xe1, 0x65, 0x61, 0xd6, 0x8b, 0xb8}

	// Row-wise 8x8 GF(2) matrices (column vectors) and 4B mask from spim[8:248] Dual-AES output encoding.
	efMF86 = [4][8]byte{
		{0x9f, 0xdd, 0x71, 0x88, 0x89, 0x75, 0x68, 0xd5},
		{0x3b, 0x29, 0x45, 0x6f, 0x48, 0x5b, 0x64, 0xa9},
		{0xc1, 0xee, 0x7b, 0xe6, 0x79, 0x29, 0xb5, 0x10},
		{0xcf, 0x66, 0x65, 0xee, 0x7c, 0xec, 0x9c, 0xb9},
	}
	efCMask4 = [4]byte{0x49, 0x40, 0x59, 0x65}

	// Dynamic A[0..3] row-matrix extraction map and zero-plaintext offsets over plain240[176:240].
	efAIdxMap = [4][8]int{
		{36, 19, 45, 2, 52, 29, 34, 25},
		{60, 50, 24, 17, 33, 28, 35, 41},
		{30, 20, 7, 15, 4, 44, 38, 37},
		{5, 21, 61, 14, 56, 51, 26, 11},
	}
	efAZero = [4][8]byte{
		{0xef, 0x17, 0xca, 0x0d, 0xef, 0x30, 0x3d, 0x96},
		{0xf3, 0x03, 0x6d, 0x19, 0x25, 0x66, 0x7b, 0xc4},
		{0x2a, 0x95, 0xd0, 0x1e, 0x14, 0xfa, 0xe5, 0x61},
		{0xc1, 0xf6, 0x0b, 0xe7, 0x8c, 0xb3, 0xc9, 0x26},
	}

	// Static Dual-AES base row matrices S[0..3] (R[r] = A[r] * S[r]).
	efSMat = [4][8]byte{
		{0x98, 0xd1, 0x42, 0xfb, 0xd0, 0xcf, 0x37, 0xaa},
		{0x4f, 0xb6, 0x57, 0x4c, 0x3f, 0x05, 0x83, 0x77},
		{0x23, 0xc4, 0xce, 0x08, 0xc0, 0x52, 0x99, 0x32},
		{0xeb, 0x14, 0xae, 0xd7, 0x4c, 0xd3, 0x8a, 0xf5},
	}

	// Static Dual-R-space round-key XOR constants for the 10-round tk cipher.
	efDualC = [11][16]byte{
		{0xaa, 0xfa, 0x16, 0xf5, 0x74, 0x88, 0x63, 0xaa, 0xd0, 0xb4, 0xf1, 0x7a, 0x60, 0x9f, 0xe3, 0x26},
		{0x2e, 0xa9, 0xc3, 0xf9, 0x34, 0x37, 0xb0, 0x2e, 0x75, 0xc0, 0x2e, 0x43, 0x72, 0xa9, 0xd9, 0xb1},
		{0x3e, 0x77, 0xa0, 0xf4, 0x43, 0x82, 0x23, 0x3f, 0xd7, 0x25, 0x24, 0xd5, 0xd6, 0x95, 0x9c, 0xfd},
		{0x21, 0x2b, 0xfa, 0x5d, 0x6b, 0x4a, 0x5e, 0xe6, 0xae, 0x23, 0xfd, 0x1f, 0xdb, 0xf8, 0xf1, 0x4b},
		{0xf3, 0xdd, 0x75, 0x65, 0x68, 0x45, 0x9c, 0xf8, 0x54, 0x2b, 0x57, 0xec, 0x2b, 0xdc, 0x4d, 0x7c},
		{0x56, 0xb8, 0xd3, 0xae, 0x25, 0xa4, 0x9e, 0x37, 0x46, 0xd5, 0x21, 0x9d, 0xba, 0x78, 0xd9, 0x49},
		{0x67, 0x61, 0x98, 0x20, 0x30, 0x56, 0x45, 0xfd, 0xaa, 0x3b, 0xa2, 0xd9, 0xe8, 0x08, 0x2b, 0xc0},
		{0x0c, 0xd0, 0x99, 0x1e, 0xdc, 0x90, 0x19, 0x24, 0x2a, 0xfb, 0x94, 0xac, 0x9a, 0x87, 0xe4, 0xdc},
		{0x4f, 0x7d, 0x9d, 0x36, 0x6e, 0x50, 0xc3, 0x0d, 0x60, 0x23, 0xb7, 0xa0, 0x68, 0xde, 0x6f, 0x65},
		{0xc1, 0xf4, 0x29, 0xd4, 0x9f, 0x4f, 0x66, 0x00, 0xaa, 0x9c, 0xb7, 0x54, 0x49, 0x9b, 0x01, 0xd7},
		{0xcc, 0xa1, 0x6e, 0x99, 0x5f, 0xcd, 0x3f, 0xb6, 0xbd, 0x62, 0xf0, 0xf6, 0xe7, 0xd5, 0x04, 0xf4},
	}

	// Standard AES S-box for the 10-round explicit-round-key encryption of tk.
	efAESSbox = [256]byte{
		0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
		0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
		0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
		0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
		0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
		0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
		0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
		0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
		0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
		0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
		0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
		0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
		0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
		0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
		0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
		0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
	}

	// Fixed TLV framing headers of the 432-byte plaintext CoreADI serialized record.
	efPlainSerHdr36 = [36]byte{
		0x00, 0x00, 0x00, 0x01, '0', '9', ' ', '3',
		0x00, 0x00, 0x01, 0xa4, '4', ' ', '8', '7',
		0x00, 0x00, 0x00, 0x08, 0xff, 0xff, 0xff, 0xff,
		0xff, 0xff, 0xff, 0xff, ' ', '5', 'e', ' ',
		0x00, 0x00, 0x00, 0x3c,
	}
	efPlainSerTagN3 = [8]byte{'c', '3', ' ', '5', 0x00, 0x00, 0x01, 0x10}
	efPlainSerTagN2 = [8]byte{'2', '\n', '0', '0', 0x00, 0x00, 0x00, 0x20}
	efPlainSerTail  = [16]byte{0x8f, 0x72, 0xb0, 0x1c, 0x00, 0x00, 0x00, 0x08, 0, 0, 0, 0, 0, 0, 0, 0}

	efSInvOnce sync.Once
	efSInvMat  [4][8]byte
)

// ---------------------------------------------------------------------------
// GF(2) 8x8 linear algebra and explicit-round-key AES-128 helpers
// ---------------------------------------------------------------------------
func efRotL8(v byte, n uint) byte {
	n &= 7
	return (v << n) | (v >> (8 - n))
}

func efRotR8(v byte, n uint) byte {
	n &= 7
	return (v >> n) | (v << (8 - n))
}

func efApplyGF2Mat(cols [8]byte, x byte) byte {
	var r byte
	for i := uint(0); i < 8; i++ {
		if (x>>i)&1 != 0 {
			r ^= cols[i]
		}
	}
	return r
}

func efInvertGF2Mat(cols [8]byte) ([8]byte, bool) {
	var inv [8]byte
	var tbl [256]byte
	var seen [256]bool
	cnt := 0
	for x := 0; x < 256; x++ {
		y := efApplyGF2Mat(cols, byte(x))
		if !seen[y] {
			seen[y] = true
			cnt++
		}
		tbl[y] = byte(x)
	}
	if cnt != 256 {
		return inv, false
	}
	for b := uint(0); b < 8; b++ {
		inv[b] = tbl[1<<b]
	}
	return inv, true
}

func efInitSInv() {
	for r := 0; r < 4; r++ {
		inv, ok := efInvertGF2Mat(efSMat[r])
		if !ok {
			panic("adi end pure: static S matrix not invertible")
		}
		efSInvMat[r] = inv
	}
}

func efAES10Encrypt(in [16]byte, rks [11][16]byte) [16]byte {
	st := in
	for i := 0; i < 16; i++ {
		st[i] ^= rks[0][i]
	}
	for r := 1; r <= 10; r++ {
		for i := 0; i < 16; i++ {
			st[i] = efAESSbox[st[i]]
		}
		var sr [16]byte
		for c := 0; c < 4; c++ {
			for row := 0; row < 4; row++ {
				sr[c*4+row] = st[((c+row)%4)*4+row]
			}
		}
		if r < 10 {
			st = adipbAESMixColumns(sr)
		} else {
			st = sr
		}
		for i := 0; i < 16; i++ {
			st[i] ^= rks[r][i]
		}
	}
	return st
}

// ---------------------------------------------------------------------------
// Stage 1: PTM tag verification, K_ptm derivation, PTM 320B decryption
// ---------------------------------------------------------------------------
func efDerivePTMKey(a9f0 []byte, tk [16]byte) ([16]byte, error) {
	var kPTM [16]byte
	if len(a9f0) != 240 {
		return kPTM, fmt.Errorf("adi end pure: session a9f0 must be 240 bytes, got %d", len(a9f0))
	}
	efSInvOnce.Do(efInitSInv)

	// 1. Decrypt 240B spim[8:248] with AES-128-CBC(efKA9F0, efIVA9F0).
	blkA9, err := aes.NewCipher(efKA9F0[:])
	if err != nil {
		return kPTM, err
	}
	var plain240 [240]byte
	cipher.NewCBCDecrypter(blkA9, efIVA9F0[:]).CryptBlocks(plain240[:], a9f0)

	// 2. Reconstruct 4 dynamic row matrices A[0..3] from plain240[176:240] and invert them.
	var Ainv [4][8]byte
	for r := 0; r < 4; r++ {
		var Ar [8]byte
		for c := 0; c < 8; c++ {
			Ar[c] = efApplyGF2Mat(efMF86[r], efRotL8(plain240[176+efAIdxMap[r][c]], uint(c))) ^ efAZero[r][c]
		}
		inv, ok := efInvertGF2Mat(Ar)
		if !ok {
			return kPTM, fmt.Errorf("adi end pure: session row matrix A[%d] is singular", r)
		}
		Ainv[r] = inv
	}

	// 3. Unmask all 11 AES-128 round keys into standard space.
	var rks [11][16]byte
	for round := 0; round < 11; round++ {
		for i := 0; i < 16; i++ {
			row := i & 3
			c3v := efApplyGF2Mat(efMF86[row], plain240[round*16+i]) ^ efCMask4[row]
			rks[round][i] = efApplyGF2Mat(efSInvMat[row], efApplyGF2Mat(Ainv[row], c3v^efDualC[round][i]))
		}
	}

	// 4. Encrypt tk with the 10-round cipher -> aaf0, then K_ptm = AES-128-Enc(efKF110, aaf0).
	aaf0 := efAES10Encrypt(tk, rks)
	blkF110, err := aes.NewCipher(efKF110[:])
	if err != nil {
		return kPTM, err
	}
	blkF110.Encrypt(kPTM[:], aaf0[:])
	return kPTM, nil
}

// ---------------------------------------------------------------------------
// Stage 2: plainSer432 assembly and 493B adi.pb packing
// ---------------------------------------------------------------------------
func efAssemblePlainSer432(serN1 [60]byte, n2 [32]byte, n3 [272]byte) ([432]byte, error) {
	var plain [432]byte
	syncInit()
	if syncInitErr != nil {
		return plain, fmt.Errorf("adi end pure: init stream cipher: %w", syncInitErr)
	}
	copy(plain[0:36], efPlainSerHdr36[:])
	copy(plain[36:96], serN1[:])
	copy(plain[96:104], efPlainSerTagN3[:])
	copy(plain[104:376], n3[:])
	copy(plain[376:384], efPlainSerTagN2[:])

	var n2Masked [32]byte
	for i := range n2Masked {
		n2Masked[i] = n2[i] ^ otpF2N2Mask[i]
	}
	blk, err := aes.NewCipher(syncStreamStoreCipher.Key[:])
	if err != nil {
		return plain, fmt.Errorf("adi end pure: n2 aes init: %w", err)
	}
	cipher.NewCBCEncrypter(blk, syncStreamStoreCipher.IV[:]).CryptBlocks(plain[384:416], n2Masked[:])
	copy(plain[416:432], efPlainSerTail[:])
	return plain, nil
}

func efPackADIPB493(plainSer432 [432]byte, deviceID [16]byte, f2Hdr [efOutF2Len]byte, iv [16]byte) ([]byte, error) {
	cont255 := deriveADIPBCont255Pure(deviceID, f2Hdr[:])
	unmH1, kTag := deriveADIPBKTagFromCont255(cont255)
	kL3 := deriveADIPBKL3FromUnmH1(unmH1)

	out := make([]byte, efOutADIPBLen)
	binary.BigEndian.PutUint32(out[0:4], 1)
	binary.BigEndian.PutUint32(out[4:8], efOutF2Len)
	copy(out[8:8+efOutF2Len], f2Hdr[:])
	ivOff := 8 + efOutF2Len
	copy(out[ivOff:ivOff+16], iv[:])

	blk, err := aes.NewCipher(kL3[:])
	if err != nil {
		return nil, fmt.Errorf("adi end pure: l3 aes init: %w", err)
	}
	bodyOff := ivOff + 16
	cipher.NewCBCEncrypter(blk, iv[:]).CryptBlocks(out[bodyOff:bodyOff+432], plainSer432[:])

	tag, err := ComputeADIPBTagWithKey(out, kTag)
	if err != nil {
		return nil, fmt.Errorf("adi end pure: tag compute: %w", err)
	}
	copy(out[efOutADIPBLen-pb515TrailerLen:], tag[:])
	return out, nil
}

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------
func verifyEndInputs(ptm []byte, sess *ADIProvisionSession) error {
	if len(ptm) != efPTMLen {
		return fmt.Errorf("adi end pure: ptm must be %d bytes, got %d", efPTMLen, len(ptm))
	}
	if sess == nil {
		return errors.New("adi end pure: session must be non-nil")
	}
	return nil
}

func efEndProvisioningCore(
	_ bool,
	_ uint32,
	ptm []byte,
	tk [16]byte,
	deviceID [16]byte,
	sess *ADIProvisionSession,
	timeSec, _ int64,
	bypassDigestGate bool,
) (ret32 int32, adiPB []byte, digest32 [32]byte, n1 [60]byte, n2 [32]byte, n3 [272]byte, err error) {
	if err = verifyEndInputs(ptm, sess); err != nil {
		return 0, nil, digest32, n1, n2, n3, err
	}

	// Stage 1a: PTM 375B header + 20B tag verification (ComputeSPIMTag).
	if ver := binary.BigEndian.Uint32(ptm[0:4]); ver != 4 {
		return 0, nil, digest32, n1, n2, n3, fmt.Errorf("adi end pure: unsupported ptm version %d", ver)
	}
	if payloadLen := binary.BigEndian.Uint32(ptm[20:24]); payloadLen != 320 {
		return 0, nil, digest32, n1, n2, n3, fmt.Errorf("adi end pure: unsupported ptm payload len %d", payloadLen)
	}
	wantTag, err := ComputeSPIMTag(ptm[4:371])
	if err != nil {
		return 0, nil, digest32, n1, n2, n3, err
	}
	if subtle.ConstantTimeCompare(wantTag[:], ptm[348:368]) != 1 {
		return -45006, nil, digest32, n1, n2, n3, nil
	}

	// Stage 1b: Derive K_ptm from session SPIMBody[240] and tk[16].
	kPTM, err := efDerivePTMKey(sess.SPIMBody[:], tk)
	if err != nil {
		return 0, nil, digest32, n1, n2, n3, err
	}

	// Stage 1c: Decrypt PTM 320B inner payload with AES-128-CBC(K_ptm, ptm[4:20], ptm[24:344]).
	blkPTM, err := aes.NewCipher(kPTM[:])
	if err != nil {
		return 0, nil, digest32, n1, n2, n3, err
	}
	var pt320 [320]byte
	cipher.NewCBCDecrypter(blkPTM, ptm[4:20]).CryptBlocks(pt320[:], ptm[24:344])

	allocSz := binary.BigEndian.Uint32(pt320[0:4])
	if allocSz == 0 || uint64(allocSz) > efMaxMallocSize {
		return 0, nil, digest32, n1, n2, n3, fmt.Errorf("invalid decrypted allocation size: %d", allocSz)
	}
	if allocSz != 272 || binary.BigEndian.Uint32(pt320[276:280]) != 32 {
		return 0, nil, digest32, n1, n2, n3, fmt.Errorf("adi end pure: unexpected ptm inner sizes (%d, %d)", allocSz, binary.BigEndian.Uint32(pt320[276:280]))
	}
	copy(n3[:], pt320[4:276])
	copy(digest32[:], pt320[280:312])
	ptmTimeSec := int64(binary.BigEndian.Uint32(pt320[312:316]))

	// Gate 1: 32B digest comparison vs session digest.
	if subtle.ConstantTimeCompare(digest32[:], sess.Digest[:]) != 1 && !bypassDigestGate {
		return -45006, nil, digest32, n1, n2, n3, nil
	}

	// Gate 2: Timestamp window check (ptmTimeSec - 90 <= timeSec <= ptmTimeSec + 90).
	if timeSec < ptmTimeSec-efTimeWindowSec || timeSec > ptmTimeSec+efTimeWindowSec {
		return -45036, nil, digest32, n1, n2, n3, nil
	}

	// Stage 2: Assemble plainSer432 from session SerN1/N2 and PTM N3, and pack 493B adi.pb.
	serN1 := sess.SerN1
	copy(n1[:], ComputeMID(serN1[:], pb515Pre60, pb515MIDTables))
	n2 = sess.N2

	plainSer432, err := efAssemblePlainSer432(serN1, n2, n3)
	if err != nil {
		return 0, nil, digest32, n1, n2, n3, err
	}

	// Deterministically derive the 17B f2 header and 16B IV from session entropy + inputs.
	h := sha256.New()
	h.Write(sess.Digest[:])
	h.Write(tk[:])
	h.Write(ptm[4:20])
	h.Write(sess.Entropy[:])
	sum1 := h.Sum(nil)
	h.Reset()
	h.Write(sum1)
	h.Write([]byte("adi-end-iv"))
	sum2 := h.Sum(nil)

	var f2Hdr [efOutF2Len]byte
	var iv [16]byte
	copy(f2Hdr[:], sum1[:efOutF2Len])
	copy(iv[:], sum2[:16])

	adiPB, err = efPackADIPB493(plainSer432, deviceID, f2Hdr, iv)
	if err != nil {
		return 0, nil, digest32, n1, n2, n3, err
	}
	return 0, adiPB, digest32, n1, n2, n3, nil
}

// EndProvisioningPure executes the full pure-Go CoreADI EndProvisioning pipeline:
//   - Returns ret32=0 and 493B adiPB when the digest gate and timestamp window gate both pass;
//   - Returns ret32=-45006 when digest32 does not match the session digest;
//   - Returns ret32=-45036 when the timestamp window gate rejects the timestamp.
func EndProvisioningPure(
	ptm []byte,
	tk [16]byte,
	deviceID [16]byte,
	sess *ADIProvisionSession,
	timeSec, timeUsec int64,
) (ret32 int32, adiPB []byte, digest32 [32]byte, err error) {
	ret32, adiPB, digest32, _, _, _, err = efEndProvisioningCore(false, 0, ptm, tk, deviceID, sess, timeSec, timeUsec, false)
	return ret32, adiPB, digest32, err
}

// EndProvisioningWithSessionPure executes EndProvisioningPure for an arbitrary
// StartProvisioning session ID.
func EndProvisioningWithSessionPure(
	session uint32,
	ptm []byte,
	tk [16]byte,
	deviceID [16]byte,
	sess *ADIProvisionSession,
	timeSec, timeUsec int64,
) (ret32 int32, adiPB []byte, digest32 [32]byte, err error) {
	ret32, adiPB, digest32, _, _, _, err = efEndProvisioningCore(true, session, ptm, tk, deviceID, sess, timeSec, timeUsec, false)
	return ret32, adiPB, digest32, err
}

// EndProvisioningWithSessionAndSecretsPure executes EndProvisioningWithSessionPure
// and also exports the plaintext (N1[60], N2[32], N3[272]) assembled in Stage 2
// before local adi.pb encryption, enabling device_id-independent AMD/AMDM generation.
func EndProvisioningWithSessionAndSecretsPure(
	session uint32,
	ptm []byte,
	tk [16]byte,
	deviceID [16]byte,
	sess *ADIProvisionSession,
	timeSec, timeUsec int64,
) (ret32 int32, adiPB []byte, n1 [60]byte, n2 [32]byte, n3 [272]byte, err error) {
	ret32, adiPB, _, n1, n2, n3, err = efEndProvisioningCore(true, session, ptm, tk, deviceID, sess, timeSec, timeUsec, false)
	return ret32, adiPB, n1, n2, n3, err
}
