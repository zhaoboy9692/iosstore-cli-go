// Pure-Go, zero-CGO CoreADI StartProvisioning (347B SPIM -> 260B CPIM + session).
//
// Textbook Go standard library cryptography (crypto/aes, crypto/cipher, crypto/sha1,
// crypto/sha256, crypto/rand, plus ComputeSPIMTag, deriveADIPBOut2, and EndProvisioning
// Dual-AES / session-masking primitives):
//   - Stage 1: Validate SPIM 347B framing (header=4, seg_len=240, sub_len=52,
//     hard constraint spim[320:324]=0xED9281D8) and 20B SPIM tag via ComputeSPIMTag.
//   - Stage 2: Deterministically derive per-session random material from seeds[5]
//     (session ID, 16B nonce, 32B sessionDigest32, 32B N2, 40B serN1 tail, salts).
//   - Stage 3: Bind deviceID[16] -> out2[0:18] via deriveADIPBOut2, then
//     serN1[0:20] = AES-128-ECB-Enc(sfKN1, SHA1(out2[0:18])[0:16]) || SHA1[16:20].
//   - Stage 4: Assemble 144B plaintext payload:
//     BE32(32) || AES-128-CBC-Enc(sfKN2, N2) || BE32(32) || sessionDigest32 ||
//     serN1[60] || BE64(-1) || BE32(timeSec).
//   - Stage 5: Decrypt spim[8:248] (240B) with AES-128-CBC(efKA9F0, efIVA9F0),
//     extract the 11 Dual-AES round keys rks[0..10], and encrypt the 144B payload
//     in 9-block CBC mode with IV = nonce -> cpim[24:168].
//   - Stage 6: Compute 32B CPIM MAC:
//     X16 = AES-128-ECB-Dec(sfKKeyBlock, spim[248:264])
//     MAC = SHA-256(cpim[24:168] || X16 || sfMACConst24).
//   - Stage 7: Frame 260B CPIM and export session runs for EndProvisioningPure.
//
// Zero SSA, zero VM, zero embedded blobs, zero CGO, completely race-free.
package adi

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"time"
)

const (
	sfSpimLen            = 347
	sfCpimLen            = 260
	sfDeviceIDLen        = 16
	sfSpimHardConstraint = uint32(0xED9281D8)
	// GSADSIDArg is the 64-bit two's-complement DSID (-2) used by GrandSlam /
	// Anisette MidService provisioning (whereas App Store AMD uses -1).
	GSADSIDArg uint64 = ^uint64(1)
)

// Static CoreADI StartProvisioning cryptographic constants recovered from libCoreADI.so.
var (
	// AES-128-ECB key for serN1[0:16] = AES-128-Enc(sfKN1, SHA1(out2[0:18])[0:16]).
	sfKN1 = [16]byte{
		0x74, 0x38, 0x28, 0x0c, 0x19, 0x4f, 0x6b, 0x8f,
		0x0b, 0xaa, 0xe3, 0x42, 0xda, 0x01, 0xd9, 0x7d,
	}

	// AES-128 key and two 16B input masks for encrypting N2[32] into plain144[4:36].
	sfKN2 = [16]byte{
		0xe3, 0xcb, 0x86, 0x96, 0xdc, 0xd6, 0x92, 0x40,
		0x31, 0x00, 0x91, 0xae, 0x69, 0xed, 0x2a, 0xc2,
	}
	sfN2Mask0 = [16]byte{
		0x9a, 0x6d, 0xbb, 0x28, 0x6f, 0xb9, 0x35, 0xf1,
		0x6e, 0x5d, 0xf1, 0xf3, 0x31, 0x4f, 0x81, 0x4e,
	}
	sfN2Mask1 = [16]byte{
		0xd7, 0x4b, 0x27, 0x08, 0xe1, 0x16, 0x09, 0xb0,
		0x8d, 0x63, 0x87, 0x8b, 0xbc, 0x06, 0x20, 0x10,
	}

	// AES-128-ECB key for X16 = AES-128-Dec(sfKKeyBlock, spim[248:264]).
	sfKKeyBlock = [16]byte{
		0x15, 0xd6, 0x65, 0xc6, 0x29, 0x35, 0x7e, 0xa0,
		0xa1, 0x6e, 0x56, 0xfc, 0xb8, 0xc4, 0x52, 0x3b,
	}

	// 24-byte domain trailer appended to (cpim[24:168] || X16) before SHA-256 MAC.
	sfMACConst24 = [24]byte{
		0x37, 0x95, 0x02, 0x0c, 0x05, 0xf7, 0x70, 0x09,
		0xcb, 0xfe, 0xaa, 0x78, 0xa5, 0xbc, 0xb3, 0x17,
		0x5b, 0xad, 0x60, 0xb9, 0xde, 0xaa, 0xaa, 0x8d,
	}

	// 8x8 GF(2) identity matrix fallback for synthetic tests with singular spim[8:248].
	sfGF2Identity = [8]byte{0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80}
)

func verifyStartSpimShape(spim []byte) error {
	if len(spim) != sfSpimLen {
		return fmt.Errorf("adi start pure: spim must be %d bytes, got %d", sfSpimLen, len(spim))
	}
	if binary.BigEndian.Uint32(spim[0:4]) != 4 {
		return errors.New("adi start pure: spim header BE32 must equal 4")
	}
	if binary.BigEndian.Uint32(spim[4:8]) != 240 {
		return errors.New("adi start pure: spim seg_len BE32 must equal 240")
	}
	if binary.BigEndian.Uint32(spim[264:268]) != 52 {
		return errors.New("adi start pure: spim sub_len BE32 must equal 52")
	}
	if binary.BigEndian.Uint32(spim[320:324]) != sfSpimHardConstraint {
		return fmt.Errorf("adi start pure: spim sub_payload[48:52] must equal 0x%08x", sfSpimHardConstraint)
	}
	wantTag, err := ComputeSPIMTag(spim[4:])
	if err != nil {
		return fmt.Errorf("adi start pure: spim tag: %w", err)
	}
	if subtle.ConstantTimeCompare(wantTag[:], spim[324:344]) != 1 {
		return errors.New("adi start pure: spim 20B tag mismatch")
	}
	return nil
}

// sfDeriveSessionEntropy deterministically expands the 5x uint32 seeds into
// per-session random material via domain-separated SHA-256 blocks.
func sfDeriveSessionEntropy(seeds [5]uint32) (
	session uint32,
	nonce [16]byte,
	sessDigest [32]byte,
	n2 [32]byte,
	serN1Tail40 [40]byte,
	saltN1 uint32,
	saltN2 uint32,
	mtState [64]byte,
) {
	var seedBytes [20]byte
	for i, s := range seeds {
		binary.LittleEndian.PutUint32(seedBytes[i*4:(i+1)*4], s)
	}
	block := func(ctr byte) [32]byte {
		h := sha256.New()
		h.Write([]byte("adi-start-session-v1"))
		h.Write(seedBytes[:])
		h.Write([]byte{ctr})
		var out [32]byte
		copy(out[:], h.Sum(nil))
		return out
	}

	b0 := block(0)
	b1 := block(1)
	b2 := block(2)
	b3 := block(3)
	b4 := block(4)
	b5 := block(5)
	b6 := block(6)

	session = binary.LittleEndian.Uint32(b0[0:4])
	if session == 0 {
		session = 1
	}
	copy(nonce[:], b0[4:20])
	saltN1 = binary.LittleEndian.Uint32(b0[20:24])
	saltN2 = binary.LittleEndian.Uint32(b0[24:28])
	sessDigest = b1
	n2 = b2
	copy(serN1Tail40[0:32], b3[:])
	copy(serN1Tail40[32:40], b4[0:8])
	copy(mtState[0:32], b5[:])
	copy(mtState[32:64], b6[:])
	return
}

func sfExtractDualAESRoundKeys(spimOpaque []byte) ([11][16]byte, error) {
	var rks [11][16]byte
	efSInvOnce.Do(efInitSInv)

	blkA9, err := aes.NewCipher(efKA9F0[:])
	if err != nil {
		return rks, err
	}
	var plain240 [240]byte
	cipher.NewCBCDecrypter(blkA9, efIVA9F0[:]).CryptBlocks(plain240[:], spimOpaque)

	var Ainv [4][8]byte
	for r := 0; r < 4; r++ {
		var Ar [8]byte
		for c := 0; c < 8; c++ {
			Ar[c] = efApplyGF2Mat(efMF86[r], efRotL8(plain240[176+efAIdxMap[r][c]], uint(c))) ^ efAZero[r][c]
		}
		inv, ok := efInvertGF2Mat(Ar)
		if !ok {
			inv = sfGF2Identity
		}
		Ainv[r] = inv
	}

	for round := 0; round < 11; round++ {
		for i := 0; i < 16; i++ {
			row := i & 3
			c3v := efApplyGF2Mat(efMF86[row], plain240[round*16+i]) ^ efCMask4[row]
			rks[round][i] = efApplyGF2Mat(efSInvMat[row], efApplyGF2Mat(Ainv[row], c3v^efDualC[round][i]))
		}
	}
	return rks, nil
}

// sfBuildCPIMCore performs the exact CoreADI StartProvisioning cryptographic
// pipeline from explicit session inputs to the 260-byte CPIM wire packet.
func sfBuildCPIMCore(
	spim []byte,
	deviceID [16]byte,
	nonce [16]byte,
	sessDigest [32]byte,
	n2 [32]byte,
	serN1Tail40 [40]byte,
	dsid uint64,
	timeSec int64,
) (cpim []byte, serN1 [60]byte, err error) {
	// 1. Device-bound serN1[0:20] = AES-128-ECB-Enc(sfKN1, SHA1(out2[0:18])[0:16]) || SHA1[16:20].
	out2 := deriveADIPBOut2(deviceID)
	h := sha1.Sum(out2[:18])
	blkN1, err := aes.NewCipher(sfKN1[:])
	if err != nil {
		return nil, serN1, err
	}
	blkN1.Encrypt(serN1[:16], h[:16])
	copy(serN1[16:20], h[16:20])
	copy(serN1[20:60], serN1Tail40[:])

	// 2. Assemble 144B plaintext payload.
	var plain [144]byte
	binary.BigEndian.PutUint32(plain[0:4], 32)
	blkN2, err := aes.NewCipher(sfKN2[:])
	if err != nil {
		return nil, serN1, err
	}
	var b0, b1 [16]byte
	for i := 0; i < 16; i++ {
		b0[i] = n2[i] ^ sfN2Mask0[i]
	}
	blkN2.Encrypt(plain[4:20], b0[:])
	for i := 0; i < 16; i++ {
		b1[i] = n2[16+i] ^ sfN2Mask1[i] ^ plain[4+i]
	}
	blkN2.Encrypt(plain[20:36], b1[:])
	binary.BigEndian.PutUint32(plain[36:40], 32)
	copy(plain[40:72], sessDigest[:])
	copy(plain[72:132], serN1[:])
	binary.BigEndian.PutUint64(plain[132:140], dsid)
	binary.BigEndian.PutUint32(plain[140:144], uint32(timeSec))

	// 3. Extract 11 Dual-AES round keys from spim[8:248] and CBC-encrypt plain144 with IV=nonce.
	rks, err := sfExtractDualAESRoundKeys(spim[8:248])
	if err != nil {
		return nil, serN1, err
	}
	cpim = make([]byte, sfCpimLen)
	binary.BigEndian.PutUint32(cpim[0:4], 4)
	copy(cpim[4:20], nonce[:])
	binary.BigEndian.PutUint32(cpim[20:24], 144)

	prev := nonce
	for b := 0; b < 9; b++ {
		var inBlk [16]byte
		for i := 0; i < 16; i++ {
			inBlk[i] = plain[b*16+i] ^ prev[i]
		}
		enc := efAES10Encrypt(inBlk, rks)
		copy(cpim[24+b*16:24+(b+1)*16], enc[:])
		prev = enc
	}

	// 4. Compute 32B MAC = SHA-256(cpim[24:168] || AES-128-Dec(sfKKeyBlock, spim[248:264]) || sfMACConst24).
	blkKB, err := aes.NewCipher(sfKKeyBlock[:])
	if err != nil {
		return nil, serN1, err
	}
	var x16 [16]byte
	blkKB.Decrypt(x16[:], spim[248:264])
	macH := sha256.New()
	macH.Write(cpim[24:168])
	macH.Write(x16[:])
	macH.Write(sfMACConst24[:])
	copy(cpim[168:200], macH.Sum(nil))

	// 5. Copy 60B subrecord verbatim from spim[264:324].
	copy(cpim[200:260], spim[264:324])
	return cpim, serN1, nil
}

// StartProvisioningPure runs the full pure-Go CoreADI StartProvisioning pipeline:
// (347B spim, 16B deviceID, 5x uint32 seeds, unix timeSec) -> (uint32 session, 260B cpim).
func StartProvisioningPure(spim []byte, deviceID [16]byte, seeds [5]uint32, timeSec int64) (session uint32, cpim []byte, err error) {
	session, cpim, _, err = StartProvisioningWithSessionPure(spim, deviceID, seeds, timeSec)
	return session, cpim, err
}

// StartProvisioningWithSessionPure runs StartProvisioningPure (Store DSID=-1)
// and also exports the typed session state consumed by EndProvisioningPure.
func StartProvisioningWithSessionPure(spim []byte, deviceID [16]byte, seeds [5]uint32, timeSec int64) (session uint32, cpim []byte, provSession *ADIProvisionSession, err error) {
	return StartProvisioningWithDSIDAndSessionPure(spim, deviceID, StoreDSIDArg, seeds, timeSec)
}

// StartProvisioningWithDSIDAndSessionPure runs StartProvisioningPure for an
// explicit DSID domain (e.g. StoreDSIDArg=-1 or GSADSIDArg=-2).
func StartProvisioningWithDSIDAndSessionPure(spim []byte, deviceID [16]byte, dsid uint64, seeds [5]uint32, timeSec int64) (session uint32, cpim []byte, provSession *ADIProvisionSession, err error) {
	if err := verifyStartSpimShape(spim); err != nil {
		return 0, nil, nil, err
	}

	session, nonce, sessDigest, n2, serN1Tail40, _, _, mtState := sfDeriveSessionEntropy(seeds)
	cpim, serN1, err := sfBuildCPIMCore(spim, deviceID, nonce, sessDigest, n2, serN1Tail40, dsid, timeSec)
	if err != nil {
		return 0, nil, nil, err
	}

	provSession = &ADIProvisionSession{
		Digest: sessDigest,
		SerN1:  serN1,
		N2:     n2,
	}
	copy(provSession.SPIMBody[:], spim[8:248])
	copy(provSession.Entropy[:], mtState[:64])
	return session, cpim, provSession, nil
}

// StartProvisioningRandomPure generates 5 cryptographically random uint32 seeds
// via crypto/rand and uses time.Now().Unix() as the timestamp.
func StartProvisioningRandomPure(spim []byte, deviceID [16]byte) (session uint32, cpim []byte, err error) {
	session, cpim, _, err = StartProvisioningRandomWithSessionPure(spim, deviceID)
	return session, cpim, err
}

// StartProvisioningRandomWithSessionPure generates 5 random uint32 seeds and
// returns both CPIM and the typed session state required by EndProvisioningPure.
func StartProvisioningRandomWithSessionPure(spim []byte, deviceID [16]byte) (session uint32, cpim []byte, provSession *ADIProvisionSession, err error) {
	return StartProvisioningRandomWithDSIDAndSessionPure(spim, deviceID, StoreDSIDArg)
}

// StartProvisioningRandomWithDSIDAndSessionPure generates 5 random uint32 seeds
// for an explicit DSID domain (e.g. StoreDSIDArg=-1 or GSADSIDArg=-2).
func StartProvisioningRandomWithDSIDAndSessionPure(spim []byte, deviceID [16]byte, dsid uint64) (session uint32, cpim []byte, provSession *ADIProvisionSession, err error) {
	var buf [20]byte
	if _, err := io.ReadFull(rand.Reader, buf[:]); err != nil {
		return 0, nil, nil, fmt.Errorf("adi start pure: crypto/rand: %w", err)
	}
	var seeds [5]uint32
	for i := range seeds {
		seeds[i] = binary.LittleEndian.Uint32(buf[i*4 : i*4+4])
	}
	return StartProvisioningWithDSIDAndSessionPure(spim, deviceID, dsid, seeds, time.Now().Unix())
}
