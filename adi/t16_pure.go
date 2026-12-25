// Pure-Go, zero-CGO implementation of CoreADI's SPIM 20-byte tag.
//
// Whitebox recovery proved that CoreADI's SPIM tag (previously 30,121 lines of
// unrolled Stage-A SSA + T7 + 6,775-node Stage-B DAG) is standard AES-128-ECB
// over the first 16 bytes of SHA-1, concatenated with the remaining 4 SHA-1 bytes:
//
//	f48 = SHA1(body[:len(body)-23])
//	tag = AES-128-ECB-Encrypt(K_spim, f48[0:16]) || f48[16:20]
//
// Standard library only (crypto/aes, crypto/sha1). Concurrent-safe, zero global
// mutable state.
package adi

import (
	"crypto/aes"
	"crypto/sha1"
	"errors"
)

var (
	// Fixed AES-128 key recovered from the SPIM T16 whitebox.
	t16AESKey = [16]byte{
		0x32, 0xfd, 0x8f, 0xd5, 0x46, 0x81, 0xb8, 0xb0,
		0xaf, 0x03, 0x43, 0x61, 0x81, 0xda, 0xfc, 0x13,
	}

	// Input whitening mask between f48[0:16] and the internal T16 state y = f48[0:16] ^ t16KWhiten.
	t16KWhiten = [16]byte{
		0xAF, 0x50, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56,
		0x57, 0x58, 0x59, 0x5A, 0x5B, 0x5C, 0x5D, 0x5E,
	}
)

// ComputeT16 returns tag[0:16] for the 16-byte whitened state y = f48[0:16] ^ t16KWhiten.
func ComputeT16(y [16]byte) [16]byte {
	var pt, out [16]byte
	for i := 0; i < 16; i++ {
		pt[i] = y[i] ^ t16KWhiten[i]
	}
	block, err := aes.NewCipher(t16AESKey[:])
	if err != nil {
		panic(err)
	}
	block.Encrypt(out[:], pt[:])
	return out
}

// ComputeSPIMTag returns the full 20-byte CoreADI SPIM tag for body, where
// body is the SPIM payload after the 4-byte BE32(4) header.
func ComputeSPIMTag(body []byte) ([20]byte, error) {
	var tag [20]byte
	if len(body) < 27 {
		return tag, errors.New("adi: SPIM body too short (need >= 27 bytes)")
	}
	f48 := sha1.Sum(body[:len(body)-23])
	block, err := aes.NewCipher(t16AESKey[:])
	if err != nil {
		return tag, err
	}
	block.Encrypt(tag[:16], f48[:16])
	copy(tag[16:], f48[16:20])
	return tag, nil
}
