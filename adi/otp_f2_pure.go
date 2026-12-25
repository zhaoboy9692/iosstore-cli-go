// Pure-Go, zero-CGO CoreADI F=2 24-byte X-Apple-AMD envelope generator.
//
// CoreADI computes the 16-byte F=2 OTP body using standard AES-128-CBC and the
// custom AMD SHA-256-like digest shared with sync_pure.go:
//
//  1. Unwhiten the 32-byte CoreADI object-base N2 secret into the 32-byte
//     plaintext stream seed via a fixed byte-wise XOR mask:
//         data32[i] = key32[i] ^ otpF2N2Mask[i]
//  2. Derive the 16-byte AES-128 key from the provisioned 272-byte N3 block
//     (syncAMDKeyFromN3).
//  3. Derive the 16-byte counter stream (odd bytes of data32) and the 64-byte
//     CBC IV prefix from two chained syncAMDDigest evaluations, then fold the
//     prefix through AES-128-CBC to obtain the 16-byte IV (syncChainIV).
//  4. Expand counter = x1 - 0x18E3F2BC with the 16-byte stream into a 55-byte
//     block (syncExpandCounter), hash it with syncAMDDigest (32 bytes), and
//     encrypt the digest with AES-128-CBC(key, iv). The second 16-byte block
//     is the OTP body, wrapped in the 24-byte envelope:
//         [u32be 4][u32be 16][16-byte body].
//
// All state is per-call on the stack, so every function is safe for concurrent
// use without locks.
package adi

import (
	"crypto/cipher"
	"encoding/binary"
	"fmt"
)

const (
	otpF2KeyLen           = 32
	otpF2N3Len            = 272
	otpF2EnvelopeLen      = 24
	otpF2BodyLen          = 16
	otpF2X1Base           = uint32(0x18E3F2BC)
	otpF2SecondsPerWindow = int64(30)
)

// otpF2N2Mask is the fixed 32-byte CoreADI object-base whitening mask applied
// between the decrypted stream seed (data32 = AES-128-CBC-Dec(Store, rawN2))
// and the in-memory object N2[32] secret produced by UnpackADIPBPure /
// EndProvisioningWithSessionAndSecretsPure.
var otpF2N2Mask = [otpF2KeyLen]byte{
	0xc6, 0x6f, 0x96, 0xb1, 0x62, 0x43, 0x99, 0x4f,
	0xc8, 0xc9, 0x15, 0xbe, 0x04, 0x8c, 0xb0, 0xc9,
	0xd7, 0x4b, 0x27, 0x08, 0xe1, 0x16, 0x09, 0xb0,
	0x8d, 0x63, 0x87, 0x8b, 0xbc, 0x06, 0x20, 0x10,
}

// OTPF2WindowX1 maps Unix seconds to the raw 32-bit x1 consumed by CoreADI:
// x1 = (0x18e3f2bc + floor(tsec/30)) mod 2^32.
func OTPF2WindowX1(tsec int64) uint32 {
	return otpF2X1Base + uint32(otpF2FloorDiv30(tsec))
}

// otpF2FloorDiv30 mirrors Python's tsec // 30 for negative timestamps too.
func otpF2FloorDiv30(tsec int64) int64 {
	window := tsec / otpF2SecondsPerWindow
	if tsec < 0 && tsec%otpF2SecondsPerWindow != 0 {
		window--
	}
	return window
}

// otpF2StreamFromData32 derives the 16-byte counter stream and 64-byte IV
// prefix from the unwhitened 32-byte stream seed.
func otpF2StreamFromData32(data32 [otpF2KeyLen]byte) (stream [16]byte, prefix [64]byte) {
	for i := range stream {
		stream[i] = data32[2*i+1]
	}
	first := syncAMDDigest(data32[:])
	var mixed [64]byte
	for i := range first {
		mixed[i] = first[(5*i+7)%32] ^ (first[(5*i*i+9)%32] + 42)
	}
	copy(mixed[32:], mixed[:32])
	second := syncAMDDigest(mixed[:])
	copy(prefix[:32], first[:])
	copy(prefix[32:], second[:])
	return stream, prefix
}

// ComputeOTPF2BodyFromX1 returns the raw 16-byte body for a raw x1 value.
// Use ComputeOTPF2FromX1 when the complete 24-byte X-Apple-AMD value is needed.
func ComputeOTPF2BodyFromX1(key32 []byte, n3 []byte, x1 uint32) ([]byte, error) {
	if len(key32) != otpF2KeyLen {
		return nil, fmt.Errorf("otpf2: key32 must be %d bytes, got %d", otpF2KeyLen, len(key32))
	}
	if len(n3) != otpF2N3Len {
		return nil, fmt.Errorf("otpf2: n3 must be %d bytes, got %d", otpF2N3Len, len(n3))
	}
	syncInit()
	if syncInitErr != nil {
		return nil, fmt.Errorf("otpf2: init sync assets: %w", syncInitErr)
	}

	key, err := syncAMDKeyFromN3(n3)
	if err != nil {
		return nil, fmt.Errorf("otpf2: derive AES key: %w", err)
	}
	block, err := syncNewCBC(key)
	clear(key[:])
	if err != nil {
		return nil, fmt.Errorf("otpf2: init AES cipher: %w", err)
	}

	var data32 [otpF2KeyLen]byte
	for i := range data32 {
		data32[i] = key32[i] ^ otpF2N2Mask[i]
	}
	stream, prefix := otpF2StreamFromData32(data32)
	clear(data32[:])
	defer clear(stream[:])

	iv := syncChainIV(block, prefix)
	counter := x1 - otpF2X1Base
	expanded := syncExpandCounter(counter, stream)
	digest := syncAMDDigest(expanded[:])
	cipher.NewCBCEncrypter(block, iv[:]).CryptBlocks(digest[:], digest[:])

	body := make([]byte, otpF2BodyLen)
	copy(body, digest[16:])
	return body, nil
}

// ComputeOTPF2FromX1 returns the complete 24-byte X-Apple-AMD envelope:
// 00000004 00000010 || 16-byte body.
func ComputeOTPF2FromX1(key32 []byte, n3 []byte, x1 uint32) ([]byte, error) {
	body, err := ComputeOTPF2BodyFromX1(key32, n3, x1)
	if err != nil {
		return nil, err
	}
	out := make([]byte, otpF2EnvelopeLen)
	binary.BigEndian.PutUint32(out[0:4], 4)
	binary.BigEndian.PutUint32(out[4:8], otpF2BodyLen)
	copy(out[8:], body)
	return out, nil
}

// ComputeOTPF2 computes the complete 24-byte X-Apple-AMD envelope at Unix
// timestamp tsec (seconds).
func ComputeOTPF2(key32 []byte, n3 []byte, tsec int64) ([]byte, error) {
	return ComputeOTPF2FromX1(key32, n3, OTPF2WindowX1(tsec))
}
