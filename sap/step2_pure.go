// Pure-Go, zero-CGO SAP step2 1248-byte reply unpack chain.
//
// Pass 1 is a periodic 16-byte XOR. Pass 2 is standard AES-128-CBC-Decrypt
// with fixed key/input/output XOR masks (same algebraic structure as the
// dynamic path in step2_dyn_pure.go, specialized to the base session). Pass 3
// removes the 4096-byte table + LCG-derived keystream.
package sap

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/base64"
	"fmt"
	"sync"
)

const (
	// Step2PayloadLen is the fixed length of the SAP step-2 reply payload.
	Step2PayloadLen = 1248
	// step2BlockLen is the AES-128 block size used by pass 2.
	step2BlockLen = 16
	// step2BlockCount is Step2PayloadLen / step2BlockLen.
	step2BlockCount = Step2PayloadLen / step2BlockLen
	// step2Pass3TableLen is the pass-3 static table length.
	step2Pass3TableLen = 4096
)

const (
	step2Pass3K1     uint32 = 0x95CB2148
	step2Pass3Mul    uint32 = 0x84EDB2EB
	step2Pass3Off    uint32 = 0x5A0
	step2Pass3XorMul uint32 = 0xFFFFFFEB // == -21 mod 2^32
)

// step2Key16 is the 16-byte periodic pass-1 XOR key.
var step2Key16 = [16]byte{
	0x69, 0xc8, 0x32, 0x75, 0x0c, 0x54, 0xfc, 0xe3,
	0x85, 0xfb, 0xe4, 0x93, 0x5e, 0x81, 0xce, 0xc2,
}

// Step2Pass2IV is the CBC IV for the pass-2 wrapper (baseNonce ^ step2Key16).
var Step2Pass2IV = [16]byte{
	0x58, 0x00, 0x70, 0xaa, 0x60, 0xa3, 0x17, 0x54,
	0xfe, 0xfc, 0x43, 0xb5, 0x1b, 0x65, 0x14, 0x60,
}

// Fixed base-session raw16 and reply nonce for Step2Pass2BlockG.
var (
	step2StaticRaw16 = [16]byte{
		0x04, 0xac, 0x01, 0x8b, 0xe1, 0xbf, 0x30, 0xda,
		0xfe, 0x67, 0x8b, 0x23, 0xa1, 0xcb, 0xc3, 0xfc,
	}
	step2StaticNonce = [16]byte{
		0x31, 0xc8, 0x42, 0xdf, 0x6c, 0xf7, 0xeb, 0xb7,
		0x7b, 0x07, 0xa7, 0x26, 0x45, 0xe4, 0xda, 0xa2,
	}
)

// PASS3_TABLE (4096 bytes), static pass-3 lookup table (base64).
const step2Pass3TableB64 = "" +
	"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"

var (
	step2Pass2CipherOnce sync.Once
	step2Pass2Cipher     cipher.Block

	step2Pass3Once  sync.Once
	step2Pass3Table []byte
	step2Pass3Err   error
)

func decodeStep2B64(s string) ([]byte, error) {
	return base64.StdEncoding.DecodeString(s)
}

func loadStep2Pass3Table() ([]byte, error) {
	step2Pass3Once.Do(func() {
		tbl, err := decodeStep2B64(step2Pass3TableB64)
		if err != nil {
			step2Pass3Err = fmt.Errorf("sap: decode step2 pass3 table: %w", err)
			return
		}
		if len(tbl) != step2Pass3TableLen {
			step2Pass3Err = fmt.Errorf("sap: step2 pass3 table length %d, want %d", len(tbl), step2Pass3TableLen)
			return
		}
		step2Pass3Table = tbl
	})
	return step2Pass3Table, step2Pass3Err
}

func step2StaticPass2Cipher() cipher.Block {
	step2Pass2CipherOnce.Do(func() {
		var key [16]byte
		for i := 0; i < 16; i++ {
			key[i] = step2StaticRaw16[i] ^ step2AESKeyMask[i]
		}
		c, err := aes.NewCipher(key[:])
		if err != nil {
			panic(err)
		}
		step2Pass2Cipher = c
	})
	return step2Pass2Cipher
}

// Step2Pass1 applies pass 1 of the SAP step-2 unpack chain:
//
//	out[j] = payload[j] ^ KEY16[j & 15]
//
// It requires exactly 1248 bytes.
func Step2Pass1(payload1248 []byte) ([]byte, error) {
	if len(payload1248) != Step2PayloadLen {
		return nil, fmt.Errorf("sap: step2 pass1 expects %d bytes, got %d", Step2PayloadLen, len(payload1248))
	}
	out := make([]byte, Step2PayloadLen)
	for j := 0; j < Step2PayloadLen; j++ {
		out[j] = payload1248[j] ^ step2Key16[j&15]
	}
	return out, nil
}

// Step2Pass2BlockG evaluates the fixed-session 16-byte pass-2 block transform
// via standard AES-128-Decrypt with the recovered key/input/output XOR masks:
//
//	G(in) = AES-128-Decrypt(key = raw16 ^ KM, block = in ^ PM) ^ CM ^ nonce
func Step2Pass2BlockG(in [16]byte) [16]byte {
	var masked, out [16]byte
	for i := 0; i < 16; i++ {
		masked[i] = in[i] ^ step2AESInputMask[i]
	}
	step2StaticPass2Cipher().Decrypt(out[:], masked[:])
	for i := 0; i < 16; i++ {
		out[i] ^= step2AESOutputMask[i] ^ step2StaticNonce[i]
	}
	return out
}

// Step2Pass2CBC applies pass 2 to the 1248-byte pass-1 output as 78 CBC
// blocks with the fixed IV:
//
//	out[0] = G(in[0])
//	out[k] = G(in[k]) ^ in[k-1] ^ IV   (k = 1..77)
func Step2Pass2CBC(in1248 []byte) ([]byte, error) {
	if len(in1248) != Step2PayloadLen {
		return nil, fmt.Errorf("sap: step2 pass2 CBC expects %d bytes, got %d", Step2PayloadLen, len(in1248))
	}
	out := make([]byte, Step2PayloadLen)
	var blk [16]byte
	for k := 0; k < step2BlockCount; k++ {
		copy(blk[:], in1248[k*16:(k+1)*16])
		g := Step2Pass2BlockG(blk)
		dst := out[k*16 : (k+1)*16]
		if k == 0 {
			copy(dst, g[:])
			continue
		}
		prev := in1248[(k-1)*16 : k*16]
		for j := 0; j < 16; j++ {
			dst[j] = g[j] ^ prev[j] ^ Step2Pass2IV[j]
		}
	}
	return out, nil
}

// Step2Pass3 removes the LCG-derived keystream from the 1248-byte pass-2
// output using the 4096-byte static lookup table.
func Step2Pass3(in1248 []byte) ([]byte, error) {
	if len(in1248) != Step2PayloadLen {
		return nil, fmt.Errorf("sap: step2 pass3 expects %d bytes, got %d", Step2PayloadLen, len(in1248))
	}
	tbl, err := loadStep2Pass3Table()
	if err != nil {
		return nil, err
	}
	out := make([]byte, Step2PayloadLen)
	for j := 0; j < Step2PayloadLen; j++ {
		t := (step2Pass3K1 ^ (uint32(j) + step2Pass3Off)) & 0x7FFFFFFF
		u := t * step2Pass3Mul
		m := u ^ (u >> 16)
		v := m * step2Pass3Mul
		idx := ((j & 0xF) << 8) | int((v>>24)&0xFF)
		k2 := tbl[idx]
		ks := k2 ^ byte(m*step2Pass3XorMul)
		out[j] = in1248[j] ^ ks
	}
	return out, nil
}
