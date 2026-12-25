// Pure-Go, zero-CGO SAP step-2 key/IV encoding and end-to-end dynamic reply
// unpack chain.
//
// Pass-2 decryption is standard AES-128-CBC-Decrypt with fixed XOR masks
// (implemented in step2_dyn_pure.go); per-block IV encoding (DeriveStep2BlockIV)
// is four 8x8 GF(2) byte-lane matrices plus a constant offset. Zero DAG/opcode
// VMs, zero emulators, zero CGO.
package sap

import (
	"crypto/aes"
	"encoding/binary"
	"fmt"
)

const step2Stack48Word52Const = uint32(0x74B92847)

// DeriveStep2KeySchedule encodes raw16 into the stack53[0..47] key slots
// required by Step2Pass2BlockDynamic.
func DeriveStep2KeySchedule(raw16 [16]byte) (stack48 [48]uint32, b0Src370 [4]uint32) {
	for i, slot := range step2KeySlotIdx {
		w := binary.BigEndian.Uint32(raw16[i*4 : i*4+4])
		stack48[slot] = step2EncodeWord(w) ^ step2KeySlotsZero[i]
	}
	return stack48, b0Src370
}

// DeriveStep2BlockIV derives per-block stack53[48..51] (sp+0x448..0x460) from
// a 16-byte IV block via four 8x8 GF(2) byte-lane matrices:
//   - block 0:      iv16 = reply[1:17] (nonce)
//   - blocks 1..77: iv16 = payload[16*(k-1):16*k]
func DeriveStep2BlockIV(iv16 [16]byte) [4]uint32 {
	var out [4]uint32
	for w := 0; w < 4; w++ {
		srcOff := ((w + 3) % 4) * 4
		v := binary.BigEndian.Uint32(iv16[srcOff : srcOff+4])
		out[w] = step2EncodeWord(v) ^ step2IVBase[w]
	}
	return out
}

// DeriveAllStep2Stack53 derives all 78 blocks' 53-word stack53 states purely
// from raw16 (ctx heap[0x4c8:0x4d8]), the 16-byte reply nonce, and the
// 1248-byte encrypted reply payload.
func DeriveAllStep2Stack53(raw16 [16]byte, nonce16 [16]byte, payload1248 []byte) ([78][53]uint32, error) {
	var all [step2BlockCount][Step2DynStack53WordCount]uint32
	if len(payload1248) != Step2PayloadLen {
		return all, fmt.Errorf("sap: payload1248 must be %d bytes, got %d", Step2PayloadLen, len(payload1248))
	}
	stack48, _ := DeriveStep2KeySchedule(raw16)
	for k := 0; k < step2BlockCount; k++ {
		var iv [16]byte
		if k == 0 {
			iv = nonce16
		} else {
			copy(iv[:], payload1248[(k-1)*step2BlockLen:k*step2BlockLen])
		}
		ivOut := DeriveStep2BlockIV(iv)
		copy(all[k][:48], stack48[:])
		copy(all[k][48:52], ivOut[:])
		all[k][52] = step2Stack48Word52Const
	}
	return all, nil
}

func step2Pass3WithPostKey(p2 []byte, postKey uint32) ([]byte, error) {
	if postKey == step2Pass3K1 {
		return Step2Pass3(p2)
	}
	if len(p2) != Step2PayloadLen {
		return nil, fmt.Errorf("sap: step2 pass3 expects %d bytes, got %d", Step2PayloadLen, len(p2))
	}
	tbl, err := loadStep2Pass3Table()
	if err != nil {
		return nil, err
	}
	out := make([]byte, Step2PayloadLen)
	for j := 0; j < Step2PayloadLen; j++ {
		t := (postKey ^ (uint32(j) + step2Pass3Off)) & 0x7FFFFFFF
		u := t * step2Pass3Mul
		m := u ^ (u >> 16)
		v := m * step2Pass3Mul
		idx := ((j & 0xF) << 8) | int((v>>24)&0xFF)
		k2 := tbl[idx]
		ks := k2 ^ byte(m*step2Pass3XorMul)
		out[j] = p2[j] ^ ks
	}
	return out, nil
}

// UnpackStep2DynamicPure performs the full zero-emulation SAP step-2 reply
// unpack chain:
//
//	setupReply (1428 B)
//	  -> Step2Pass1(payload)
//	  -> AES-128-CBC-Decrypt (78 blocks, key = raw16 ^ KM -> p2)
//	  -> Step2Pass3 / dynamic postKey keystream (-> p3)
func UnpackStep2DynamicPure(setupReply []byte, raw16 [16]byte, postKey uint32) (p2 []byte, p3 []byte, err error) {
	if len(setupReply) != Step2ReplyTotalLen {
		return nil, nil, fmt.Errorf("sap: step2 reply must be %d bytes, got %d", Step2ReplyTotalLen, len(setupReply))
	}
	if setupReply[0] != step2ReplyMagic {
		return nil, nil, fmt.Errorf("sap: step2 reply magic = %#x, want %#x", setupReply[0], step2ReplyMagic)
	}
	if n := binary.BigEndian.Uint32(setupReply[17:21]); n != Step2PayloadLen {
		return nil, nil, fmt.Errorf("sap: step2 reply payload length = %d, want %d", n, Step2PayloadLen)
	}
	if setupReply[21+Step2PayloadLen] != step2ReplyTrailerMagic {
		return nil, nil, fmt.Errorf("sap: step2 reply trailer magic = %#x, want %#x",
			setupReply[21+Step2PayloadLen], step2ReplyTrailerMagic)
	}

	var nonce16 [16]byte
	copy(nonce16[:], setupReply[1:17])
	payload := setupReply[21 : 21+Step2PayloadLen]

	p1, err := Step2Pass1(payload)
	if err != nil {
		return nil, nil, err
	}

	var key [16]byte
	for i := 0; i < 16; i++ {
		key[i] = raw16[i] ^ step2AESKeyMask[i]
	}
	blockCipher, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, nil, err
	}

	p2 = make([]byte, Step2PayloadLen)
	var in, dec, iv [16]byte
	for k := 0; k < step2BlockCount; k++ {
		if k == 0 {
			iv = nonce16
		} else {
			copy(iv[:], payload[(k-1)*step2BlockLen:k*step2BlockLen])
		}
		p1Blk := p1[k*step2BlockLen : (k+1)*step2BlockLen]
		for i := 0; i < 16; i++ {
			in[i] = p1Blk[i] ^ step2AESInputMask[i]
		}
		blockCipher.Decrypt(dec[:], in[:])
		dst := p2[k*step2BlockLen : (k+1)*step2BlockLen]
		for i := 0; i < 16; i++ {
			dst[i] = dec[i] ^ step2AESOutputMask[i] ^ iv[i]
		}
	}

	p3, err = step2Pass3WithPostKey(p2, postKey)
	if err != nil {
		return nil, nil, err
	}
	return p2, p3, nil
}
