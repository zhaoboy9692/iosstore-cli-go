// Pure-Go dynamic SAP step2 POST_KEY and AES-128-CBC pass-2 transform.
//
// Algebraic whitebox recovery proved that the 4,602-node pass-2 block transform
// is exactly standard AES-128-Decrypt with fixed key/input/output XOR masks:
//
//	p2[k] = AES-128-Decrypt(key = raw16 ^ KM, block = p1[k] ^ PM) ^ CM ^ iv[k]
//
// where the native stack53 state encodes raw16 (in words 41, 39, 3, 2) and iv16
// (in words 48..51) via four 8x8 GF(2) byte matrices (step2LaneM / step2LaneMinv).
// Zero DAG/opcode VMs, zero emulators, zero CGO.
package sap

import (
	"bytes"
	"compress/zlib"
	"crypto/aes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"strings"
)

const (
	// Step2DynStack53WordCount is the number of native state words per block.
	Step2DynStack53WordCount = 53
	// Step2DynStack53Size is the packed little-endian state size in bytes.
	Step2DynStack53Size = Step2DynStack53WordCount * 4
)

// step2DynStackOffsets preserves the native sp offsets of the 53 words.
var step2DynStackOffsets = [...]uint16{
	0x238, 0x23C, 0x240, 0x244, 0x248, 0x24C, 0x250, 0x254,
	0x258, 0x25C, 0x260, 0x268, 0x26C, 0x270, 0x274, 0x278,
	0x27C, 0x280, 0x284, 0x288, 0x28C, 0x290, 0x294, 0x298,
	0x29C, 0x2A0, 0x2A4, 0x2A8, 0x2AC, 0x2B0, 0x2B4, 0x2B8,
	0x2BC, 0x2C0, 0x2C4, 0x2E8, 0x2EC, 0x2F0, 0x2F8, 0x2FC,
	0x300, 0x304, 0x308, 0x30C, 0x310, 0x314, 0x320, 0x324,
	0x448, 0x450, 0x458, 0x460, 0x590,
}

var (
	// Standard AES-128-Decrypt masks for SAP step2 pass-2.
	step2AESKeyMask = [16]byte{
		0x0a, 0x38, 0x94, 0x52, 0xbe, 0x53, 0xf4, 0x31,
		0x55, 0x7c, 0xb4, 0x89, 0xf3, 0x64, 0x3a, 0x27,
	}
	step2AESInputMask = [16]byte{
		0x69, 0xc8, 0x32, 0x75, 0x0c, 0x54, 0xfc, 0xe3,
		0x85, 0xfb, 0xe4, 0x93, 0x5e, 0x81, 0xce, 0xc2,
	}
	step2AESOutputMask = [16]byte{
		0x72, 0xbb, 0x27, 0x0b, 0x00, 0x3b, 0x8d, 0x9f,
		0xfd, 0x17, 0xe2, 0x25, 0xd9, 0xd1, 0x8a, 0x3f,
	}

	// Four 8x8 GF(2) byte-lane encoding matrices M (bits 24..31, 16..23, 8..15, 0..7)
	// and their inverses Minv, mapping plaintext/key bytes <-> whitebox stack53 words.
	step2LaneM = [4][8]byte{
		{0x6d, 0x2e, 0x5c, 0x59, 0x95, 0x82, 0x76, 0x14},
		{0x05, 0x03, 0x81, 0x88, 0xfa, 0x95, 0x39, 0xa7},
		{0x45, 0xf2, 0x34, 0x0c, 0x08, 0x22, 0x24, 0x3f},
		{0x15, 0x97, 0x9c, 0xfa, 0x8e, 0x4a, 0xd9, 0x99},
	}
	step2LaneMinv = [4][8]byte{
		{0x4a, 0xfa, 0x46, 0x37, 0xc6, 0x89, 0xb3, 0xda},
		{0xee, 0xec, 0xef, 0xe2, 0xcb, 0x87, 0xb8, 0xea},
		{0xec, 0x78, 0x18, 0x10, 0x44, 0x58, 0xf5, 0x93},
		{0xe6, 0x91, 0x62, 0x71, 0x85, 0x3f, 0xc0, 0x92},
	}

	// Constant affine offsets in stack53 for iv16=0 (words 48..51) and raw16=0 (words 41, 39, 3, 2).
	step2IVBase       = [4]uint32{0x4ad0a31b, 0x5a5da9d9, 0xf0f9d6fb, 0xc53dea13}
	step2KeySlotsZero = [4]uint32{0xc870980f, 0x28b97712, 0x8f24f3d3, 0x92db1cab}
	step2KeySlotIdx   = [4]int{41, 39, 3, 2}
)

func step2ApplyGF2Byte(cols [8]byte, x byte) byte {
	var out byte
	for bit := uint(0); bit < 8; bit++ {
		if (x>>bit)&1 != 0 {
			out ^= cols[bit]
		}
	}
	return out
}

func step2EncodeWord(w uint32) uint32 {
	return uint32(step2ApplyGF2Byte(step2LaneM[0], byte(w>>24)))<<24 |
		uint32(step2ApplyGF2Byte(step2LaneM[1], byte(w>>16)))<<16 |
		uint32(step2ApplyGF2Byte(step2LaneM[2], byte(w>>8)))<<8 |
		uint32(step2ApplyGF2Byte(step2LaneM[3], byte(w)))
}

func step2DecodeWord(w uint32) uint32 {
	return uint32(step2ApplyGF2Byte(step2LaneMinv[0], byte(w>>24)))<<24 |
		uint32(step2ApplyGF2Byte(step2LaneMinv[1], byte(w>>16)))<<16 |
		uint32(step2ApplyGF2Byte(step2LaneMinv[2], byte(w>>8)))<<8 |
		uint32(step2ApplyGF2Byte(step2LaneMinv[3], byte(w)))
}

// step2Pass2BlockAES decrypts one 16-byte pass-1 block with standard AES-128-Decrypt.
func step2Pass2BlockAES(raw16 [16]byte, block16 []byte, iv16 [16]byte) [16]byte {
	var key, in, out [16]byte
	for i := 0; i < 16; i++ {
		key[i] = raw16[i] ^ step2AESKeyMask[i]
		in[i] = block16[i] ^ step2AESInputMask[i]
	}
	c, err := aes.NewCipher(key[:])
	if err != nil {
		panic(err)
	}
	c.Decrypt(out[:], in[:])
	for i := 0; i < 16; i++ {
		out[i] ^= step2AESOutputMask[i] ^ iv16[i]
	}
	return out
}

// DeriveStep2PostKey implements the captured modified-MT19937 initialisation,
// four twists and final tempering. All arithmetic is explicitly uint32.
func DeriveStep2PostKey(rand1, rand2, rand3, tvSec, tvUsec uint32) uint32 {
	var mt [624]uint32
	mt[0] = rand1
	for i := 1; i < len(mt); i++ {
		mt[i] = 1812433253*(mt[i-1]^(mt[i-1]>>30)) + uint32(i)
	}

	i := 1
	for k := 0; k < 624; k++ {
		key := [4]uint32{rand3, tvUsec, tvSec, rand2}
		if (k/4)%2 != 0 {
			key[0] ^= 0x200
		} else {
			key[1] ^= 0x201
			key[2] ^= 0x201
			key[3] ^= 0x201
		}
		j := k & 3
		mt[i] = (mt[i] ^ ((mt[i-1] ^ (mt[i-1] >> 30)) * 1664525)) + key[j] + uint32(j)
		i++
		if i >= 624 {
			mt[0] = mt[623]
			i = 1
		}
	}
	for n := 0; n < 623; n++ {
		mt[i] = (mt[i] ^ ((mt[i-1] ^ (mt[i-1] >> 30)) * 1566083941)) - uint32(i)
		i++
		if i >= 624 {
			mt[0] = mt[623]
			i = 1
		}
	}

	mt[0] = 0x80000000
	for n := 0; n < 4; n++ {
		step2DynMTwist(&mt)
	}
	return step2DynMTemper(mt[3])
}

func step2DynMTwist(mt *[624]uint32) {
	for i := 0; i < 227; i++ {
		y := (mt[i] & 0x80000000) | (mt[i+1] & 0x7FFFFFFE)
		mt[i] = mt[i+397] ^ (y >> 1) ^ ((mt[i+1] & 1) * 0x9908B0DF)
	}
	for i := 227; i < 623; i++ {
		y := (mt[i] & 0x80000000) | (mt[i+1] & 0x7FFFFFFE)
		mt[i] = mt[i-227] ^ (y >> 1) ^ ((mt[i+1] & 1) * 0x9908B0DF)
	}
	y := (mt[623] & 0x80000000) | (mt[0] & 0x7FFFFFFE)
	mt[623] = mt[396] ^ (y >> 1) ^ ((mt[0] & 1) * 0x9908B0DF)
}

func step2DynMTemper(y uint32) uint32 {
	y ^= y >> 11
	y ^= (y << 7) & 0x9D2C5680
	y ^= (y << 15) & 0xEFC60000
	return y ^ (y >> 18)
}

func step2DynInflateText(text, expectedSHA string) ([]byte, error) {
	compressed, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(text), ""))
	if err != nil {
		return nil, fmt.Errorf("sap: decode dynamic model: %w", err)
	}
	zr, err := zlib.NewReader(bytes.NewReader(compressed))
	if err != nil {
		return nil, fmt.Errorf("sap: open dynamic model stream: %w", err)
	}
	raw, err := io.ReadAll(zr)
	closeErr := zr.Close()
	if err != nil {
		return nil, fmt.Errorf("sap: inflate dynamic model: %w", err)
	}
	if closeErr != nil {
		return nil, fmt.Errorf("sap: close dynamic model stream: %w", closeErr)
	}
	want, err := hex.DecodeString(expectedSHA)
	if err != nil || len(want) != sha256.Size {
		return nil, fmt.Errorf("sap: invalid dynamic model digest")
	}
	got := sha256.Sum256(raw)
	if !bytes.Equal(got[:], want) {
		return nil, fmt.Errorf("sap: dynamic model digest mismatch")
	}
	return raw, nil
}

// Step2DynStack53Words decodes exactly 212 bytes of little-endian state.
func Step2DynStack53Words(packed []byte) ([]uint32, error) {
	if len(packed) != Step2DynStack53Size {
		return nil, fmt.Errorf("sap: packed stack53 must be exactly %d bytes, got %d", Step2DynStack53Size, len(packed))
	}
	words := make([]uint32, Step2DynStack53WordCount)
	for i := range words {
		words[i] = binary.LittleEndian.Uint32(packed[i*4 : i*4+4])
	}
	return words, nil
}

// Step2DynStack53Bytes returns the canonical packed state representation.
func Step2DynStack53Bytes(words []uint32) ([]byte, error) {
	if len(words) != Step2DynStack53WordCount {
		return nil, fmt.Errorf("sap: stack53 must contain exactly %d words, got %d", Step2DynStack53WordCount, len(words))
	}
	packed := make([]byte, Step2DynStack53Size)
	for i, word := range words {
		binary.LittleEndian.PutUint32(packed[i*4:i*4+4], word)
	}
	return packed, nil
}

// Step2DynStack53FromFullStack extracts state from a 0x600-byte entry stack.
func Step2DynStack53FromFullStack(stack []byte) ([]uint32, error) {
	if len(stack) != 0x600 {
		return nil, fmt.Errorf("sap: full stack must be exactly 0x600 bytes, got %d", len(stack))
	}
	words := make([]uint32, Step2DynStack53WordCount)
	for i, off := range step2DynStackOffsets {
		words[i] = binary.LittleEndian.Uint32(stack[off : off+4])
	}
	return words, nil
}

// step2DynNormalizeStack53 accepts either of the reference representations:
// 212 packed little-endian bytes or 53 uint32 words.
func step2DynNormalizeStack53(stack53 any) ([]uint32, error) {
	switch state := stack53.(type) {
	case []byte:
		return Step2DynStack53Words(state)
	case []uint32:
		if len(state) != Step2DynStack53WordCount {
			return nil, fmt.Errorf("sap: stack53 must contain exactly %d words, got %d", Step2DynStack53WordCount, len(state))
		}
		return state, nil
	case [Step2DynStack53WordCount]uint32:
		return state[:], nil
	default:
		return nil, fmt.Errorf("sap: stack53 must be %d packed bytes or %d uint32 words, got %T", Step2DynStack53Size, Step2DynStack53WordCount, stack53)
	}
}

// Step2Pass2BlockDynamic transforms one p1 block using its stack53 state.
// Its return value is already the final p2 block; no additional CBC XOR is
// applied. stack53 accepts []uint32 (53 words) or []byte (212 packed bytes).
func Step2Pass2BlockDynamic(block16 []byte, stack53 any) ([]byte, error) {
	if len(block16) != 16 {
		return nil, fmt.Errorf("sap: dynamic pass2 block must be exactly 16 bytes, got %d", len(block16))
	}
	words, err := step2DynNormalizeStack53(stack53)
	if err != nil {
		return nil, err
	}

	// Recover raw16 from the 4 encoded Round-0 key words (slots 41, 39, 3, 2).
	var raw16 [16]byte
	for i, slot := range step2KeySlotIdx {
		w := step2DecodeWord(words[slot] ^ step2KeySlotsZero[i])
		binary.BigEndian.PutUint32(raw16[i*4:i*4+4], w)
	}

	// Recover iv16 from the 4 encoded IV words (slots 48..51; word 0 holds iv[12..15]).
	var iv16 [16]byte
	for w := 0; w < 4; w++ {
		dstOff := ((w + 3) % 4) * 4
		v := step2DecodeWord(words[48+w] ^ step2IVBase[w])
		binary.BigEndian.PutUint32(iv16[dstOff:dstOff+4], v)
	}

	out := step2Pass2BlockAES(raw16, block16, iv16)
	return out[:], nil
}

// Step2Pass2CBCDynamic transforms all 78 blocks using their corresponding
// packed stack53 states (78 * 212 = 16,536 bytes).
func Step2Pass2CBCDynamic(p1 []byte, packedStates []byte) ([]byte, error) {
	if len(p1) != Step2PayloadLen {
		return nil, fmt.Errorf("sap: dynamic pass2 input must be exactly %d bytes, got %d", Step2PayloadLen, len(p1))
	}
	if len(packedStates) != step2BlockCount*Step2DynStack53Size {
		return nil, fmt.Errorf("sap: dynamic pass2 states must be exactly %d bytes, got %d", step2BlockCount*Step2DynStack53Size, len(packedStates))
	}

	out := make([]byte, Step2PayloadLen)
	var words [Step2DynStack53WordCount]uint32
	for block := 0; block < step2BlockCount; block++ {
		state := packedStates[block*Step2DynStack53Size : (block+1)*Step2DynStack53Size]
		for i := range words {
			words[i] = binary.LittleEndian.Uint32(state[i*4 : i*4+4])
		}
		got, err := Step2Pass2BlockDynamic(p1[block*16:(block+1)*16], words[:])
		if err != nil {
			return nil, fmt.Errorf("sap: dynamic pass2 block %d: %w", block, err)
		}
		copy(out[block*16:(block+1)*16], got)
	}
	return out, nil
}
