package fairplay

import (
	"crypto/cipher"

	"iosstore/core"
)

var kFixedPageAESKey = [16]byte{0xf5, 0x88, 0xff, 0xe1, 0x89, 0xf9, 0x89, 0xf8,
	0xe1, 0xf8, 0x89, 0xfe, 0x8a, 0xe1, 0xf4, 0xfe}

var kPermutations = [4][8]int{
	{0, 1, 2, 3, 4, 5, 6, 7},
	{2, 1, 0, 3, 4, 7, 6, 5},
	{2, 0, 4, 1, 6, 3, 7, 5},
	{1, 2, 4, 0, 7, 3, 5, 6},
}

var kPairXor = [4]uint32{0x1e2a7432, 0x087be9c2, 0xa2eb0b97, 0x7ccc42c1}
var kOutputXor = [4]uint32{0x0b770182, 0xbb5b7b69, 0x5f8c31bf, 0xa6e7227a}

func xtime(value byte) byte {
	if value&0x80 != 0 {
		return (value << 1) ^ 0x1b
	}
	return value << 1
}

func mixColumn(input []byte, out []byte) {
	var doubled [4]byte
	for i := 0; i < 4; i++ {
		doubled[i] = xtime(input[i])
	}
	out[0] = doubled[0] ^ doubled[1] ^ input[1] ^ input[2] ^ input[3]
	out[1] = input[0] ^ doubled[1] ^ doubled[2] ^ input[2] ^ input[3]
	out[2] = input[0] ^ input[1] ^ doubled[2] ^ doubled[3] ^ input[3]
	out[3] = doubled[0] ^ input[0] ^ input[1] ^ input[2] ^ doubled[3]
}

func inverseMixColumn(input []byte, out []byte) {
	var doubled, quadrupled, octupled, m09, m0b, m0d, m0e [4]byte
	for i := 0; i < 4; i++ {
		doubled[i] = xtime(input[i])
		quadrupled[i] = xtime(doubled[i])
		octupled[i] = xtime(quadrupled[i])
		m09[i] = octupled[i] ^ input[i]
		m0b[i] = octupled[i] ^ doubled[i] ^ input[i]
		m0d[i] = octupled[i] ^ quadrupled[i] ^ input[i]
		m0e[i] = octupled[i] ^ quadrupled[i] ^ doubled[i]
	}
	out[0] = m0e[0] ^ m0b[1] ^ m0d[2] ^ m09[3]
	out[1] = m09[0] ^ m0e[1] ^ m0b[2] ^ m0d[3]
	out[2] = m0d[0] ^ m09[1] ^ m0e[2] ^ m0b[3]
	out[3] = m0b[0] ^ m0d[1] ^ m09[2] ^ m0e[3]
}

func maskedSelect(value, gate uint32) uint32 {
	return (((value ^ 0x2919f272) & ^gate) | (gate & 0xd6e60000)) ^ 0x29192e1e
}

func feedTerm(value uint16, maskSource uint16) uint32 {
	high := (uint32(value) << 16) ^ 0xff99de03
	mask := uint32(maskSource) ^ 0xffff2207
	fallback := uint32(maskSource) & 0x21fc
	return ((high & mask) | fallback) ^ 0x23f5de6f
}

func postSquare(value uint32, constant uint32) uint64 {
	product := uint64(value) * uint64(value)
	high := product >> 32
	correction := high - 0x0d09f9b1421db190 - ((high << 1) & 0x017bc49ce0)
	return product ^ uint64(constant) ^ correction
}

// PageFold folds a 16-byte state through the page-key network.
func PageFold(input Key16) Key16 {
	var initial [8]uint16
	for i := 0; i < 8; i++ {
		initial[i] = core.BE16(input[i*2:]) ^ 0xdc6c
	}
	state := initial
	for _, permutation := range kPermutations {
		var next [8]uint16
		for pair := 0; pair < 4; pair++ {
			left := uint32(state[permutation[pair*2]] ^ 0xdc6c)
			right := uint32(state[permutation[pair*2+1]] ^ 0xdc6c)
			sum := left + right
			square := (sum * sum) ^ kPairXor[pair]
			carry := sum >> 16
			next[pair*2] = uint16(square ^ (carry * carry) ^ 0xd470)
			next[pair*2+1] = uint16((square >> 16) ^ 0xaa12)
		}
		state = next
	}
	gate3 := uint32(uint16(state[3]^0xdc6c)) << 16
	gate6 := uint32(uint16(state[6]^0xdc6c)) << 16
	gate7 := uint32(uint16(state[7]^0xdc6c)) << 16
	combined := [4]uint32{
		(maskedSelect(uint32(uint16(state[2])), gate3) + feedTerm(state[1], state[0])),
		(maskedSelect(uint32(uint16(state[4])), gate6) + feedTerm(state[2], state[0])),
		(maskedSelect(uint32(uint16(state[5])), gate7) + feedTerm(state[3], state[0])),
		(maskedSelect(uint32(uint16(state[6])), gate7) + feedTerm(state[5], state[4])),
	}
	var output Key16
	for pair := 0; pair < 4; pair++ {
		square := postSquare(combined[pair], kOutputXor[pair])
		putBE16(output[pair*4:], uint16(initial[pair*2]^uint16(square)^0x0b59))
		putBE16(output[pair*4+2:], uint16(initial[pair*2+1]^uint16(square>>16)^0x3188))
	}
	return output
}

func putBE16(dst []byte, v uint16) {
	dst[0] = byte(v >> 8)
	dst[1] = byte(v)
}

// placeholder to use helper below
func putBE32(dst []byte, v uint32) {
	dst[0] = byte(v >> 24)
	dst[1] = byte(v >> 16)
	dst[2] = byte(v >> 8)
	dst[3] = byte(v)
}

// AppMaskFromLogicalKey derives the per-app mask from a logical key.
func AppMaskFromLogicalKey(logical Key16) Key16 {
	var encoded [16]byte
	for column := 0; column < 4; column++ {
		word := logical[column*4 : column*4+4]
		reversed := [4]byte{word[3], word[2], word[1], word[0]}
		mixColumn(reversed[:], encoded[column*4:column*4+4])
	}
	kWriters := [4]uint32{0x1467cdb1, 0xbea0cbf9, 0xea98d9d3, 0x477a1e20}
	var state Key16
	for column := uint32(0); column < 4; column++ {
		var mixed [4]byte
		inverseMixColumn(encoded[column*4:column*4+4], mixed[:])
		var value uint32
		for _, b := range mixed {
			value = (((value & 0x00ffffff) << 8) | uint32(b)) + 0x7db82c18
		}
		result := (value + (column+13)*0x594ec277 + 0x8603bbe8) ^ 0x07d2f11e ^ kWriters[column]
		putBE32(state[column*4:column*4+4], result)
	}
	kMask := [16]byte{0xe6, 0x3d, 0xc3, 0x4e, 0x30, 0x8b, 0xb3, 0x1f,
		0x0c, 0xb2, 0xa1, 0x33, 0xca, 0x49, 0x1b, 0xc0}
	for i := 0; i < 16; i++ {
		state[i] ^= kMask[i]
	}
	core.SecureZero(encoded[:])
	return state
}

// PageKeyDeriver derives per-page AES keys.
type PageKeyDeriver struct {
	cipher cipher.Block
}

// PageKeyDeriverFromLogicalKey derives a page-key deriver from a logical key.
func PageKeyDeriverFromLogicalKey(logical Key16) (*PageKeyDeriver, error) {
	mask := AppMaskFromLogicalKey(logical)
	var effective Key16
	for i := 0; i < 16; i++ {
		effective[i] = kFixedPageAESKey[i] ^ mask[i]
	}
	block, err := core.NewAESCipher(effective[:])
	if err != nil {
		return nil, err
	}
	core.SecureZero(mask[:])
	core.SecureZero(effective[:])
	return &PageKeyDeriver{cipher: block}, nil
}

// PageKey derives the 16-byte AES key for a page record and absolute crypt offset.
func (d *PageKeyDeriver) PageKey(wrapped []byte, cryptOffset uint64) Key16 {
	if len(wrapped) < 16 {
		wrapped = append(append([]byte(nil), wrapped...), make([]byte, 16-len(wrapped))...)
	}
	var padding [8]byte
	for i := 0; i < 8; i++ {
		padding[i] = byte(cryptOffset >> (56 - 8*i))
	}
	var blocks [3][16]byte
	copy(blocks[0][:8], wrapped[8:16])
	copy(blocks[0][8:], padding[:])
	copy(blocks[1][:], wrapped[:16])
	copy(blocks[2][:8], padding[:])
	copy(blocks[2][8:], wrapped[:8])
	for i := range blocks {
		d.cipher.Encrypt(blocks[i][:], blocks[i][:])
	}
	var state Key16
	copy(state[:], blocks[0][:])
	state = PageFold(state)
	for i := 0; i < 16; i++ {
		state[i] ^= blocks[1][i]
	}
	state = PageFold(state)
	for i := 0; i < 16; i++ {
		state[i] ^= blocks[2][i]
	}
	result := PageFold(state)
	core.SecureZero(blocks[0][:])
	core.SecureZero(blocks[1][:])
	core.SecureZero(blocks[2][:])
	core.SecureZero(state[:])
	return result
}
