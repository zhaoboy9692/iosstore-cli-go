package fairplay

import (
	"context"

	"iosstore/core"
)

const currentAccountClassModulus = 32767

func currentClassPower(base uint64, exponent uint32) uint16 {
	result := uint64(1)
	for exponent != 0 {
		if exponent&1 != 0 {
			result = result * base % currentAccountClassModulus
		}
		base = base * base % currentAccountClassModulus
		exponent >>= 1
	}
	return uint16(result)
}

func currentClassMultiply(left, right uint8) uint8 {
	var result uint8
	for i := 0; i < 8; i++ {
		if right&1 != 0 {
			result ^= left
		}
		high := left & 0x80
		left <<= 1
		if high != 0 {
			left ^= 0x1b
		}
		right >>= 1
	}
	return result
}

func currentClassWorkspace(ctx context.Context, word uint16) (uint32, error) {
	seed := uint32(word) % currentAccountClassModulus
	exponent := seed + 1
	var product [9]uint32
	for i := uint32(0); i < 9; i++ {
		product[i] = uint32(currentClassPower(uint64((exponent+i)%currentAccountClassModulus), exponent))
	}
	var current [9]uint32
	for i := range current {
		current[i] = seed
	}
	for column := 0; column < 3; column++ {
		for row := 0; row < 3; row++ {
			if err := core.CheckOp(ctx); err != nil {
				return 0, err
			}
			position := row*3 + column
			var force uint32
			for other := 0; other < 3; other++ {
				if other == row {
					continue
				}
				var norm uint64
				for coordinate := 0; coordinate < 3; coordinate++ {
					difference := (product[row*3+coordinate] + currentAccountClassModulus -
						product[other*3+coordinate]) % currentAccountClassModulus
					norm += uint64(difference) * uint64(difference)
				}
				weight := uint32(currentClassPower(norm%currentAccountClassModulus, 45))
				delta := product[other*3+column] - product[position]
				force += delta * weight
			}
			exp := (product[position] + seed + current[position]) % 150
			forward := (force + uint32(currentClassPower(5, exp)) + seed) % currentAccountClassModulus
			current[position] = (forward + current[position]) % currentAccountClassModulus
			product[position] = (product[position] + current[position]) % currentAccountClassModulus
		}
	}
	diagonal0 := product[0] + product[8]
	diagonal1 := product[1] + product[3]
	diagonal2 := product[2] + product[4] + product[6]
	diagonal3 := product[5] + product[7]
	result := diagonal0 + (diagonal1 << 8) + (diagonal2 << 16) + (diagonal3 << 24)
	secureZeroWords(product[:])
	for i := range current {
		current[i] = 0
	}
	return result, nil
}

// AccountKey derives the typed account-class key for a six-byte hardware identity.
func AccountKey(ctx context.Context, hardware []byte, user, key uint32) (SecretKey16, error) {
	if len(hardware) != 6 {
		return SecretKey16{}, core.NewError("account-class derivation requires six hardware bytes")
	}
	if err := core.CheckOp(ctx); err != nil {
		return SecretKey16{}, err
	}
	message := [45]byte{0x5b, 0x53, 0xba, 0xe2, 0xa6, 0x6f, 0x01, 0x67, 0x73,
		0x29, 0x10, 0xc5, 0x20, 0x99, 0xb7, 0x33, 0x81}
	copy(message[17:23], hardware)
	putBE32(message[23:27], key)
	putBE32(message[27:31], user)
	message[31] = 0xff
	message[32] = 0xff
	suffix := [12]byte{0x54, 0xda, 0x7b, 0x97, 0xe1, 0xf9, 0x0e, 0xc3, 0xae, 0x64, 0x6e, 0x3a}
	copy(message[33:45], suffix[:])
	digest := core.SHA1Sum(message[:])
	core.SecureZero(message[:])
	var first [16]byte
	copy(first[:], digest[:16])
	classKey := [16]byte{0x75, 0x8f, 0xa5, 0x2a, 0xe1, 0xb0, 0x73, 0x0b,
		0x84, 0x47, 0x87, 0x57, 0xf0, 0x23, 0xcd, 0x38}
	block, err := core.NewAESCipher(classKey[:])
	if err != nil {
		return SecretKey16{}, err
	}
	block.Encrypt(first[:], first[:])
	var second [8]byte
	for pass := 0; pass < 2; pass++ {
		word := core.BE16(digest[16+pass*2:])
		value, err := currentClassWorkspace(ctx, word)
		if err != nil {
			return SecretKey16{}, err
		}
		putBE32(second[pass*4:pass*4+4], value)
	}
	var result SecretKey16
	for i := 0; i < 8; i++ {
		var value uint8
		for j := 0; j < 8; j++ {
			value ^= currentClassMultiply(first[(i+j)%8], second[j])
		}
		result.Bytes[i] = value
		result.Bytes[i+8] = value
	}
	core.SecureZero(digest[:])
	core.SecureZero(first[:])
	core.SecureZero(second[:])
	return result, nil
}
