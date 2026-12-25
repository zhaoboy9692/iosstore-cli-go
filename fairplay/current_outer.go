package fairplay

import (
	"context"
	"math/bits"

	"iosstore/core"
)

const outerMaxModulus = 18
const outerMaxPayload = 1 << 20

type outerRoute struct {
	Rotate uint32
	Mask   uint32
}

type outerRoutes struct {
	Count uint32
	Items [3]outerRoute
}

type outerDigest struct {
	x0            uint32
	x4            uint32
	x10           uint32
	x27           uint32
	x28           uint32
	counter       uint32
	codecSelector uint32
}

func (d *outerDigest) wipe() {
	if d == nil {
		return
	}
	d.x0, d.x4, d.x10, d.x27, d.x28, d.counter, d.codecSelector = 0, 0, 0, 0, 0, 0, 0
}

// OuterLayout describes the derived current SIDB source and payload geometry.
type OuterLayout struct {
	CodecBytes     int
	PayloadOffset  int
	PayloadBytes   int
	SourceBytes    int
	SelectorModulus int
	SelectedSlot   int
	RootCursor     int
	Iterations     int
}

// SelectionSource is a derived current SIDB source and its geometry.
type SelectionSource struct {
	Source *core.SecretBytes
	Layout OuterLayout
}

// OuterState is the bounded semantic state used by the current SIDB outer derivation.
type OuterState struct {
	Words         [5]uint32
	Hardware      [6]byte
	HardwareIndex int
	Codec         [43]byte
	Source        [224]byte
	Tail          [140]byte
	Writer        [140]byte
	OptionalWord  uint32
}

// Wipe zeroes the outer state.
func (s *OuterState) Wipe() {
	if s == nil {
		return
	}
	for i := range s.Words {
		s.Words[i] = 0
	}
	core.SecureZero(s.Hardware[:])
	core.SecureZero(s.Codec[:])
	core.SecureZero(s.Source[:])
	core.SecureZero(s.Tail[:])
	core.SecureZero(s.Writer[:])
	s.HardwareIndex = 0
	s.OptionalWord = 0
}

func rotl32(value, shift uint32) uint32 {
	return bits.RotateLeft32(value, int(shift&31))
}

func outerPolynomial(inputs []uint32, terms []outerTerm) uint32 {
	var output uint32
	for _, term := range terms {
		value := term.Mask
		product := term.Product
		for product != 0 {
			value &= inputs[bits.TrailingZeros64(product)]
			product &= product - 1
		}
		output ^= value
	}
	return output
}

func outerRouteByte(value uint8, routes outerRoutes) uint32 {
	var out uint32
	for i := uint32(0); i < routes.Count; i++ {
		item := routes.Items[i]
		out ^= rotl32(uint32(value), item.Rotate) & item.Mask
	}
	return out
}

func outerDigestStep(state *outerDigest, hardware *[6]byte, codec *[43]byte, base int) bool {
	exit := state.counter == 0x6247750e
	cc := state.x0 ^ rotl32(state.x4, 20) ^ rotl32(state.x10, 22) ^ rotl32(state.x28, 17)
	next := [5]uint32{
		cc ^ 0x4ff57b2b,
		0xe11c7ff6 ^ (state.x4 & 0xfff7bfff) ^ (state.x10 & 0xfffffdff),
		state.x4,
		state.x10,
		state.x28,
	}
	phase := int((state.codecSelector + 0x9fce6288) % 13)
	for index := 0; index < 6; index++ {
		for lane := 0; lane < 5; lane++ {
			next[lane] ^= outerRouteByte(hardware[(base+index)%6], OUTER_DIGEST_HARDWARE_MAPS[index][lane])
		}
	}
	for index := 0; index < 13; index++ {
		for lane := 0; lane < 5; lane++ {
			next[lane] ^= outerRouteByte(codec[4+(phase+index)%13], OUTER_DIGEST_CODEC_MAPS[index][lane])
		}
	}
	state.x0 = state.x27 ^ (next[0] & 0xc7a9ffef) ^ next[1]
	state.x27 = next[0]
	state.x4 = next[2]
	state.x10 = next[3]
	state.x28 = next[4]
	state.counter--
	core.SecureZero([]byte{
		byte(next[0]), byte(next[0] >> 8), byte(next[0] >> 16), byte(next[0] >> 24),
		byte(next[1]), byte(next[1] >> 8), byte(next[1] >> 16), byte(next[1] >> 24),
		byte(next[2]), byte(next[2] >> 8), byte(next[2] >> 16), byte(next[2] >> 24),
		byte(next[3]), byte(next[3] >> 8), byte(next[3] >> 16), byte(next[3] >> 24),
		byte(next[4]), byte(next[4] >> 8), byte(next[4] >> 16), byte(next[4] >> 24),
	})
	return exit
}

func outerAdvanceSeed(seed, iterations uint32) uint32 {
	if iterations == 0 {
		return seed
	}
	phase := outerWriterSeedStep(seed) - OUTER_WRITER_SEED_BASE
	return OUTER_WRITER_SEED_BASE + (phase+OUTER_WRITER_SEED_STRIDE*((iterations-1)%167))%167
}

func outerOptionalTransform(input uint32) (uint32, error) {
	if input&0xffffff00 != 0x976dec00 {
		return 0, core.NewError("unsupported optional outer input")
	}
	value := input & 255
	var delta uint32
	if value&2 == 0 {
		delta = 0x182
	} else if value&0x0c != 0 {
		delta = 0x17a
	} else if value&0x70 == 0x70 {
		delta = 0x09a
	} else {
		delta = 0x19a
	}
	return 0x976dec00 + ((value + delta) & 0x1ff), nil
}

func outerTableRound(table *[167]uint32, base uint32, state *OuterState) {
	tap := func(offset uint32) uint32 { return table[(base+offset)%167] }
	var indexes [21]uint32
	for i := 0; i < 21; i++ {
		indexes[i] = (base + OUTER_TABLE_LANE_OFFSETS[i]) % 167
	}
	s0, s1, s2, s3, s4 := state.Words[0], state.Words[1], state.Words[2], state.Words[3], state.Words[4]
	pendingS2 := outerTablePendingS2(s2, tap(70), tap(112), tap(154))
	pendingS1 := outerTableLane0PendingS1(pendingS2, s0, s1, s3, tap(27), tap(69), tap(111), tap(152))
	pendingS3 := outerTableLane0PendingS3(pendingS2, s0, s3, s4)
	table[indexes[0]] ^= outerTableLane0Mask(pendingS2, s0, s1, s3, s4, tap(27), tap(69), tap(111))
	table[indexes[1]] ^= outerTableLane1Mask(pendingS1, pendingS2, pendingS3, s4)
	s2 = pendingS2
	table[indexes[2]] ^= outerTableLane2Mask(pendingS1, pendingS2, pendingS3, s0, s4)
	s0 = outerTableLane2NextS0(pendingS2, pendingS1, pendingS3, s0)
	table[indexes[3]] ^= outerTableLane3Mask(s0, pendingS3)
	s3 = pendingS3
	table[indexes[4]] ^= outerTableLane4Mask(table[4], table[101], table[115], table[119])
	table[indexes[5]] ^= outerTableLane5Mask(pendingS1, s3, s0)
	s1 = pendingS1
	h := func(offset int) uint32 { return uint32(state.Hardware[(state.HardwareIndex+offset)%6]) }
	s2 = outerTableLane5NextS2(s2, h(0), h(1), h(2), uint32(state.Codec[4]), uint32(state.Codec[6]), uint32(state.Codec[8]))
	pendingS4 := outerTableLane5PendingS4(s4, s0, pendingS1, s3)
	table[indexes[6]] ^= outerTableLane6Mask(s1, pendingS4, s0)
	s4 = pendingS4
	table[indexes[7]] ^= outerTableLane7Mask(s0, s1, s3, s4, table[indexes[7]])
	s0 = outerTableLane7NextS0(s0, s1, s3, s4)
	table[indexes[8]] ^= outerTableLane8Mask(table[28], table[72], table[76], table[123])
	s1 = outerTableLane8NextS1(s1, s2, s3, s4)
	table[indexes[9]] ^= outerTableLane9Mask(s2, s0, s4)
	table[indexes[10]] ^= outerTableLane10Mask(s2, s3, s4)
	table[indexes[11]] ^= outerTableLane11Mask(s2, s0, s3, s1)
	table[indexes[12]] ^= outerTableLane12Mask(s1, s0, s3, s4)
	table[indexes[13]] ^= outerTableLane13Mask(s3, s2, s4)
	table[indexes[14]] ^= outerTableLane14Mask(s0, s2, s3, s4)
	table[indexes[15]] ^= outerTableLane15Mask(table[27], table[56], table[88], table[141])
	s4 = outerTableLane15NextS4(s1, s4, s2, s0)
	table[indexes[16]] ^= outerTableLane16Mask(s1, s2, s3)
	table[indexes[17]] ^= outerTableLane17Mask(s0, s1, s3)
	table[indexes[18]] ^= outerTableLane18Mask(s1, s3, s0, s2, table[indexes[18]])
	mix := outerTableLane18Mix(s0, s2, s1, s3)
	table[indexes[19]] ^= outerTableLane19Mask(mix, s1, s4, tap(2), tap(44), tap(86))
	late := outerTableLane19LateMix(mix, tap(2), tap(44), tap(86))
	pendingS0 := late ^ 0x71563c28
	table[indexes[20]] ^= outerTableLane20Mask(pendingS0, s1, late, s3)
	state.Words = [5]uint32{pendingS0, s1, s2, s3, s4}
	state.HardwareIndex = (state.HardwareIndex + 5) % 6
}

func outerCycle(state *OuterState, currentByte byte) {
	h := func(o int) uint32 { return uint32(state.Hardware[(state.HardwareIndex+o)%6]) }
	c := func(o int) uint32 { return uint32(state.Codec[o]) }
	current := uint32(currentByte)
	state.Words[0] ^= (h(0) << 5) ^ (h(1) << 8) ^ rotl32(h(2), 30) ^ (current << 3) ^ (current << 9) ^ (current << 20)
	state.Words[1] ^= (h(3) << 4) ^ (h(4) << 14) ^ (h(5) << 18) ^ (current << 3) ^ (current << 10) ^
		rotl32(current, 30) ^ rotl32(c(8), 26) ^ (c(10) << 14) ^ (c(12) << 10)
	state.Words[2] ^= (h(1) << 7) ^ (h(2) << 2) ^ (h(2) << 15) ^ (h(3) << 12) ^ (h(3) << 18) ^ rotl32(h(4), 28) ^
		(current << 5) ^ (current << 6) ^ (current << 13) ^ (current << 16) ^ rotl32(current, 28) ^
		(c(5) << 16) ^ (c(7) << 5) ^ rotl32(c(10), 25) ^ (c(12) << 17) ^ (c(14) << 7) ^ (c(16) << 23)
	state.Words[3] ^= (h(0) << 12) ^ (h(1) << 22) ^ (h(5) << 1) ^ (current << 2) ^ (current << 3) ^
		(current << 15) ^ (current << 21) ^ (current << 23) ^ rotl32(c(5), 28) ^ (c(7) << 19) ^ (c(9) << 4)
	state.Words[4] ^= rotl32(h(0), 26) ^ (h(4) << 1) ^ (h(5) << 11) ^ (current << 7) ^ (current << 11) ^
		(current << 16) ^ (current << 18) ^ rotl32(current, 28) ^ (c(4) << 3) ^ rotl32(c(13), 28) ^
		(c(15) << 14)
}

func outerStopStep(words [5]uint32, accumulator *uint32) bool {
	target := uint32(0x05010000)
	baseMask := target ^ 0x050183f6
	mixed := words[3] ^ 0x189c788b ^ words[2]
	lane1 := words[1]
	mixed |= lane1 ^ 0xdc6e37ea
	lane4 := words[4] ^ 0xc7c208dc
	hi := words[2] ^ 0x00000c09
	lo := words[2] ^ 0x399b2000
	shifted := uint32(((uint64(hi) << 32) | uint64(lo)) >> 13)
	gate := ((baseMask + 0xfa8e2a8c) ^ lane1) & lane4 & shifted
	mixed |= gate
	carry := 0x0fc20444 & (mixed << 1)
	mixed = mixed - carry + 0x87e10222
	accMask := (*accumulator ^ 0x5db37cfe) & (mixed ^ 0x87e10222)
	mixed = (mixed & 0x4d191d94) ^ accMask
	*accumulator = mixed ^ 0x15ab616a
	return mixed == target
}

func outerTableLane0Mask(pendingS2, s0, s1, s3, s4, tap27, tap69, tap111 uint32) uint32 {
	return outerPolynomial([]uint32{pendingS2, s0, s1, s3, s4, tap27, tap69, tap111}, OUTER_TABLE_LANE0_TERMS)
}

func outerTableLane1Mask(pendingS1, pendingS2, pendingS3, s4 uint32) uint32 {
	return outerPolynomial([]uint32{pendingS1, pendingS2, pendingS3, s4}, OUTER_TABLE_LANE1_TERMS)
}

func outerTableLane3Mask(s0, pendingS3 uint32) uint32 {
	return s0 ^ pendingS3 ^ 0x5d0bebe6
}

func outerTableLane4Mask(a, b, c, d uint32) uint32 {
	return ^(a ^ b ^ c ^ d)
}

func outerTableLane5Mask(pendingS1, s3, s0 uint32) uint32 {
	return outerPolynomial([]uint32{pendingS1, s3, s0}, OUTER_TABLE_LANE5_TERMS)
}

func outerTableLane6Mask(s1, pendingS4, s0 uint32) uint32 {
	return outerPolynomial([]uint32{s1, pendingS4, s0}, OUTER_TABLE_LANE6_TERMS)
}

func outerTableLane8Mask(a, b, c, d uint32) uint32 {
	return ^(a ^ b ^ c ^ d)
}

func outerTableLane9Mask(s2, s0, s4 uint32) uint32 {
	return outerPolynomial([]uint32{s2, s0, s4}, OUTER_TABLE_LANE9_TERMS)
}

func outerTableLane10Mask(s2, s3, s4 uint32) uint32 {
	return s2 ^ s3 ^ s4 ^ 0x389cbd17
}

func outerTableLane11Mask(s2, s0, s3, s1 uint32) uint32 {
	return outerPolynomial([]uint32{s2, s0, s3, s1}, OUTER_TABLE_LANE11_TERMS)
}

func outerTableLane12Mask(s1, s0, s3, s4 uint32) uint32 {
	return outerPolynomial([]uint32{s1, s0, s3, s4}, OUTER_TABLE_LANE12_TERMS)
}

func outerTableLane13Mask(s3, s2, s4 uint32) uint32 {
	return outerPolynomial([]uint32{s3, s2, s4}, OUTER_TABLE_LANE13_TERMS)
}

func outerTableLane14Mask(s0, s2, s3, s4 uint32) uint32 {
	return outerPolynomial([]uint32{s0, s2, s3, s4}, OUTER_TABLE_LANE14_TERMS)
}

func outerTableLane15Mask(a, b, c, d uint32) uint32 {
	return ^(a ^ b ^ c ^ d)
}

func outerTableLane16Mask(s1, s2, s3 uint32) uint32 {
	return s1 ^ s2 ^ s3 ^ 0xeb1c4c71
}

func outerTableLane17Mask(s0, s1, s3 uint32) uint32 {
	return s0 ^ s1 ^ s3 ^ 0x5d1651a0
}

func outerTableLane20Mask(pendingS0, s1, lateMix, s3 uint32) uint32 {
	return outerPolynomial([]uint32{pendingS0, s1, lateMix, s3}, OUTER_TABLE_LANE20_TERMS)
}

func outerTablePendingS2(s2, tap70, tap112, tap154 uint32) uint32 {
	return s2 ^ (tap70 & 0x224ea33b) ^ (tap112 & 0x0e054c0f) ^ (tap70 & tap112) ^
		(tap154 & 0xddb15cc4) ^ (tap112 & tap154) ^ 0x739060ae
}

func outerTableLane0PendingS1(pendingS2, s0, s1, s3, tap27, tap69, tap111, tap152 uint32) uint32 {
	result := uint32(0x569c3294) ^ (pendingS2 & 0xf7fedfef) ^ (s0 & 0x50e8c30c) ^ s1 ^ (s3 & 0xffbffcd7) ^
		((s0 & s3) & 0x51e9e7af) ^ (tap27 & 0x10612130) ^ (tap69 & 0x0a048000) ^
		((tap27 & tap69) & 0x08402000) ^ (tap111 & 0x20a00002) ^
		((tap27 & tap111) & 0x00200000) ^ (tap152 & 0xc0081008) ^
		((tap27 & tap152) & 0x00001000)
	result ^= (((tap69 & tap152) & (^tap27)) & (^tap111)) & 0x00000004
	return result
}

func outerTableLane0PendingS3(pendingS2, s0, s3, s4 uint32) uint32 {
	return (pendingS2 & 0xefffefef) ^ (s0 & 0xf87ff72b) ^ s3 ^ (s4 & 0x0e09cd90) ^
		((s0 & s4) & 0x1fbdfdf7) ^ 0x2e6f04e6
}

func outerTableLane5PendingS4(s4, s0, pendingS1, s3 uint32) uint32 {
	return s4 ^ (s0 & 0x6dedf7dd) ^ (pendingS1 & 0xf3ffefff) ^ (s3 & 0xdfdfeffb) ^ 0xd6113160
}

func outerTableLane18Mix(s0, s2, s1, s3 uint32) uint32 {
	return s0 ^ (s2 & 0xc4ff9cfa) ^ (s1 & 0x69fff7ff) ^ (s3 & 0x11634268) ^
		((s2 & s3) & 0x3ffbf77f) ^ 0x3f98f797
}

func outerTableLane19LateMix(mix, tap2, tap44, tap86 uint32) uint32 {
	return mix ^ tap2 ^ tap44 ^ tap86 ^ 0xf0820e81
}

func outerTableLane2NextS0(pendingS2, pendingS1, pendingS3, s0 uint32) uint32 {
	return s0 ^ rotl32(pendingS2, 31) ^ rotl32(pendingS1, 23) ^
		rotl32(pendingS3, 14) ^ 0x5de927cd
}

func outerTableLane7NextS0(s0, s1, s3, s4 uint32) uint32 {
	return s0 ^ (s1 & 0xfffeffff) ^ (s3 & 0x7ffff3ff) ^ (s4 & 0xffff6f7f) ^ 0xb9b2aaa4
}

func outerTableLane8NextS1(mix17, s2, mix16, s4 uint32) uint32 {
	left := ((s2 & 0xfd9fffff) ^ 0xc404d3f6) | (mix16 ^ 0x48d4e698)
	right := ((mix16 & 0x7ffc7654) ^ 0x7b006204) | (s4 ^ 0x71aae24b)
	return mix17 ^ ^(left & right)
}

func outerTableLane15NextS4(s1, s4, s2, s0 uint32) uint32 {
	const mixMask uint32 = 0x9c2cbf46
	fromS2 := (rotl32(s2, 28) & mixMask) ^ 0x9008b240
	fromS0 := (rotl32(s0, 21) & mixMask) ^ 0x98283706
	return s4 ^ rotl32(s1, 15) ^ 0x57417d47 ^ (fromS2 | fromS0)
}

func outerTableLane5NextS2(s2, source0, source1, source2, codec0, codec1, codec2 uint32) uint32 {
	return s2 ^ ((codec0 >> 3) & 0x1f) ^ ((codec0 & 0x07) << 29) ^ ((source0 & 0xff) << 6) ^
		((codec2 & 0xff) << 10) ^ ((source1 & 0xff) << 14) ^ ((codec1 & 0xff) << 19) ^
		((source2 & 0xff) << 22)
}

func outerTableLane2Mask(pendingS1, pendingS2, pendingS3, s0, s4 uint32) uint32 {
	combined := s0 ^ rotl32(pendingS2, 31) ^ rotl32(pendingS1, 23) ^ rotl32(pendingS3, 14)
	parts := (((s4 & 0x0a213609) ^ 0x0a211601) | ((combined & 0x3d838485) ^ 0x0d830085)) |
		((pendingS2 & 0x1dc2642c) ^ 0x09006424) | ((s4 & 0x111d4a54) ^ 0x00000210)
	return (^parts) & 0x7fffffff
}

func outerTableLane7Mask(s0, s1, s3, s4, _ uint32) uint32 {
	return s0 ^ (s1 & 0x00010000) ^ (s3 & 0x80000c00) ^ (s4 & 0xffff6f7f) ^ 0xcac4ea7e
}

func outerTableLane19Mask(mix, s1, s4, tap2, tap44, tap86 uint32) uint32 {
	combined := mix ^ tap2 ^ tap44 ^ tap86 ^ 0x0e0ca003
	parts := (((s1 & 0x0813cd04) ^ 0x08030900) | ((s4 & 0x2b680826) ^ 0x2b600000)) |
		((combined & 0x486a2a10) ^ 0x402a2800) | ((combined & 0x39628612) ^ 0x28428610)
	return ((^parts) & 0x7fffffff) | ((^s1) & 0x80000000)
}

func outerTableLane18Mask(s1, s3, s0, s2, _ uint32) uint32 {
	return s0 ^ (s1 & 0x69fff7ff) ^ (s3 & 0xee9cbd97) ^ (s2 & 0xc4ff9cfa) ^
		((s3 & s2) & 0x3ffbf77f) ^ 0x3182dfbf
}

func outerOptionalFirstIndex(seed uint32) uint32 {
	phase := (seed + 0xf587d4ee) % OUTER_WRITER_SEED_STATES
	return (phase + 114) % OUTER_WRITER_SEED_STATES
}

func outerOptionalDecode(word uint32) uint32 {
	positive := int64(word & 0xddb15cc4)
	negative := int64(word & ^uint32(0xddb15cc4))
	remainder := (-(positive - negative)) % int64(300)
	if remainder < 0 {
		remainder += 300
	}
	centered := remainder
	if centered >= 140 {
		centered -= 300
	}
	value := uint8(centered + 4)
	low := (value - (uint8(2) * (value & 0xf0))) ^ uint8(0x02)
	var high uint32
	if remainder >= 140 && remainder < 184 {
		high = 1 << 8
	}
	return (0x976dec00 | high) | uint32(low)
}

func outerWriterSeedStep(seed uint32) uint32 {
	phase := (seed + 0xf587d953) % OUTER_WRITER_SEED_STATES
	return OUTER_WRITER_SEED_BASE + ((phase + 124) % OUTER_WRITER_SEED_STATES)
}

func outerDigestInitialCounter(control, seed uint32) (uint32, bool) {
	if control != 0x60319d83 && control != 0x60319e4b && control != 0x60319d87 {
		return 0, false
	}
	base := uint32(0x62477516)
	if control == 0x60319d87 {
		base += 4
	}
	return base + ((seed + OUTER_DIGEST_COUNTER_BIAS) % 7), true
}

func outerFrontWords(table *[167]uint32, base uint32, digest *outerDigest) ([5]uint32, uint32) {
	t := func(offset uint32) uint32 { return table[(base+offset)%OUTER_TABLE_WORDS] }
	t14 := func(offset uint32) uint32 { return table[(14*base+offset)%OUTER_TABLE_WORDS] }
	word0Inputs := []uint32{t(106), t(127), t(148), t(2), t(23), t(44), t(64),
		t14(134), t14(141), t14(51), t14(57), t14(9), t14(93), t14(99), digest.x0}
	word1Inputs := []uint32{t(104), t(125), t(131), t(132), t(20), t(41), t(49), t(6), t(62), t(7), t(83), t(89), t(90),
		t14(10), t14(13), t14(136), t14(138), t14(14), t14(52), t14(55), t14(56), t14(94), t14(98),
		t14(134), t14(141), t14(51), t14(57), t14(9), t14(93), t14(99), digest.x10, digest.x27, digest.x4, digest.x0}
	word2Inputs := []uint32{t(1), t(105), t(126), t(132), t(147), t(21), t(63), t(7), t(84), t(90),
		t14(14), t14(56), t14(98), t(49), digest.x10}
	word3Inputs := []uint32{t(107), t(128), t(149), t(24), t(3), t(45), t(66), t(87),
		t14(10), t14(136), t14(52), t14(94), digest.x4}
	word4Inputs := []uint32{t(109), t(130), t(25), t(46), t(67), t(88),
		t14(12), t14(137), t14(53), t14(95), digest.x28}
	word2Core := outerPolynomial(word2Inputs, OUTER_FRONT_WORD2_CORE_TERMS)
	words := [5]uint32{
		outerPolynomial(word0Inputs, OUTER_FRONT_WORD0_TERMS),
		outerPolynomial(word1Inputs, OUTER_FRONT_WORD1_TERMS),
		word2Core ^ outerPolynomial(word2Inputs, OUTER_FRONT_WORD2_EXTRA_TERMS),
		outerPolynomial(word3Inputs, OUTER_FRONT_WORD3_TERMS),
		outerPolynomial(word4Inputs, OUTER_FRONT_WORD4_TERMS),
	}
	return words, word2Core
}

func outerPreRoundPivotMix(a, b, pivot, mask uint32) uint32 {
	return (a & (^OUTER_PRE_ROUND_TAP_MASK)) ^ (b & OUTER_PRE_ROUND_TAP_MASK) ^ (pivot & ((a ^ b) ^ mask))
}

func outerPreRoundPairMix(a, b, third, mask uint32) uint32 {
	return ((a ^ OUTER_PRE_ROUND_TAP_MASK) & (^(b ^ OUTER_PRE_ROUND_TAP_MASK))) ^ (third & mask)
}

func outerPreRound(table *[167]uint32, base uint32, state *OuterState) bool {
	if base >= 167 || state.HardwareIndex >= 6 {
		return false
	}
	tap := func(offset uint32) uint32 { return table[(base+offset)%167] }
	h := func(offset int) uint32 { return uint32(state.Hardware[(state.HardwareIndex+offset)%6]) }
	c := func(offset int) uint32 { return uint32(state.Codec[offset]) }
	w0, w1, w2, w3, w4 := state.Words[0], state.Words[1], state.Words[2], state.Words[3], state.Words[4]

	c1 := outerPolynomial([]uint32{w1, w2, w3, w4, tap(20), tap(22), tap(62), tap(63), tap(104), tap(105), tap(146), tap(147)}, OUTER_PRE_ROUND_STEP1_TERMS)
	c2 := uint32(0x16812fc0) ^ w2
	c3 := outerPolynomial([]uint32{w0, tap(19), tap(61), tap(103), tap(144)}, OUTER_PRE_ROUND_STEP3_TERMS)
	c5 := outerPolynomial([]uint32{w4, tap(18), tap(22), tap(60), tap(63), tap(105), tap(143), tap(147)}, OUTER_PRE_ROUND_STEP5_TERMS)
	c6 := uint32(0x80f13aff) ^ w1 ^ tap(17) ^ tap(100) ^ tap(142)
	c7 := c2 ^ 0x525c4637 ^ outerPreRoundPivotMix(tap(141), tap(57), tap(99), 0x28001aef)
	c8 := uint32(0x7d32827c) ^ c1 ^ tap(14) ^ tap(56) ^ tap(98)
	c9 := c3 ^ (h(2) << 7) ^ (c(14) << 8) ^ (h(3) << 14) ^ (c(12) << 16) ^ rotl32(h(4), 25) ^ (c(10) << 21)
	c10 := c5 ^ (h(3) << 6) ^ (c(6) << 3) ^ (h(4) << 11) ^ (c(4) << 17) ^ (h(5) << 24) ^ rotl32(c(15), 30)
	c11 := c6 ^ (h(4) << 1) ^ (c(11) << 9) ^ (h(5) << 9) ^ (c(9) << 19) ^ rotl32(h(0), 29) ^ rotl32(c(7), 31)
	c12 := c7 ^ (h(5) << 4) ^ (c(16) << 11) ^ (h(0) << 12) ^ (c(14) << 20) ^ (h(1) << 20) ^ rotl32(c(12), 26)
	c13 := outerPolynomial([]uint32{rotl32(c10, 30), c8, rotl32(c8, 2), rotl32(c9, 3), rotl32(c9, 17)}, OUTER_PRE_ROUND_STEP13_TERMS)
	c14 := uint32(0x8865aa8f) ^ c10
	c16 := outerPolynomial([]uint32{c10, c11, c12, c9, tap(12), tap(13), tap(53), tap(55), tap(95), tap(137), tap(138)}, OUTER_PRE_ROUND_STEP16_TERMS)
	c17 := c9 ^ 0xdd3114c4 ^ outerPreRoundPairMix(tap(13), tap(55), tap(138), 0xfd7fb7cf)
	c18 := outerPolynomial([]uint32{c14, tap(10), tap(52), tap(94), tap(136)}, OUTER_PRE_ROUND_STEP18_TERMS)
	c20 := outerPolynomial([]uint32{c10, c11, c12, c14, c17, c9, tap(9), tap(12), tap(13), tap(51), tap(53), tap(55), tap(93), tap(95), tap(137), tap(138)}, OUTER_PRE_ROUND_STEP20_TERMS)
	c21 := outerPolynomial([]uint32{c13, tap(8), tap(50), tap(91), tap(133)}, OUTER_PRE_ROUND_STEP21_TERMS)
	c22 := outerPolynomial([]uint32{c17, tap(7), tap(48), tap(90), tap(132)}, OUTER_PRE_ROUND_STEP22_TERMS)
	c26 := uint32(0xfbd326d7) ^ c21 ^ tap(2) ^ tap(85) ^ tap(127)
	c28 := outerPolynomial([]uint32{c18, c20, c21, c22, tap(3), tap(4), tap(42), tap(45), tap(46), tap(84), tap(88), tap(126), tap(128)}, OUTER_PRE_ROUND_STEP28_TERMS)
	c30 := c18 ^ 0xd8010444 ^ outerPreRoundPairMix(tap(46), tap(88), tap(4), 0x2ff6ffcb) ^
		outerPreRoundPairMix(tap(165), tap(40), tap(123), 0xf7fffb9f)
	c31 := c20 ^ 0xa6499ec5 ^ tap(164) ^ tap(80) ^ tap(122) ^
		outerPreRoundPivotMix(tap(45), tap(128), tap(3), 0xb4757417)
	c32 := outerPolynomial([]uint32{c26, tap(162), tap(37), tap(79), tap(121)}, OUTER_PRE_ROUND_STEP32_TERMS)
	c33 := c28 ^ 0x51b15c84 ^ outerPreRoundPairMix(tap(36), tap(78), tap(161), 0x73b9dfae)
	c34 := c16 ^ 0x21440c1c ^ outerPreRoundPivotMix(tap(131), tap(47), tap(89), 0x20741d9d) ^
		outerPreRoundPairMix(tap(41), tap(83), tap(166), 0xed4af7e9) ^
		outerPreRoundPivotMix(tap(35), tap(118), tap(160), 0x6c24fc61)
	c35 := outerPolynomial([]uint32{c30, tap(33), tap(75), tap(117), tap(159)}, OUTER_PRE_ROUND_STEP35_TERMS)
	c36 := outerPolynomial([]uint32{c31, tap(32), tap(74), tap(116), tap(157)}, OUTER_PRE_ROUND_STEP36_TERMS)
	c37 := c32 ^ 0x7ae11e0b ^ outerPreRoundPivotMix(tap(73), tap(156), tap(31), 0x45ce9fb5)
	c38 := outerPolynomial([]uint32{c33, tap(30), tap(71), tap(113), tap(155)}, OUTER_PRE_ROUND_STEP38_TERMS)
	state.Words = [5]uint32{c38, c35, c34, c37, c36}
	return true
}

func outerHookSeeds(table *[167]uint32, base uint32, digest *outerDigest, word2Core uint32) (uint32, uint32, uint32) {
	even := digest.x28 ^ (digest.x0 >> 15)
	t14 := func(offset uint32) uint32 { return table[(14*base+offset)%OUTER_TABLE_WORDS] }
	oddInputs := []uint32{t14(55), t14(13), t14(138),
		rotl32(t14(141), 27), rotl32(t14(99), 27), rotl32(t14(57), 27), rotl32(t14(134), 27),
		rotl32(t14(9), 27), rotl32(t14(93), 27), rotl32(t14(51), 27),
		digest.x27, rotl32(digest.x0, 27)}
	odd := outerPolynomial(oddInputs, OUTER_HOOK_ODD_TERMS)
	tail := word2Core ^ (word2Core >> 21) ^ 0xea794ee0
	return even, odd, tail
}

func outerPostRoundTapMix(tap82, tap41, tap124, tap166 uint32) uint32 {
	return uint32(0x8901d237) ^ (tap82 & 0x010a2108) ^ (tap41 & 0x40300201) ^
		((tap82 & tap41) & 0x40200100) ^ (tap124 & 0x03050000) ^
		((tap82 & tap124) & 0x21400000) ^ ((tap41 & tap124) & 0x00240000) ^
		(((tap82 & tap41) & tap124) & 0x00600000) ^ (tap166 & 0x14800490) ^
		((tap82 & tap166) & 0x10020580) ^ ((tap41 & tap166) & 0x00000840) ^
		(((tap82 & tap41) & tap166) & 0x00000100) ^ ((tap124 & tap166) & 0x10800000) ^
		(((tap82 & tap124) & tap166) & 0x10400000) ^
		((((tap82 & tap41) & tap124) & tap166) & 0x00400000)
}

func outerPostRoundStep(x14, x16, tap82, tap41, tap124, tap166 uint32) (uint32, uint32) {
	nextX16 := x16 ^ outerPostRoundTapMix(tap82, tap41, tap124, tap166)
	nextX14 := x14 ^ nextX16 ^ 0x0f015c57
	return nextX14, nextX16
}

func outerNextTableBase(base uint32) (uint32, bool) {
	if base >= OUTER_TABLE_WORDS {
		return 0, false
	}
	return (24*base + 58) % OUTER_TABLE_WORDS, true
}

func outerFront(ctx context.Context, table *[167]uint32, base uint32, state *OuterState, x1, seed uint32) (uint32, uint32, uint32, error) {
	counter, valid := outerDigestInitialCounter(x1, seed)
	if !valid {
		return 0, 0, 0, core.NewError("current outer digest has an unmapped control state")
	}
	digest := outerDigest{
		x0:            state.Words[0],
		x4:            state.Words[3],
		x10:           state.Words[2],
		x27:           state.Words[1],
		x28:           state.Words[4],
		counter:       counter,
		codecSelector: 0x60319d93,
	}
	defer digest.wipe()
	complete := false
	for i := 0; i < 1024; i++ {
		if err := core.CheckOp(ctx); err != nil {
			return 0, 0, 0, err
		}
		exit := outerDigestStep(&digest, &state.Hardware, &state.Codec, (state.HardwareIndex+2)%6)
		digest.codecSelector--
		if exit {
			complete = true
			break
		}
	}
	if !complete {
		return 0, 0, 0, core.NewError("current outer digest exceeded its iteration bound")
	}
	words, coreWord := outerFrontWords(table, base, &digest)
	even, odd, tail := outerHookSeeds(table, base, &digest, coreWord)
	common := words[1] ^ (words[4] >> 11) ^ 0x3b
	for i := 0; i < 12; i++ {
		offsets := OUTER_FRONT_SOURCE_EXTRAS[i]
		tap := func(offset uint32) uint32 { return table[(base+offset)%167] }
		state.Source[i] = byte(common ^ tap(offsets[0]) ^ (tap(offsets[1]) >> 9) ^ (tap(offsets[2]) >> 22))
	}
	kTail := [4][3]uint32{{36, 160, 118}, {159, 116, 74}, {115, 72, 30}, {71, 28, 153}}
	for i := 0; i < 4; i++ {
		tap := func(offset uint32) uint32 { return table[(7*base+offset)%167] }
		state.Source[12+i] = byte(byte(tap(kTail[i][0])) ^ byte(state.Words[1]) ^
			byte(state.Words[4]>>13) ^ byte(tap(kTail[i][1])>>17) ^ byte(tap(kTail[i][2])>>7) ^ 0xd3)
	}
	state.Words = words
	for i := range words {
		words[i] = 0
	}
	return even, odd, tail, nil
}

// FullIteration performs one complete semantic outer iteration.
func FullIteration(ctx context.Context, table *[167]uint32, base uint32, state *OuterState, x1, seed *uint32) (uint32, error) {
	if err := core.CheckOp(ctx); err != nil {
		return 0, err
	}
	if base >= 167 || state.HardwareIndex >= 6 {
		return 0, core.NewError("invalid current outer state geometry")
	}
	initialSeed := *seed
	first := outerOptionalFirstIndex(initialSeed)
	second := (table[first] ^ 0x224ea33b) % 167
	input := outerOptionalDecode(table[second])
	if input&0xffffff00 == 0x976dec00 && (uint8(input) >= 0x80 || uint8(input) == 0x0d) {
		transformed, err := outerOptionalTransform(input)
		if err != nil {
			return 0, err
		}
		state.OptionalWord = transformed
	} else {
		state.OptionalWord = input
	}
	even, odd, tail, err := outerFront(ctx, table, base, state, *x1, *seed)
	if err != nil {
		return 0, err
	}
	evenIndex := (outerAdvanceSeed(initialSeed, (144*base+5)%167) + 0xf587d089) % 167
	oddIndex := (outerAdvanceSeed(initialSeed, (144*base+129)%167) + 0xf587d089) % 167
	for i := 0; i < 50; i++ {
		a := evenIndex
		state.Source[32+2*i] = byte(even ^ (table[a] >> 9) ^ table[(a+42)%167] ^ (table[(a+41)%167] >> 23) ^ 0x6d)
		evenIndex = (a + 41) % 167
		a = oddIndex
		state.Source[33+2*i] = byte(odd ^ (table[a] >> 19) ^ table[(a+42)%167] ^ (table[(a+82)%167] >> 13) ^ 0x87)
		oddIndex = (2*a + 41) % 167
	}
	tailIndex := (outerAdvanceSeed(initialSeed, (139*base)%167) + 0xf587d089) % 167
	for i := range state.Tail {
		a := tailIndex
		state.Tail[i] = byte(tail ^ (table[a] >> 18) ^ table[(a+42)%167] ^ (table[(a+83)%167] >> 2) ^ 0xb8)
		tailIndex = (tailIndex + 166) % 167
	}
	if !outerPreRound(table, base, state) {
		return 0, core.NewError("invalid current outer pre-round")
	}
	outerTableRound(table, base, state)
	*seed = outerAdvanceSeed(*seed, (139*base+29)%167)
	x14 := state.Words[2]
	x16 := state.Words[0]
	writerSeed := state.Words[4]
	writerStart := (*seed + 0xf587d089) % 167
	var controls [140]uint32
	offsets := [4]uint32{77, 36, 119, 161}
	var indexes [4]uint32
	for i := 0; i < 4; i++ {
		indexes[i] = (base + offsets[i]) % 167
	}
	for i := range controls {
		if err := core.CheckOp(ctx); err != nil {
			return 0, err
		}
		controls[i] = x16
		x14, x16 = outerPostRoundStep(x14, x16, table[indexes[0]], table[indexes[1]], table[indexes[2]], table[indexes[3]])
		*seed = outerWriterSeedStep(*seed)
		for j := range indexes {
			indexes[j] = (indexes[j] + 36) % 167
		}
	}
	state.Words[0] = x16
	state.Words[2] = x14
	for i := 0; i < len(controls); i++ {
		index := (writerStart + uint32(i)*36) % 167
		state.Writer[i] = byte(byte(controls[i]>>11) ^ byte(writerSeed) ^ byte(table[index]>>19) ^
			byte(table[(index+42)%167]) ^ byte(table[(index+82)%167]>>17) ^ 0xd2)
	}
	copy(state.Source[92:], state.Writer[:132])
	for i := range controls {
		controls[i] = 0
	}
	*x1 = 0x60319e4b
	next, _ := outerNextTableBase(base)
	return next, nil
}

// RootCursor returns the hardware-bound root table cursor.
func RootCursor(hardware []byte) (int, error) {
	if len(hardware) != 6 {
		return 0, core.NewError("current recovery requires a six-byte hardware identity")
	}
	var hash uint32
	var poly uint32
	multiplier := uint32(0x5f64ac89)
	factors := [6]uint32{0, 13, 15, 11, 19, 9}
	for i := 0; i < 6; i++ {
		value := uint32(hardware[i])
		hash ^= value*multiplier + 0x1b4591cd
		poly = poly*factors[i] + value
		multiplier += 0x34139
	}
	return 1 + int((hash^poly)%12), nil
}

// DeriveSelectionSource derives the authenticated current SIDB source and layout.
func DeriveSelectionSource(ctx context.Context, container, hardware []byte) (SelectionSource, error) {
	if len(hardware) != 6 || len(container) < 4+13+16 || len(container) > outerMaxPayload+4+372+16 ||
		core.BE32(container) != 0x0007000b {
		return SelectionSource{}, core.NewError("unsupported current SIDB version or input geometry")
	}
	table := CURRENT_OUTER_INITIAL_TABLE
	defer func() {
		for i := range table {
			table[i] = 0
		}
	}()
	state := OuterState{
		Words:        CURRENT_OUTER_INITIAL_WORDS,
		OptionalWord: CURRENT_OUTER_INITIAL_OPTIONAL_WORD,
	}
	defer state.Wipe()
	copy(state.Hardware[:], hardware)
	copy(state.Codec[4:], container[4:4+13])
	x1 := uint32(CURRENT_OUTER_INITIAL_X1)
	seed := uint32(CURRENT_OUTER_INITIAL_COUNTER_SEED)
	base := uint32(OUTER_TABLE_INITIAL_BASE)
	accumulator := uint32(0xaf549e95)
	available := len(container) - 4 - 16
	if available > 372 {
		available = 372
	}
	cycles := 0
	for iteration := 1; iteration <= 11*available-2; iteration++ {
		if err := core.CheckOp(ctx); err != nil {
			return SelectionSource{}, err
		}
		nextBase, err := FullIteration(ctx, &table, base, &state, &x1, &seed)
		if err != nil {
			return SelectionSource{}, err
		}
		base = nextBase
		if iteration >= 9 && (iteration-9)%11 == 0 {
			cycles++
			outerCycle(&state, container[4+cycles-1])
			x1 = 0x60319d87
			if cycles >= 14 && outerStopStep(state.Words, &accumulator) {
				payloadOffset := 4 + cycles
				payloadBytes := len(container) - payloadOffset - 16
				count := uint32(0x0976dec8) ^ (state.OptionalWord >> 4)
				if payloadBytes == 0 || payloadBytes%16 != 0 || payloadBytes > outerMaxPayload ||
					count < 1 || count > outerMaxModulus {
					return SelectionSource{}, core.NewError("current SIDB has unmapped source or payload geometry")
				}
				var expanded [320]byte
				copy(expanded[0:224], state.Source[:])
				copy(expanded[224:232], state.Writer[132:140])
				copy(expanded[232:320], state.Tail[40:128])
				length := 32 + 16*int(count)
				source := core.NewSecretBytes(expanded[:length])
				core.SecureZero(expanded[:])
				rootCursor, err := RootCursor(hardware)
				if err != nil {
					source.Wipe()
					return SelectionSource{}, err
				}
				return SelectionSource{
					Source: source,
					Layout: OuterLayout{
						CodecBytes:      cycles,
						PayloadOffset:   payloadOffset,
						PayloadBytes:    payloadBytes,
						SourceBytes:     length,
						SelectorModulus: int(count),
						SelectedSlot:    int(container[payloadOffset-1]) % int(count),
						RootCursor:      rootCursor,
						Iterations:      iteration,
					},
				}, nil
			}
		}
	}
	return SelectionSource{}, core.NewError("current SIDB codec did not reach its bounded exit")
}
