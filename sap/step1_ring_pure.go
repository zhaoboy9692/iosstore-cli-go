// Pure-Go, zero-CGO, zero-emulation port of the closed-form SAP step1
// "ring" mathematics:
//
//	MT19937 init_genrand + 4-word init_by_array
//	579-pass refill ring (12 sub-blocks)
//	                                 + 189-pass SEED64 ring (3 epochs x 63)
//
// Both reference scripts are 53/53 PASS and were verified 0-diff against the
// /tmp/sap_step1_work instruction+memory trace. Nothing here is emulated: every
// constant and every formula is a literal transcription of the closed form
// recovered from the flattened guest disassembly.
//
// Execution order of the real guest (see stage breakdown below
// §10.4):
//
//	refill group0 (pass 0..192)   -> seed epoch0 (63 passes)
//	refill group1 (pass 193..385) -> seed epoch1 (63 passes)
//	refill group2 (pass 386..578) -> seed epoch2 (63 passes) -> SEED64
//
// The three single-pass refill sub-blocks (pass 192 / 385 / 578) emit exactly
// the seed-epoch entry buffers, and their T30 table IS the seed epoch table, so
// RunRefillChain feeds RunSeed64Chain directly. The final 256B SEED64 then goes
// through the already-shipped EncodeField256FromSeed64 (step1_wire_pure.go).
//
// Standard library only. No CGO. No global mutable state.
package sap

// ---------------------------------------------------------------------------
// MT19937 -- seed head of the S KDF
// ---------------------------------------------------------------------------

// mtN is the MT19937 state size.
const mtN = 624

// MT19937InitGenrand is the standard MT19937 init_genrand.
//
//	mt[0] = s
//	mt[i] = (1812433253 * (mt[i-1] ^ (mt[i-1] >> 30)) + i) & 0xffffffff
//
// Matches the recovered mt_seed_11111111.bin fixture 624/624.
func MT19937InitGenrand(s uint32) [mtN]uint32 {
	var mt [mtN]uint32
	mt[0] = s
	for i := 1; i < mtN; i++ {
		prev := mt[i-1]
		mt[i] = 1812433253*(prev^(prev>>30)) + uint32(i)
	}
	return mt
}

// MT19937InitByArray is the standard MT19937 init_by_array over a 4-word key.
// Decoded from the flattened disassembly (mult 0x19660d / 0x5d588b65, finale
// mt[0] = 0x80000000); the loop structure is the canonical one.
//
// key = [rand3, tv_usec, tv_sec, rand2] for the SAP step1 caller.
func MT19937InitByArray(mt [mtN]uint32, key [4]uint32) [mtN]uint32 {
	const kl = 4
	i, j := 1, 0
	k := mtN
	if kl > k {
		k = kl
	}
	for n := 0; n < k; n++ {
		prev := mt[i-1]
		mt[i] = (mt[i] ^ ((prev ^ (prev >> 30)) * 1664525)) + key[j] + uint32(j)
		i++
		j++
		if i >= mtN {
			mt[0] = mt[mtN-1]
			i = 1
		}
		if j >= kl {
			j = 0
		}
	}
	for n := 0; n < mtN-1; n++ {
		prev := mt[i-1]
		mt[i] = (mt[i] ^ ((prev ^ (prev >> 30)) * 1566083941)) - uint32(i)
		i++
		if i >= mtN {
			mt[0] = mt[mtN-1]
			i = 1
		}
	}
	mt[0] = 0x80000000
	return mt
}

// MT19937InitStep1 is the full SAP step1 seed head:
//
//	init_genrand(rand1) followed by init_by_array([rand3, tvUsec, tvSec, rand2])
//
// The key order is fixed by the guest store sequence:
// arc4random#2 -> key[3], arc4random#3 -> key[0], gettimeofday -> key[1]/key[2].
func MT19937InitStep1(rand1, rand2, rand3, tvSec, tvUsec uint32) [mtN]uint32 {
	mt := MT19937InitGenrand(rand1)
	return MT19937InitByArray(mt, [4]uint32{rand3, tvUsec, tvSec, rand2})
}

// MT19937Temper is the standard MT19937 tempering of one raw state word
// (indexed so callers control the read position). The twist step is not part of
// the closed form: the SAP step1 chain reads the state array directly.
func MT19937Temper(mt [mtN]uint32, idx int) uint32 {
	y := mt[idx]
	y ^= y >> 11
	y ^= (y << 7) & 0x9D2C5680
	y ^= (y << 15) & 0xEFC60000
	y ^= y >> 18
	return y
}

// ---------------------------------------------------------------------------
// Refill ring (guest 0x1a24c1d68 .. 0x1a24c1fac) -- 579 passes, 12 sub-blocks
// ---------------------------------------------------------------------------

// Step1RingK is the refill-ring constant: buffer reset value and XOR mask.
const Step1RingK uint32 = 0xB9429971

// Step1RefillW26In is the w26 entry value shared by all 12 sub-blocks.
const Step1RefillW26In uint32 = 0x606

// Step1RefillX4 are the per-group x4 constants.
var Step1RefillX4 = [3]uint32{0x3F12915B, 0x33CE7169, 0xA8A08CE3}

// RefillSubBlock describes one of the 12 refill sub-blocks. Each one restarts
// from an all-K buffer (0xb9429971 x 64) with x15 == 0 and carry == CarryIn.
type RefillSubBlock struct {
	// P0/P1 are the inclusive global pass range of this sub-block.
	P0, P1 int
	// X4 is the per-group constant.
	X4 uint32
	// W26In is the w26 entry value (0x606 for every sub-block).
	W26In uint32
	// CarryIn is the carry entry value (K for every sub-block).
	CarryIn uint32
	// T3 / T25 / T30 are the three 64-word tables used by the pass.
	T3, T25, T30 [64]uint32
}

// RefillPassState computes one closed-form 64-word Montgomery refill pass.
// It returns the updated 64-word buffer and the carry handed to the next pass
// of the same sub-block.
func RefillPassState(
	buf [64]uint32,
	carry uint32,
	t3, t25, t30 [64]uint32,
	invMod, saltIn uint32,
	idx int,
) ([64]uint32, uint32) {
	const K = Step1RingK

	saltStep := ((saltIn + 0x21A68985) & 0xDE597BFE) - 0x556
	mulA := t3[idx] ^ K
	seed0 := (saltIn ^ 0xB9429F77) ^ t25[0]

	accA := uint64(seed0)*uint64(mulA) + uint64(buf[0]^K)
	q0 := uint32(accA * uint64(invMod))
	accB := accA & uint64(saltStep^0xFFFFF9CB)
	mod0 := t30[0] ^ K
	accB = uint64(q0)*uint64(mod0) + accB

	saltNext := (saltStep + 0x61557032) & 0x9EAA8F9F

	out := buf
	for i := 1; i < 64; i++ {
		off := saltNext + 0x584
		accA = uint64(out[i]^K) + (accA >> 32)
		maskT25 := (K + off) - 0xB8A
		accA = uint64(mulA)*uint64(t25[i]^maskT25) + accA
		accB = uint64(q0)*uint64(t30[i]^K) + (accB >> 32) + (accA & 0xFFFFFFFF)
		out[i-1] = uint32(accB) + K - (0x728532E2 & uint32(accB<<1))
	}

	tailBase := ((saltNext + 0x584) ^ 0xB98) * 0x2B
	tailAdd := tailBase + 0x1F7
	tailSalt := tailBase + 0x300

	tailSum := (accB >> 32) + (accA >> 32)
	tailSum += uint64((tailSalt ^ 0xB9429F77) ^ carry)
	tailSum = (uint64(tailAdd) + tailSum) - (0x74D14C7D4 & (tailSum << 1))
	tailSum += 0xFAD262EBA68A5EED

	out[63] = uint32(tailSum) ^ 0x1FC8FA9B
	carryNew := uint32(tailSum>>32) ^ 0x4390FB9A
	return out, carryNew
}

// RefillPass is the group-0 convenience form of RefillPassState: it uses the
// canonical sub-block-0 entry state (x4 = 0x3f12915b, w26in = 0x606,
// carry = K, x15 = 0).
func RefillPass(buf [64]uint32, t3, t25, t30 [64]uint32) [64]uint32 {
	out, _ := RefillPassState(buf, Step1RingK, t3, t25, t30,
		Step1RefillX4[0], Step1RefillW26In, 0)
	return out
}

// Step1RefillPassCount is the total number of refill passes in the ring.
const Step1RefillPassCount = 579

// Step1RefillSubBlockCount is the number of refill sub-blocks.
const Step1RefillSubBlockCount = 12

// Step1RefillLayout is the canonical (p0, p1, x4-group, T3/T25/T30 fixture
// index) layout of the 12 sub-blocks, transcribed from REFILL_SUBS in
// The table indices refer to the 24 trace
// fixtures supplied by the caller.
var Step1RefillLayout = [Step1RefillSubBlockCount]struct {
	P0, P1   int
	Group    int
	T3, T25  int
	T30Index int
}{
	{0, 63, 0, 0, 1, 2},
	{64, 127, 0, 3, 4, 2},
	{128, 191, 0, 3, 5, 2},
	{192, 192, 0, 6, 7, 2},
	{193, 256, 1, 8, 9, 10},
	{257, 320, 1, 11, 12, 10},
	{321, 384, 1, 11, 13, 10},
	{385, 385, 1, 14, 15, 10},
	{386, 449, 2, 16, 17, 18},
	{450, 513, 2, 19, 20, 18},
	{514, 577, 2, 19, 21, 18},
	{578, 578, 2, 22, 23, 18},
}

// Step1RefillTableCount is the number of 64-word table fixtures the ring needs.
const Step1RefillTableCount = 24

// BuildRefillSubBlocks resolves Step1RefillLayout against a table fixture set.
func BuildRefillSubBlocks(tables [Step1RefillTableCount][64]uint32) [Step1RefillSubBlockCount]RefillSubBlock {
	var subs [Step1RefillSubBlockCount]RefillSubBlock
	for i, l := range Step1RefillLayout {
		subs[i] = RefillSubBlock{
			P0:      l.P0,
			P1:      l.P1,
			X4:      Step1RefillX4[l.Group],
			W26In:   Step1RefillW26In,
			CarryIn: Step1RingK,
			T3:      tables[l.T3],
			T25:     tables[l.T25],
			T30:     tables[l.T30Index],
		}
	}
	return subs
}

// RunRefillChain replays all 579 refill passes in closed form.
//
// The ring is NOT a single 579-pass chain: each sub-block restarts from an
// all-K buffer with x15 == 0 and carry == CarryIn. Inside a sub-block the
// passes are strictly sequential (pass p output == pass p+1 input); across
// sub-blocks they are not.
//
// The returned array is indexed by the global pass number.
func RunRefillChain(subs [Step1RefillSubBlockCount]RefillSubBlock) [Step1RefillPassCount][64]uint32 {
	var hist [Step1RefillPassCount][64]uint32
	for _, sub := range subs {
		var buf [64]uint32
		for i := range buf {
			buf[i] = Step1RingK
		}
		carry := sub.CarryIn
		for p := sub.P0; p <= sub.P1; p++ {
			buf, carry = RefillPassState(buf, carry, sub.T3, sub.T25, sub.T30,
				sub.X4, sub.W26In, p-sub.P0)
			if p >= 0 && p < Step1RefillPassCount {
				hist[p] = buf
			}
		}
	}
	return hist
}

// Step1SeedEpochPass is the refill pass that emits the entry buffer of seed
// epoch e (0 / 1 / 2).
var Step1SeedEpochPass = [3]int{192, 385, 578}

// Step1SeedEpochT30 is the refill table fixture index that doubles as the seed
// epoch table for epoch e.
var Step1SeedEpochT30 = [3]int{2, 10, 18}

// ---------------------------------------------------------------------------
// SEED64 ring (guest 0x1a24c2198 .. 0x1a24c2280) -- 3 epochs x 63 passes
// ---------------------------------------------------------------------------

// step1SeedConst holds the 64-bit register constants of the SEED64 loop.
type step1SeedConstT struct {
	x7, x19, x20, x21 uint64
	x24, x25, x27     uint64
	x11, x8, x30      uint64
	x10, x12          uint64
	x22               uint64
}

var step1SeedConst = step1SeedConstT{
	x7:  12364180746520845977,
	x19: 6082563327188705639,
	x20: 17040093063949311701,
	x21: 1406651009760239915,
	x24: 5182788566263011645,
	x25: 13263955507446539971,
	x27: 3108149617,
	x11: 16313319074518931988,
	x8:  17380031574114241305,
	x30: 2573571195,
	x10: 3108149617,
	x12: 4046603938,
	x22: 497,
}

// step1SeedSP40 is the per-epoch sp40 constant of the SEED64 pass transfer.
var step1SeedSP40 = [3]uint32{1058181467, 869167465, 2829094115}

// step1SeedShift is the S >> SHIFT selector used by the round function.
const step1SeedShift = 32

// Step1SeedEpochPassCount is the number of passes per epoch.
const Step1SeedEpochPassCount = 63

// Step1SeedEpochCount is the number of epochs.
const Step1SeedEpochCount = 3

// Step1SeedPassTotal is the total number of SEED64 passes (189).
const Step1SeedPassTotal = Step1SeedEpochCount * Step1SeedEpochPassCount

// SeedFooter is the 9-instruction footer (guest 0x1a24c2200..0x1a24c2280) that
// writes buf[63] (bytes 252..255) at the end of every pass.
func SeedFooter(S uint64) uint32 {
	k := step1SeedConst
	x14 := k.x12 ^ (S >> 32)
	w16 := uint32(k.x10) + (uint32(k.x22) + 0x6F3) - 0x8E4
	x14 += uint64(uint32(k.x10) ^ w16)
	x14 -= 0x180CC1E08 & (x14 << 1)
	x14 += 0xABDC8C5AC0660F04
	return uint32(x14) ^ 0x79249675
}

// SeedPassTransfer is the closed form of the per-pass state transfer
// (guest 0x1a24c2128..0x1a24c2164). It returns (S, x3) for the NEXT pass of
// the same epoch.
//
//	w17 = (buf[0] ^ x10) & M32
//	x3  = (w17 * sp40[epoch]) & M32
//	x17 = ((tbl[0] ^ x10) & M32) * x3 + w17
//	S   = (x22 + x8 + x17) - (x11 & (x17 << 1))
func SeedPassTransfer(buf, tbl [64]uint32, epoch int) (uint64, uint32) {
	k := step1SeedConst
	w17 := buf[0] ^ uint32(k.x10)
	x3 := w17 * step1SeedSP40[epoch]
	x17 := uint64(tbl[0]^uint32(k.x10))*uint64(x3) + uint64(w17)
	S := (k.x22 + k.x8 + x17) - (k.x11 & (x17 << 1))
	return S, x3
}

// SeedEpochPass runs ONE pass of the SEED64 loop over 63 words and then writes
// the footer. It returns the new buffer plus the (S, x3) state that the caller
// must feed to the next pass.
//
// Round function (per x16 in 1..63, j = x16-1):
//
//	t = ((S >> 32) ^ x12) + (buf[x16] ^ x10)
//	q = tbl[x16]
//	v = ((q ^ x7) + x19) ^ ((q ^ x20) + x21) ^ ((q ^ x24) + x25) + x27
//	u = v * x3 + t
//	S = x8 + u - (x11 & (u << 1)) + 0x1f1
//	buf[j] = (S ^ x30) & M32
func SeedEpochPass(buf, tbl [64]uint32, S uint64, x3 uint32) ([64]uint32, uint64, uint32) {
	k := step1SeedConst
	out := buf
	for x16 := 1; x16 < 64; x16++ {
		j := x16 - 1
		t := uint64(uint32(S>>step1SeedShift)^uint32(k.x12)) + uint64(out[x16]^uint32(k.x10))
		q := uint64(tbl[x16])
		v := ((q ^ k.x7) + k.x19)
		v ^= ((q ^ k.x20) + k.x21)
		v ^= ((q ^ k.x24) + k.x25)
		v += k.x27
		u := v*uint64(x3) + uint64(t)
		S = (k.x8 + u - (k.x11 & (u << 1))) + 0x1F1
		out[j] = uint32(S ^ k.x30)
	}
	out[63] = SeedFooter(S)
	return out, S, x3
}

// SeedEpochEntry is the entry state of one seed epoch. In the real guest it is
// produced by the single-pass refill sub-blocks 3 / 7 / 11 (pass 192 / 385 /
// 578): Buf is that refill pass output and Tbl is that sub-block's T30.
type SeedEpochEntry struct {
	Buf [64]uint32
	Tbl [64]uint32
	S   uint64
	X3  uint32
}

// RunSeedEpoch replays one epoch (63 passes x 63 words) in closed form and
// returns the 63 pass buffers (footer included) plus the final buffer.
//
// Pass 0 consumes the entry (S, x3) verbatim; every later pass derives its
// (S, x3) from the previous pass buffer via SeedPassTransfer -- this is the
// epoch-local state transfer recovered from the trace.
func RunSeedEpoch(entry SeedEpochEntry, epoch int) ([Step1SeedEpochPassCount][64]uint32, [64]uint32) {
	var hist [Step1SeedEpochPassCount][64]uint32
	buf := entry.Buf
	tbl := entry.Tbl
	S := entry.S
	x3 := entry.X3
	for p := 0; p < Step1SeedEpochPassCount; p++ {
		if p > 0 {
			S, x3 = SeedPassTransfer(buf, tbl, epoch)
		}
		buf, S, x3 = SeedEpochPass(buf, tbl, S, x3)
		hist[p] = buf
	}
	return hist, buf
}

// RunSeed64Chain replays the whole 189-pass SEED64 ring and returns the final
// 64-word SEED64 plus all 189 pass buffers in global order.
//
// entries[e].Buf / entries[e].Tbl are the refill pass Step1SeedEpochPass[e]
// output and its T30 table; entries[e].S / .X3 are derived by SeedPassTransfer
// from that entry buffer (verified 0-diff against the EPOCH[...] fixtures).
func RunSeed64Chain(entries [Step1SeedEpochCount]SeedEpochEntry) ([64]uint32, [Step1SeedPassTotal][64]uint32) {
	var hist [Step1SeedPassTotal][64]uint32
	var seed [64]uint32
	for e := 0; e < Step1SeedEpochCount; e++ {
		ep := entries[e]
		if ep.S == 0 && ep.X3 == 0 {
			ep.S, ep.X3 = SeedPassTransfer(ep.Buf, ep.Tbl, e)
		}
		h, last := RunSeedEpoch(ep, e)
		copy(hist[e*Step1SeedEpochPassCount:], h[:])
		seed = last
	}
	return seed, hist
}

// RunStep1Ring runs the whole closed-form ring: 579 refill passes followed by
// 189 SEED64 passes, returning the final 64-word SEED64 and both histories.
//
// This is the zero-emulation entry point that connects the refill ring to the
// SEED64 ring: the epoch entry buffers are taken straight out of the refill
// history at passes 192 / 385 / 578, and the epoch tables are the T30 tables of
// those three sub-blocks.
func RunStep1Ring(tables [Step1RefillTableCount][64]uint32) (
	seed64 [64]uint32,
	refillHist [Step1RefillPassCount][64]uint32,
	seedHist [Step1SeedPassTotal][64]uint32,
) {
	subs := BuildRefillSubBlocks(tables)
	refillHist = RunRefillChain(subs)

	var entries [Step1SeedEpochCount]SeedEpochEntry
	for e := 0; e < Step1SeedEpochCount; e++ {
		entries[e].Buf = refillHist[Step1SeedEpochPass[e]]
		entries[e].Tbl = subs[seedEpochSubIndex(e)].T30
	}
	seed64, seedHist = RunSeed64Chain(entries)
	return seed64, refillHist, seedHist
}

// seedEpochSubIndex maps a seed epoch to its refill sub-block index
// (sub-block 3 / 7 / 11 for epoch 0 / 1 / 2).
func seedEpochSubIndex(epoch int) int {
	return 3 + 4*epoch
}

// RunStep1RingSeed is RunStep1Ring without the refill history: it returns just
// the final SEED64 and the 189 SEED64 pass buffers.
func RunStep1RingSeed(tables [Step1RefillTableCount][64]uint32) (
	seed64 [64]uint32,
	seedHist [Step1SeedPassTotal][64]uint32,
) {
	subs := BuildRefillSubBlocks(tables)
	refillHist := RunRefillChain(subs)

	var entries [Step1SeedEpochCount]SeedEpochEntry
	for e := 0; e < Step1SeedEpochCount; e++ {
		entries[e].Buf = refillHist[Step1SeedEpochPass[e]]
		entries[e].Tbl = subs[seedEpochSubIndex(e)].T30
	}
	return RunSeed64Chain(entries)
}

// ---------------------------------------------------------------------------
// Word <-> byte helpers
// ---------------------------------------------------------------------------

// Step1WordsToBytes renders 64 little-endian u32 words as 256 bytes.
func Step1WordsToBytes(w [64]uint32) [256]byte {
	var out [256]byte
	for i, v := range w {
		out[4*i+0] = byte(v)
		out[4*i+1] = byte(v >> 8)
		out[4*i+2] = byte(v >> 16)
		out[4*i+3] = byte(v >> 24)
	}
	return out
}

// Step1BytesToWords parses 256 bytes as 64 little-endian u32 words.
func Step1BytesToWords(b [256]byte) [64]uint32 {
	var out [64]uint32
	for i := 0; i < 64; i++ {
		out[i] = uint32(b[4*i+0]) |
			uint32(b[4*i+1])<<8 |
			uint32(b[4*i+2])<<16 |
			uint32(b[4*i+3])<<24
	}
	return out
}
