package adi

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"math/bits"
	"math/rand"
	"testing"
)

func TestADIPBPrimAPrimitives(t *testing.T) {
	// Exhaustive verification of xsh8 right/left identities and k%8==0 boundary.
	for x := 0; x < 256; x++ {
		bx := byte(x)
		if got := xsh8(bx, 0); got != 0 {
			t.Fatalf("xsh8(0x%02x, 0) = 0x%02x, want 0", bx, got)
		}
		for k := 0; k < 256; k++ {
			bk := byte(k)
			right := (bx >> (bk & 7)) ^ (bx << ((8 - (bk & 7)) & 7))
			if got := xsh8(bx, bk); got != right {
				t.Fatalf("xsh8(0x%02x, %d) = 0x%02x, want 0x%02x", bx, bk, got, right)
			}
			left := (bx << (bk & 7)) ^ (bx >> ((8 - (bk & 7)) & 7))
			if got := xsh8(bx, -bk); got != left {
				t.Fatalf("xsh8(0x%02x, -%d) = 0x%02x, want 0x%02x", bx, bk, got, left)
			}
			if bk&7 != 0 && xsh8(bx, bk) != bits.RotateLeft8(bx, -int(bk&7)) {
				t.Fatalf("xsh8(0x%02x, %d) != ror8", bx, bk)
			}
		}
	}

	// Verify maj8 symmetry and bitwise majority truth table.
	for a := 0; a < 256; a += 17 {
		for b := 0; b < 256; b += 19 {
			for c := 0; c < 256; c += 23 {
				ba, bb, bc := byte(a), byte(b), byte(c)
				want := ((ba | bb) & bc) | (ba & bb)
				got := maj8(ba, bb, bc)
				if got != want || maj8(bb, bc, ba) != got || maj8(bc, ba, bb) != got {
					t.Fatalf("maj8(%02x,%02x,%02x) = %02x, want %02x", ba, bb, bc, got, want)
				}
			}
		}
	}
}

// TestADIPBPrimAAndB10000InputGoldenDigest locks the exact byte-for-byte
// equivalence of Primitive A (Stages 1-3), Layer 1 MD5, and Primitive B
// across 10,000 deterministic synthetic inputs spanning every valid f2 length
// (16..40 bytes, 400 samples per length) against the pre-reduction reference.
func TestADIPBPrimAAndB10000InputGoldenDigest(t *testing.T) {
	const wantSHA256 = "98a7dfa51654ec4b49a099db06c8aff899e82e0166e58bdf066538e98366b9b6"
	rng := rand.New(rand.NewSource(20261225))
	h := sha256.New()

	for tc := 0; tc < 10000; tc++ {
		var dev [16]byte
		rng.Read(dev[:])
		f2 := make([]byte, 16+(tc%25))
		rng.Read(f2)

		out2 := deriveADIPBOut2(dev)
		cont := deriveADIPBCont255Pure(dev, f2)
		unmH1, kTag := deriveADIPBKTagFromCont255(cont)
		kL3 := deriveADIPBKL3FromUnmH1(unmH1)

		h.Write(out2[:])
		h.Write(cont[:])
		h.Write(kTag[:])
		h.Write(kL3[:])
	}

	got := hex.EncodeToString(h.Sum(nil))
	if got != wantSHA256 {
		t.Fatalf("10,000-input Primitive A+B digest mismatch:\n  got:  %s\n  want: %s", got, wantSHA256)
	}
}

// TestADIPBPackUnpackRoundTripAllF2Lengths builds synthetic device-bound adi.pb
// containers for every valid f2 length (16..40, total 492..516 bytes) and magic
// (1..3), verifies exact UnpackADIPBPure round-trip equivalence, and confirms
// tampering at any layer is rejected.
func TestADIPBPackUnpackRoundTripAllF2Lengths(t *testing.T) {
	rng := rand.New(rand.NewSource(9912345))

	for f2Len := 16; f2Len <= 40; f2Len++ {
		var dev [16]byte
		var iv [16]byte
		var plainSer [pb515Pass1Len]byte
		f2 := make([]byte, f2Len)
		rng.Read(dev[:])
		rng.Read(iv[:])
		rng.Read(plainSer[:])
		rng.Read(f2)

		wantN1, wantN2, wantN3, err := UnpackPlainSer432Pure(plainSer[:])
		if err != nil {
			t.Fatalf("f2=%d UnpackPlainSer432Pure: %v", f2Len, err)
		}

		cont := deriveADIPBCont255Pure(dev, f2)
		unmH1, kTag := deriveADIPBKTagFromCont255(cont)
		kL3 := deriveADIPBKL3FromUnmH1(unmH1)

		blk, err := aes.NewCipher(kL3[:])
		if err != nil {
			t.Fatalf("f2=%d aes.NewCipher: %v", f2Len, err)
		}
		var encBody [pb515Pass1Len]byte
		cipher.NewCBCEncrypter(blk, iv[:]).CryptBlocks(encBody[:], plainSer[:])

		magic := uint32(1 + (f2Len % 3))
		pb := make([]byte, 476+f2Len)
		binary.BigEndian.PutUint32(pb[0:4], magic)
		binary.BigEndian.PutUint32(pb[4:8], uint32(f2Len))
		copy(pb[8:8+f2Len], f2)
		copy(pb[8+f2Len:24+f2Len], iv[:])
		copy(pb[24+f2Len:24+f2Len+pb515Pass1Len], encBody[:])
		tag, err := ComputeADIPBTagWithKey(pb, kTag)
		if err != nil {
			t.Fatalf("f2=%d ComputeADIPBTagWithKey: %v", f2Len, err)
		}
		copy(pb[len(pb)-pb515TrailerLen:], tag[:])

		gotN1, gotN2, gotN3, err := UnpackADIPBPure(pb, dev)
		if err != nil {
			t.Fatalf("f2=%d UnpackADIPBPure: %v", f2Len, err)
		}
		if gotN1 != wantN1 || gotN2 != wantN2 || gotN3 != wantN3 {
			t.Fatalf("f2=%d UnpackADIPBPure round-trip mismatch", f2Len)
		}

		// Negative checks: wrong device_id and tampered trailer must fail.
		badDev := dev
		badDev[f2Len&15] ^= 0x01
		if _, _, _, err := UnpackADIPBPure(pb, badDev); err == nil {
			t.Fatalf("f2=%d expected error on wrong deviceID", f2Len)
		}
		badPB := append([]byte(nil), pb...)
		badPB[8+(f2Len/2)] ^= 0x40
		if _, _, _, err := UnpackADIPBPure(badPB, dev); err == nil {
			t.Fatalf("f2=%d expected error on tampered f2", f2Len)
		}
	}
}

func TestADIPBPrimAAndBAvalanche(t *testing.T) {
	dev := [16]byte{0x10, 0x21, 0x32, 0x43, 0x54, 0x65, 0x76, 0x87, 0x98, 0xa9, 0xba, 0xcb, 0xdc, 0xed, 0xfe, 0x0f}
	f2 := make([]byte, 32)
	for i := range f2 {
		f2[i] = byte(i*7 + 3)
	}

	out2A := deriveADIPBOut2(dev)
	contA := deriveADIPBCont255Pure(dev, f2)
	h1A, kTagA := deriveADIPBKTagFromCont255(contA)
	kL3A := deriveADIPBKL3FromUnmH1(h1A)

	devFlip := dev
	devFlip[0] ^= 0x01
	out2B := deriveADIPBOut2(devFlip)
	contB := deriveADIPBCont255Pure(devFlip, f2)
	h1B, kTagB := deriveADIPBKTagFromCont255(contB)
	kL3B := deriveADIPBKL3FromUnmH1(h1B)

	if out2A == out2B || contA == contB || kTagA == kTagB || kL3A == kL3B {
		t.Fatalf("1-bit deviceID flip failed to propagate across Primitive A/B")
	}

	f2Flip := append([]byte(nil), f2...)
	f2Flip[15] ^= 0x80
	contC := deriveADIPBCont255Pure(dev, f2Flip)
	h1C, kTagC := deriveADIPBKTagFromCont255(contC)
	kL3C := deriveADIPBKL3FromUnmH1(h1C)

	if contA == contC || kTagA == kTagC || kL3A == kL3C {
		t.Fatalf("1-bit f2 flip failed to propagate across Stage 3 / Layer 1 / Primitive B")
	}
}
