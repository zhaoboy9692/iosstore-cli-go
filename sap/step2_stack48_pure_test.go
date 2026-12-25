package sap

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"sync"
	"testing"
)

type step2Stack48SessionVector struct {
	name          string
	r1, r2, r3    uint32
	tvSec, tvUsec uint32
	nonceHex      string
	raw16Hex      string
	wantB0Src     [4]uint32
	wantP3SHA256  string
}

var step2Stack48SessionVectors = []step2Stack48SessionVector{
	{
		name:         "base",
		r1:           0x11111111,
		r2:           0x22222222,
		r3:           0x33333333,
		tvSec:        1700000000,
		tvUsec:       0,
		nonceHex:     "31c842df6cf7ebb77b07a72645e4daa2",
		raw16Hex:     "04ac018be1bf30dafe678b23a1cbc3fc",
		wantB0Src:    [4]uint32{0x37252752, 0x1F57FAAD, 0x372527A8, 0x372525D8},
		wantP3SHA256: "919b505d7a80f92c29566a89470eb14bdc0c860d558e0fa52c231aa0854103a1",
	},
	{
		name:         "rand2",
		r1:           0xAAAAAAAA,
		r2:           0xBBBBBBBB,
		r3:           0xCCCCCCCC,
		tvSec:        1700000000,
		tvUsec:       0,
		nonceHex:     "31c842df6cf7ebb77b07a72645e4daa2",
		raw16Hex:     "1dfdef5f00e372d712bc508415907861",
		wantB0Src:    [4]uint32{0x37252638, 0xB5C3259B, 0x372525D2, 0x37252638},
		wantP3SHA256: "b7eb84f1fe3b3e28a0bba6d73327efa57c44394d2f1d6d20fda026832113416d",
	},
	{
		name:         "live1",
		r1:           0xB42F73F8,
		r2:           0x08F6164B,
		r3:           0x6CFC6909,
		tvSec:        1797906168,
		tvUsec:       93048,
		nonceHex:     "98e042315763ded55125cb96f7d1f85c",
		raw16Hex:     "51b5e3bf6759e8ca4addb832262e21a4",
		wantB0Src:    [4]uint32{0x372527B8, 0x44094A9F, 0x372527B8, 0x372525D2},
		wantP3SHA256: "36168ac4f63b6520d6a0595e9ec9cf8513d2ddd378d210d55f959d2d73d7bcb1",
	},
	{
		name:         "live2",
		r1:           0xFFEEE2A6,
		r2:           0xB3B44147,
		r3:           0x971D6BA7,
		tvSec:        1797906168,
		tvUsec:       72854,
		nonceHex:     "a411df5adc2730d513665dc11a87e1b7",
		raw16Hex:     "6c94712cd0ad6ca49d8a6191aeaae60e",
		wantB0Src:    [4]uint32{0x37252752, 0x8507E34C, 0x37252628, 0x37252632},
		wantP3SHA256: "8c9e6d4257d59ebe30d7e3ca87ac13bdfb52bba8aedc600a3c01440177c56d97",
	},
}

func mustHex16(t *testing.T, s string) [16]byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != 16 {
		t.Fatalf("bad 16-byte hex %q: err=%v len=%d", s, err, len(b))
	}
	var out [16]byte
	copy(out[:], b)
	return out
}

func buildStep2ReplyFixture(nonce16 [16]byte, payload1248 []byte) []byte {
	reply := make([]byte, Step2ReplyTotalLen)
	reply[0] = step2ReplyMagic
	copy(reply[1:17], nonce16[:])
	binary.BigEndian.PutUint32(reply[17:21], Step2PayloadLen)
	copy(reply[21:21+Step2PayloadLen], payload1248)
	reply[21+Step2PayloadLen] = step2ReplyTrailerMagic
	return reply
}

func TestStep2Stack48PureFourSessions(t *testing.T) {
	cases := step2DynSessionCases(t)
	if len(cases) != len(step2Stack48SessionVectors) {
		t.Fatalf("case count = %d, want %d", len(cases), len(step2Stack48SessionVectors))
	}

	totalKeySlots := 0
	totalIVWords := 0
	totalP2Bytes := 0
	totalP3Bytes := 0

	for idx, vec := range step2Stack48SessionVectors {
		tc := cases[idx]
		if tc.name != vec.name {
			t.Fatalf("case[%d] name = %q, want %q", idx, tc.name, vec.name)
		}

		t.Run(vec.name, func(t *testing.T) {
			nonce16 := mustHex16(t, vec.nonceHex)
			raw16 := mustHex16(t, vec.raw16Hex)

			// pass1 is self-inverse XOR with KEY16, so pass1(p1_want) == raw payload.
			payload, err := Step2Pass1(tc.inputs)
			if err != nil {
				t.Fatalf("Step2Pass1: %v", err)
			}
			wantStates := step2DynStates(t, tc.states)

			// 1. Verify the 4 Round-0 key slots in stack48 match captured native states.
			stack48, _ := DeriveStep2KeySchedule(raw16)
			for _, slot := range step2KeySlotIdx {
				if stack48[slot] != wantStates[0][slot] {
					t.Fatalf("stack48[%d] = %08x, want %08x", slot, stack48[slot], wantStates[0][slot])
				}
				totalKeySlots++
			}

			// 2. Verify DeriveStep2BlockIV directly for block 0 and all 78 blocks via DeriveAllStep2Stack53.
			b0IV := DeriveStep2BlockIV(nonce16)
			for i := 0; i < 4; i++ {
				if b0IV[i] != wantStates[0][48+i] {
					t.Fatalf("block 0 IV[%d] = %08x, want %08x", i, b0IV[i], wantStates[0][48+i])
				}
			}

			allStates, err := DeriveAllStep2Stack53(raw16, nonce16, payload)
			if err != nil {
				t.Fatalf("DeriveAllStep2Stack53: %v", err)
			}
			for k := 0; k < step2BlockCount; k++ {
				for w := 48; w < Step2DynStack53WordCount; w++ {
					if allStates[k][w] != wantStates[k][w] {
						t.Fatalf("block %d word %d = %08x, want %08x", k, w, allStates[k][w], wantStates[k][w])
					}
					totalIVWords++
				}
				gotBlk, err := Step2Pass2BlockDynamic(tc.inputs[k*16:(k+1)*16], allStates[k][:])
				if err != nil {
					t.Fatalf("Step2Pass2BlockDynamic(block %d): %v", k, err)
				}
				if !bytes.Equal(gotBlk, tc.want[k*16:(k+1)*16]) {
					t.Fatalf("derived state block %d mismatch: got %x, want %x", k, gotBlk, tc.want[k*16:(k+1)*16])
				}
			}

			// 3. Verify end-to-end UnpackStep2DynamicPure (p2 and p3).
			postKey := DeriveStep2PostKey(vec.r1, vec.r2, vec.r3, vec.tvSec, vec.tvUsec)
			reply := buildStep2ReplyFixture(nonce16, payload)
			p2Got, p3Got, err := UnpackStep2DynamicPure(reply, raw16, postKey)
			if err != nil {
				t.Fatalf("UnpackStep2DynamicPure: %v", err)
			}
			if !bytes.Equal(p2Got, tc.want) {
				t.Fatalf("p2 mismatch: %d differing bytes", step2DynByteDiff(p2Got, tc.want))
			}
			totalP2Bytes += len(p2Got)

			p3Ref, err := step2Pass3WithPostKey(tc.want, postKey)
			if err != nil {
				t.Fatalf("step2Pass3WithPostKey: %v", err)
			}
			if !bytes.Equal(p3Got, p3Ref) {
				t.Fatalf("p3 != pass3(p2_want, postKey)")
			}
			sum := sha256.Sum256(p3Got)
			if gotHex := hex.EncodeToString(sum[:]); gotHex != vec.wantP3SHA256 {
				t.Fatalf("p3 sha256 = %s, want %s", gotHex, vec.wantP3SHA256)
			}
			if vec.name == "base" {
				baseP3, err := Step2Pass3(tc.want)
				if err != nil {
					t.Fatalf("Step2Pass3(base): %v", err)
				}
				if !bytes.Equal(p3Got, baseP3) {
					t.Fatalf("base p3 != Step2Pass3(p2_want)")
				}
			}
			totalP3Bytes += len(p3Got)
		})
	}

	if totalKeySlots != 16 {
		t.Fatalf("total key slots verified = %d, want 16", totalKeySlots)
	}
	if totalIVWords != 4*78*5 {
		t.Fatalf("total IV+const words verified = %d, want %d", totalIVWords, 4*78*5)
	}
	if totalP2Bytes != 4992 {
		t.Fatalf("total p2 verified = %d, want 4992", totalP2Bytes)
	}
	if totalP3Bytes != 4992 {
		t.Fatalf("total p3 verified = %d, want 4992", totalP3Bytes)
	}
}

func TestStep2Stack48PureMalformedInputs(t *testing.T) {
	vec := step2Stack48SessionVectors[0]
	tc := step2DynSessionCases(t)[0]
	nonce16 := mustHex16(t, vec.nonceHex)
	raw16 := mustHex16(t, vec.raw16Hex)
	postKey := DeriveStep2PostKey(vec.r1, vec.r2, vec.r3, vec.tvSec, vec.tvUsec)
	payload, err := Step2Pass1(tc.inputs)
	if err != nil {
		t.Fatalf("Step2Pass1: %v", err)
	}

	// Malformed payload lengths for DeriveAllStep2Stack53.
	for _, n := range []int{0, 1, 16, Step2PayloadLen - 1, Step2PayloadLen + 1} {
		var buf []byte
		if n > 0 {
			buf = make([]byte, n)
		}
		if _, err := DeriveAllStep2Stack53(raw16, nonce16, buf); err == nil {
			t.Errorf("DeriveAllStep2Stack53(len=%d): got nil error, want error", n)
		}
	}

	// Malformed setupReply lengths for UnpackStep2DynamicPure.
	for _, n := range []int{0, 1, 20, 21 + Step2PayloadLen, Step2ReplyTotalLen - 1, Step2ReplyTotalLen + 1} {
		var buf []byte
		if n > 0 {
			buf = make([]byte, n)
		}
		if p2, p3, err := UnpackStep2DynamicPure(buf, raw16, postKey); err == nil || p2 != nil || p3 != nil {
			t.Errorf("UnpackStep2DynamicPure(len=%d): got (%v,%v,%v), want nil,nil,error", n, p2 != nil, p3 != nil, err)
		}
	}

	// Bad reply magic.
	badMagic := buildStep2ReplyFixture(nonce16, payload)
	badMagic[0] = 0x03
	if _, _, err := UnpackStep2DynamicPure(badMagic, raw16, postKey); err == nil {
		t.Errorf("UnpackStep2DynamicPure(bad reply magic): got nil error, want error")
	}

	// Bad payload length header.
	badPayloadLen := buildStep2ReplyFixture(nonce16, payload)
	binary.BigEndian.PutUint32(badPayloadLen[17:21], Step2PayloadLen-16)
	if _, _, err := UnpackStep2DynamicPure(badPayloadLen, raw16, postKey); err == nil {
		t.Errorf("UnpackStep2DynamicPure(bad payload length header): got nil error, want error")
	}

	// Bad trailer magic.
	badTrailerMagic := buildStep2ReplyFixture(nonce16, payload)
	badTrailerMagic[21+Step2PayloadLen] = 0x00
	if _, _, err := UnpackStep2DynamicPure(badTrailerMagic, raw16, postKey); err == nil {
		t.Errorf("UnpackStep2DynamicPure(bad trailer magic): got nil error, want error")
	}
}

func TestStep2Stack48PureConcurrent(t *testing.T) {
	cases := step2DynSessionCases(t)
	type fixture struct {
		name    string
		nonce   [16]byte
		raw16   [16]byte
		payload []byte
		reply   []byte
		postKey uint32
		wantP2  []byte
		wantSHA string
		wantB0  [4]uint32
	}
	fixtures := make([]fixture, len(step2Stack48SessionVectors))
	for i, vec := range step2Stack48SessionVectors {
		nonce := mustHex16(t, vec.nonceHex)
		raw16 := mustHex16(t, vec.raw16Hex)
		payload, err := Step2Pass1(cases[i].inputs)
		if err != nil {
			t.Fatalf("Step2Pass1(%s): %v", vec.name, err)
		}
		fixtures[i] = fixture{
			name:    vec.name,
			nonce:   nonce,
			raw16:   raw16,
			payload: payload,
			reply:   buildStep2ReplyFixture(nonce, payload),
			postKey: DeriveStep2PostKey(vec.r1, vec.r2, vec.r3, vec.tvSec, vec.tvUsec),
			wantP2:  cases[i].want,
			wantSHA: vec.wantP3SHA256,
			wantB0:  vec.wantB0Src,
		}
	}

	const workers = 8
	var wg sync.WaitGroup
	errs := make(chan error, workers*len(fixtures))
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(workerID int) {
			defer wg.Done()
			for i := 0; i < len(fixtures); i++ {
				fx := fixtures[(workerID+i)%len(fixtures)]
				_, _ = DeriveStep2KeySchedule(fx.raw16)
				_ = DeriveStep2BlockIV(fx.nonce)
				p2, p3, err := UnpackStep2DynamicPure(fx.reply, fx.raw16, fx.postKey)
				if err != nil {
					errs <- fmt.Errorf("worker %d %s unpack: %w", workerID, fx.name, err)
					return
				}
				if !bytes.Equal(p2, fx.wantP2) {
					errs <- fmt.Errorf("worker %d %s p2 mismatch", workerID, fx.name)
					return
				}
				sum := sha256.Sum256(p3)
				if hex.EncodeToString(sum[:]) != fx.wantSHA {
					errs <- fmt.Errorf("worker %d %s p3 sha256 mismatch", workerID, fx.name)
					return
				}
			}
		}(w)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
}
