package sap

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sync"
	"testing"
)

type signBridgeTestVector struct {
	name          string
	caseIdx       int // index in step2Stack48SessionVectors / step2DynSessionCases
	wantT2Off     int
	wantKAfterS1  int
	wantKStart    int
	wantBlob2SHA  string
	wantBlob3Hex  string
	wantNoncesHex [3]string
}

var signBridgeTestVectors = []signBridgeTestVector{
	{
		name:         "base",
		caseIdx:      0,
		wantT2Off:    0x5C0,
		wantKAfterS1: 420,
		wantKStart:   440,
		wantBlob2SHA: "59da1b42cc3be5f84b6638ef42bc8907cea4ac76d687bfeee9544df808557b16",
		wantBlob3Hex: "566ab37d8d994c9f99e4c6c7ad7a22d3f13cec9621491e2247",
		wantNoncesHex: [3]string{
			"a211de44319e1598b31479bd89e9a48e",
			"9dd0ee36bf92276f62be7c52471cad3f",
			"678792681220bba1a5f14198dc56e3aa",
		},
	},
	{
		name:         "live1",
		caseIdx:      2,
		wantT2Off:    0x5D0,
		wantKAfterS1: 420,
		wantKStart:   441,
		wantBlob2SHA: "9580a758980b9de744cb0bfd46d397fcfc4af26cbb108343bcd101a338c1a18a",
		wantBlob3Hex: "6d25eb4de6eff8041d89ba66ad89372db712e2a20d525b92ae98d3a98aada8",
		wantNoncesHex: [3]string{
			"8aaff817a882a25bd14050bf76a96dfb",
			"7a602fd7116574d96116aaf58798460e",
			"af64b7d9f76720a658cec7aac5cefb95",
		},
	},
	{
		name:         "live2",
		caseIdx:      3,
		wantT2Off:    0x5C0,
		wantKAfterS1: 421,
		wantKStart:   441,
		wantBlob2SHA: "673c574825ff64c505427e5615cdc3fd2f9cf0ce8e4e2dadf85658709760c449",
		wantBlob3Hex: "9274665d8c7d009b41d531c4900d4a6b4b802f2be20f50",
		wantNoncesHex: [3]string{
			"02c7330c221b2856d8a393e86faaad48",
			"1c659fb81c51c3839f313faba0cbd202",
			"84efe92fc85c4ab572dd2120e6b02bee",
		},
	},
}

func signBridgeDeriveP3ForCase(t *testing.T, caseIdx int) (step2Stack48SessionVector, []byte, uint32) {
	t.Helper()
	cases := step2DynSessionCases(t)
	vec := step2Stack48SessionVectors[caseIdx]
	tc := cases[caseIdx]
	if tc.name != vec.name {
		t.Fatalf("case[%d] name = %q, want %q", caseIdx, tc.name, vec.name)
	}
	raw16, err := DeriveStep1Raw16Pure(vec.r1, vec.r2, vec.r3, vec.tvSec, vec.tvUsec)
	if err != nil {
		t.Fatalf("DeriveStep1Raw16Pure(%s): %v", vec.name, err)
	}
	payload, err := Step2Pass1(tc.inputs)
	if err != nil {
		t.Fatalf("Step2Pass1(%s): %v", vec.name, err)
	}
	nonce16 := mustHex16(t, vec.nonceHex)
	reply := buildStep2ReplyFixture(nonce16, payload)
	postKey := DeriveStep2PostKey(vec.r1, vec.r2, vec.r3, vec.tvSec, vec.tvUsec)
	_, p3, err := UnpackStep2DynamicPure(reply, raw16, postKey)
	if err != nil {
		t.Fatalf("UnpackStep2DynamicPure(%s): %v", vec.name, err)
	}
	return vec, p3, postKey
}

func TestSAPSignBridgePureThreeSessions(t *testing.T) {
	baseReply := readFixture(t, "setup-reply.bin")
	if len(baseReply) != Step2ReplyTotalLen {
		t.Fatalf("setup-reply.bin length = %d, want %d", len(baseReply), Step2ReplyTotalLen)
	}
	var baseTrailer [159]byte
	copy(baseTrailer[:], baseReply[Step2ReplyTotalLen-Step2ReplyTrailerLen:])

	totalBlob2 := 0
	totalBlob3 := 0
	totalNonces := 0

	for _, tv := range signBridgeTestVectors {
		tv := tv
		t.Run(tv.name, func(t *testing.T) {
			vec, p3, postKey := signBridgeDeriveP3ForCase(t, tv.caseIdx)
			var trailer [159]byte
			if tv.name == "base" {
				trailer = baseTrailer
			} else {
				trailer[0] = step2ReplyTrailerMagic
				for i := 1; i < len(trailer); i++ {
					trailer[i] = byte((i*37 + tv.caseIdx*13 + 7) & 0xFF)
				}
			}

			st, err := DeriveSAPSignBridgePure(vec.r1, vec.r2, vec.r3, vec.tvSec, vec.tvUsec, p3, postKey, trailer)
			if err != nil {
				t.Fatalf("DeriveSAPSignBridgePure(%s): %v", tv.name, err)
			}

			if st.T2Off != tv.wantT2Off {
				t.Errorf("T2Off = %#x, want %#x", st.T2Off, tv.wantT2Off)
			}
			if st.KAfterStep1 != tv.wantKAfterS1 {
				t.Errorf("KAfterStep1 = %d, want %d", st.KAfterStep1, tv.wantKAfterS1)
			}
			if st.KStart != tv.wantKStart {
				t.Errorf("KStart = %d, want %d", st.KStart, tv.wantKStart)
			}

			// blob2 (256B) 0-diff via SHA-256
			b2Sum := sha256.Sum256(st.Blob2[:])
			if got := hex.EncodeToString(b2Sum[:]); got != tv.wantBlob2SHA {
				t.Errorf("Blob2 sha256 = %s, want %s", got, tv.wantBlob2SHA)
			}
			totalBlob2 += len(st.Blob2)

			// blob3 (25B / 31B / 23B) exact 0-diff
			wantB3, err := hex.DecodeString(tv.wantBlob3Hex)
			if err != nil {
				t.Fatalf("decode wantBlob3Hex: %v", err)
			}
			if !bytes.Equal(st.Blob3, wantB3) {
				t.Errorf("Blob3 = %x (%dB), want %x (%dB)", st.Blob3, len(st.Blob3), wantB3, len(wantB3))
			}
			totalBlob3 += len(st.Blob3)

			// blob4 (159B) exact 0-diff (+ base AC0 golden check)
			if st.Blob4 != trailer {
				t.Errorf("Blob4 != replyTrailer (159B)")
			}
			if tv.name == "base" {
				var ac0 [159]byte
				for i := range ac0 {
					ac0[i] = st.Blob4[i] ^ 0x2D
				}
				ac0Sum := sha256.Sum256(ac0[:])
				if got := hex.EncodeToString(ac0Sum[:]); got != step2PostExpectAC0SHA {
					t.Errorf("base Blob4^0x2d (AC0) sha256 = %s, want %s", got, step2PostExpectAC0SHA)
				}
			}

			// 3 consecutive 16B nonces exact 0-diff
			for i, wantHex := range tv.wantNoncesHex {
				got := st.NextNonce()
				if gotHex := hex.EncodeToString(got[:]); gotHex != wantHex {
					t.Errorf("NextNonce[%d] = %s, want %s", i, gotHex, wantHex)
				}
				totalNonces += len(got)
			}
		})
	}

	if totalBlob2 != 768 || totalBlob3 != 79 || totalNonces != 144 {
		t.Fatalf("unexpected byte coverage: blob2=%d/768 blob3=%d/79 nonces=%d/144",
			totalBlob2, totalBlob3, totalNonces)
	}
	t.Logf("3 sessions verified: blob2=%d/768B blob3=%d/79B nonces=%d/144B blob4=159/159B 0-diff",
		totalBlob2, totalBlob3, totalNonces)
}

func TestSAPSignBridgePureNegativeControlAndErrors(t *testing.T) {
	baseReply := readFixture(t, "setup-reply.bin")
	var baseTrailer [159]byte
	copy(baseTrailer[:], baseReply[Step2ReplyTotalLen-Step2ReplyTrailerLen:])

	vec, p3, postKey := signBridgeDeriveP3ForCase(t, 0)

	// Invalid p3 length must return an error.
	if _, err := DeriveSAPSignBridgePure(vec.r1, vec.r2, vec.r3, vec.tvSec, vec.tvUsec, p3[:100], postKey, baseTrailer); err == nil {
		t.Fatalf("expected error for short p3, got nil")
	}

	// Negative control: 1-bit flip in r1 must avalanche blob2, blob3, and nonce.
	st0, err := DeriveSAPSignBridgePure(vec.r1, vec.r2, vec.r3, vec.tvSec, vec.tvUsec, p3, postKey, baseTrailer)
	if err != nil {
		t.Fatalf("DeriveSAPSignBridgePure(base): %v", err)
	}
	postKeyFlip := DeriveStep2PostKey(vec.r1^1, vec.r2, vec.r3, vec.tvSec, vec.tvUsec)
	st1, err := DeriveSAPSignBridgePure(vec.r1^1, vec.r2, vec.r3, vec.tvSec, vec.tvUsec, p3, postKeyFlip, baseTrailer)
	if err != nil {
		t.Fatalf("DeriveSAPSignBridgePure(r1^1): %v", err)
	}

	if st0.Blob2 == st1.Blob2 {
		t.Errorf("negative control failed: r1^1 produced identical Blob2")
	}
	if bytes.Equal(st0.Blob3, st1.Blob3) {
		t.Errorf("negative control failed: r1^1 produced identical Blob3")
	}
	if st0.NextNonce() == st1.NextNonce() {
		t.Errorf("negative control failed: r1^1 produced identical NextNonce")
	}
}

func TestSAPSignBridgePureConcurrent(t *testing.T) {
	baseReply := readFixture(t, "setup-reply.bin")
	var baseTrailer [159]byte
	copy(baseTrailer[:], baseReply[Step2ReplyTotalLen-Step2ReplyTrailerLen:])

	type prepared struct {
		tv      signBridgeTestVector
		vec     step2Stack48SessionVector
		p3      []byte
		postKey uint32
	}
	preps := make([]prepared, len(signBridgeTestVectors))
	for i, tv := range signBridgeTestVectors {
		vec, p3, postKey := signBridgeDeriveP3ForCase(t, tv.caseIdx)
		preps[i] = prepared{tv: tv, vec: vec, p3: p3, postKey: postKey}
	}

	const workers = 4
	var wg sync.WaitGroup
	errs := make(chan error, workers*len(preps)*4)

	for g := 0; g < workers; g++ {
		wg.Add(1)
		go func(gid int) {
			defer wg.Done()
			for _, p := range preps {
				st, err := DeriveSAPSignBridgePure(
					p.vec.r1, p.vec.r2, p.vec.r3, p.vec.tvSec, p.vec.tvUsec,
					p.p3, p.postKey, baseTrailer,
				)
				if err != nil {
					errs <- fmt.Errorf("goroutine %d %s: %w", gid, p.tv.name, err)
					return
				}
				b2Sum := sha256.Sum256(st.Blob2[:])
				if got := hex.EncodeToString(b2Sum[:]); got != p.tv.wantBlob2SHA {
					errs <- fmt.Errorf("goroutine %d %s: blob2 sha mismatch %s", gid, p.tv.name, got)
					return
				}
				if got := hex.EncodeToString(st.Blob3); got != p.tv.wantBlob3Hex {
					errs <- fmt.Errorf("goroutine %d %s: blob3 mismatch %s", gid, p.tv.name, got)
					return
				}
				if st.Blob4 != baseTrailer {
					errs <- fmt.Errorf("goroutine %d %s: blob4 mismatch", gid, p.tv.name)
					return
				}
				for i, wantHex := range p.tv.wantNoncesHex {
					got := st.NextNonce()
					if gotHex := hex.EncodeToString(got[:]); gotHex != wantHex {
						errs <- fmt.Errorf("goroutine %d %s: nonce[%d] = %s, want %s", gid, p.tv.name, i, gotHex, wantHex)
						return
					}
				}
			}
		}(g)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}

	// Also verify concurrent NextNonce() calls on a single shared SAPSignBridgeState are race-free.
	shared, err := DeriveSAPSignBridgePure(
		preps[0].vec.r1, preps[0].vec.r2, preps[0].vec.r3, preps[0].vec.tvSec, preps[0].vec.tvUsec,
		preps[0].p3, preps[0].postKey, baseTrailer,
	)
	if err != nil {
		t.Fatalf("DeriveSAPSignBridgePure(shared): %v", err)
	}
	gotSet := make(chan string, workers)
	for g := 0; g < workers; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			n := shared.NextNonce()
			gotSet <- hex.EncodeToString(n[:])
		}()
	}
	wg.Wait()
	close(gotSet)
	seen := make(map[string]bool, workers)
	for h := range gotSet {
		if seen[h] {
			t.Fatalf("duplicate nonce emitted under concurrent NextNonce: %s", h)
		}
		seen[h] = true
	}
}
