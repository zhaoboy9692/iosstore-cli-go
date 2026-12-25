package sap

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"strings"
	"sync"
	"testing"
)

func pureHandshakeSHA(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// TestPureSAPHandshakeBaseEndToEnd chains the base sample end to end:
// VerifySetupCert(setup-cert.bin) -> NewPureSAPHandshake (354/354B 0-diff)
// -> AcceptSetupReply(setup-reply.bin) (1248/1248B p2/p3 + post-pass blocks).
func TestPureSAPHandshakeBaseEndToEnd(t *testing.T) {
	certBundle := readFixture(t, "setup-cert.bin")
	wantReq := readFixture(t, "setup-request.bin")
	setupReply := readFixture(t, "setup-reply.bin")
	if len(wantReq) != 354 {
		t.Fatalf("setup-request.bin length = %d, want 354", len(wantReq))
	}
	if len(setupReply) != Step2ReplyTotalLen {
		t.Fatalf("setup-reply.bin length = %d, want %d", len(setupReply), Step2ReplyTotalLen)
	}

	// Base vector parameters (see step1Full354Vectors / step2Stack48SessionVectors).
	const (
		r1     = uint32(0x11111111)
		r2     = uint32(0x22222222)
		r3     = uint32(0x33333333)
		tvSec  = uint32(1700000000)
		tvUsec = uint32(0)
	)

	h, err := NewPureSAPHandshake(r1, r2, r3, tvSec, tvUsec)
	if err != nil {
		t.Fatalf("NewPureSAPHandshake: %v", err)
	}
	if h == nil {
		t.Fatal("NewPureSAPHandshake returned nil handshake")
	}

	// 1. Certificate chain verification.
	if err := h.VerifySetupCert(certBundle); err != nil {
		t.Fatalf("VerifySetupCert: %v", err)
	}

	// 2. 354/354B 0-diff setup-request parity.
	if !bytes.Equal(h.Req354[:], wantReq) {
		diff := 0
		for i := range wantReq {
			if h.Req354[i] != wantReq[i] {
				diff++
			}
		}
		t.Fatalf("Req354 0-diff failed: %d / 354 bytes differ", diff)
	}
	if h.Req354 != [354]byte(wantReq) {
		t.Fatalf("Req354 array mismatch")
	}

	// raw16 and postKey golden checks.
	const baseRaw16Hex = "04ac018be1bf30dafe678b23a1cbc3fc"
	if got := hex.EncodeToString(h.Raw16[:]); got != baseRaw16Hex {
		t.Fatalf("Raw16 = %s, want %s", got, baseRaw16Hex)
	}
	if wantPostKey := DeriveStep2PostKey(r1, r2, r3, tvSec, tvUsec); h.PostKey != wantPostKey {
		t.Fatalf("PostKey = %08x, want %08x", h.PostKey, wantPostKey)
	}
	if h.PostKey != step2PostKey {
		t.Fatalf("PostKey = %08x, want base postKey %08x", h.PostKey, step2PostKey)
	}

	// 3. Accept the 1428B step2 reply: 1248/1248B p2/p3 parity.
	if err := h.AcceptSetupReply(setupReply); err != nil {
		t.Fatalf("AcceptSetupReply: %v", err)
	}
	if len(h.P2) != Step2PayloadLen {
		t.Fatalf("len(P2) = %d, want %d", len(h.P2), Step2PayloadLen)
	}
	if len(h.P3) != Step2PayloadLen {
		t.Fatalf("len(P3) = %d, want %d", len(h.P3), Step2PayloadLen)
	}

	// base postKey is the static Step2Pass3 key, so P3 must equal Step2Pass3(P2).
	wantP3, err := Step2Pass3(h.P2)
	if err != nil {
		t.Fatalf("Step2Pass3(P2): %v", err)
	}
	if !bytes.Equal(h.P3, wantP3) {
		t.Fatalf("P3 != Step2Pass3(P2)")
	}

	// Known base p3 SHA-256 from step2Stack48SessionVectors.
	const baseP3SHA = "919b505d7a80f92c29566a89470eb14bdc0c860d558e0fa52c231aa0854103a1"
	if got := pureHandshakeSHA(h.P3); got != baseP3SHA {
		t.Fatalf("P3 sha256 = %s, want %s", got, baseP3SHA)
	}

	// Blob4 must be the trailing 159B of the reply, byte-identical.
	wantBlob4 := setupReply[Step2ReplyTotalLen-Step2ReplyTrailerLen:]
	if !bytes.Equal(h.Blob4[:], wantBlob4) {
		t.Fatalf("Blob4 mismatch: got %x want %x", h.Blob4[:], wantBlob4)
	}

	// Post-pass session state must be present and 0-diff against golden hashes.
	if h.PostPass == nil {
		t.Fatal("PostPass is nil after AcceptSetupReply")
	}
	postCases := []struct {
		name string
		got  []byte
		want string
	}{
		{"BF0", h.PostPass.BF0[:], step2PostExpectBF0SHA},
		{"E30", h.PostPass.E30[:], step2PostExpectE30SHA},
		{"A80", h.PostPass.A80[:], step2PostExpectA80SHA},
		{"AB0Pre", h.PostPass.AB0Pre[:], step2PostExpectAB0PreSHA},
		{"AB0Late", h.PostPass.AB0Late[:], step2PostExpectAB0LateSHA},
		{"AC0", h.PostPass.AC0[:], step2PostExpectAC0SHA},
		{"Dec1248", h.PostPass.Dec1248[:], step2PostExpectDec1248SHA},
	}
	for _, c := range postCases {
		if got := pureHandshakeSHA(c.got); got != c.want {
			t.Errorf("PostPass.%s sha256 = %s, want %s", c.name, got, c.want)
		}
	}

	// Cross-check against the independent one-shot post-pass entrypoint.
	refPost, err := UnpackSetupReplyPostPass(setupReply, h.PostKey)
	if err != nil {
		t.Fatalf("UnpackSetupReplyPostPass: %v", err)
	}
	if h.PostPass.BF0 != refPost.BF0 || h.PostPass.E30 != refPost.E30 ||
		h.PostPass.A80 != refPost.A80 || h.PostPass.AB0Pre != refPost.AB0Pre ||
		h.PostPass.AB0Late != refPost.AB0Late || h.PostPass.AC0 != refPost.AC0 ||
		h.PostPass.Dec1248 != refPost.Dec1248 {
		t.Fatalf("PostPass != UnpackSetupReplyPostPass reference")
	}

	t.Logf("base handshake verified: req354=354/354B p2=1248/1248B p3=1248/1248B postPass=0-diff")
}

// TestPureSAPHandshakeMultipleSessions verifies the wrapper across the four
// known session vectors (step1 -> step2 dynamic unpack -> post-pass).
func TestPureSAPHandshakeMultipleSessions(t *testing.T) {
	cases := step2DynSessionCases(t)
	if len(cases) != len(step2Stack48SessionVectors) {
		t.Fatalf("case count = %d, want %d", len(cases), len(step2Stack48SessionVectors))
	}
	for i, vec := range step2Stack48SessionVectors {
		tc := cases[i]
		t.Run(vec.name, func(t *testing.T) {
			h, err := NewPureSAPHandshake(vec.r1, vec.r2, vec.r3, vec.tvSec, vec.tvUsec)
			if err != nil {
				t.Fatalf("NewPureSAPHandshake: %v", err)
			}
			wantRaw16 := mustHex16(t, vec.raw16Hex)
			if h.Raw16 != wantRaw16 {
				t.Fatalf("Raw16 = %x, want %x", h.Raw16, wantRaw16)
			}

			payload, err := Step2Pass1(tc.inputs)
			if err != nil {
				t.Fatalf("Step2Pass1: %v", err)
			}
			nonce16 := mustHex16(t, vec.nonceHex)
			reply := buildStep2ReplyFixture(nonce16, payload)

			if err := h.AcceptSetupReply(reply); err != nil {
				t.Fatalf("AcceptSetupReply: %v", err)
			}
			if !bytes.Equal(h.P2, tc.want) {
				t.Fatalf("P2 mismatch: %d differing bytes", step2DynByteDiff(h.P2, tc.want))
			}
			wantP3, err := step2Pass3WithPostKey(tc.want, h.PostKey)
			if err != nil {
				t.Fatalf("step2Pass3WithPostKey: %v", err)
			}
			if !bytes.Equal(h.P3, wantP3) {
				t.Fatalf("P3 mismatch")
			}
			if got := pureHandshakeSHA(h.P3); got != vec.wantP3SHA256 {
				t.Fatalf("P3 sha256 = %s, want %s", got, vec.wantP3SHA256)
			}
			if h.PostPass == nil {
				t.Fatal("PostPass is nil")
			}
		})
	}
}

// TestPureSAPHandshakeRandomConcurrent exercises crypto/rand seeding under
// concurrency and asserts basic structural invariants on each fresh session.
func TestPureSAPHandshakeRandomConcurrent(t *testing.T) {
	const (
		workers = 4
		iters   = 3
	)
	type session struct {
		req [354]byte
		raw [16]byte
		pk  uint32
	}
	results := make(chan session, workers*iters)
	var wg sync.WaitGroup
	errs := make(chan error, workers*iters)
	for g := 0; g < workers; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < iters; i++ {
				h, err := NewPureSAPHandshakeRandom()
				if err != nil {
					errs <- fmt.Errorf("worker %d iter %d: NewPureSAPHandshakeRandom: %w", id, i, err)
					return
				}
				if h == nil {
					errs <- fmt.Errorf("worker %d iter %d: nil handshake", id, i)
					return
				}
				if _, err := ParseStep1Request(h.Req354[:]); err != nil {
					errs <- fmt.Errorf("worker %d iter %d: ParseStep1Request: %w", id, i, err)
					return
				}
				if h.Req354[0] != 0x01 || h.Req354[1] != 0x08 {
					errs <- fmt.Errorf("worker %d iter %d: bad step1 header %x", id, i, h.Req354[:2])
					return
				}
				if !bytes.Equal(h.Req354[2:10], step1BundledCertSerial[:]) {
					errs <- fmt.Errorf("worker %d iter %d: bad cert serial binding", id, i)
					return
				}
				if !bytes.Equal(h.Req354[282:286], []byte{0x00, 0x00, 0x00, 0x30}) {
					errs <- fmt.Errorf("worker %d iter %d: bad field48 length prefix", id, i)
					return
				}
				if h.Raw16 == ([16]byte{}) {
					errs <- fmt.Errorf("worker %d iter %d: zero Raw16", id, i)
					return
				}
				if h.P2 != nil || h.P3 != nil || h.PostPass != nil {
					errs <- fmt.Errorf("worker %d iter %d: reply fields not nil before accept", id, i)
					return
				}
				results <- session{req: h.Req354, raw: h.Raw16, pk: h.PostKey}
			}
		}(g)
	}
	wg.Wait()
	close(errs)
	close(results)
	for err := range errs {
		t.Fatal(err)
	}

	seenReq := make(map[[354]byte]bool)
	seenRaw := make(map[[16]byte]bool)
	seenPK := make(map[uint32]bool)
	total := 0
	for s := range results {
		total++
		seenReq[s.req] = true
		seenRaw[s.raw] = true
		seenPK[s.pk] = true
	}
	if total != workers*iters {
		t.Fatalf("got %d random sessions, want %d", total, workers*iters)
	}
	// Random seeds should not collide in any observable output.
	if len(seenReq) != total {
		t.Errorf("req354 collisions: got %d unique of %d", len(seenReq), total)
	}
	if len(seenRaw) != total {
		t.Errorf("raw16 collisions: got %d unique of %d", len(seenRaw), total)
	}
	if len(seenPK) != total {
		t.Errorf("postKey collisions: got %d unique of %d", len(seenPK), total)
	}
}

// TestPureSAPHandshakeRejectsMalformed verifies malformed certificate bundles
// and step2 replies are rejected and leave handshake state untouched.
func TestPureSAPHandshakeRejectsMalformed(t *testing.T) {
	certBundle := readFixture(t, "setup-cert.bin")
	setupReply := readFixture(t, "setup-reply.bin")

	h, err := NewPureSAPHandshake(0x11111111, 0x22222222, 0x33333333, 1700000000, 0)
	if err != nil {
		t.Fatalf("NewPureSAPHandshake: %v", err)
	}

	// --- Malformed certificate bundles ---
	badCerts := []struct {
		name string
		data []byte
	}{
		{"nil", nil},
		{"empty", []byte{}},
		{"too_short", []byte{0x01, 0x02, 0x00, 0x00}},
		{"bad_header", append([]byte{0x01, 0x02, 0x00, 0x01}, certBundle[4:]...)},
		{"truncated", certBundle[:len(certBundle)-1]},
		{"trailing", append(append([]byte(nil), certBundle...), 0x00)},
		{"flipped_sig", func() []byte {
			b := append([]byte(nil), certBundle...)
			b[len(b)-1] ^= 0x01
			return b
		}()},
	}
	for _, c := range badCerts {
		if err := h.VerifySetupCert(c.data); err == nil {
			t.Errorf("VerifySetupCert(%s): got nil error, want error", c.name)
		}
	}

	// --- Malformed step2 replies ---
	badReplies := []struct {
		name string
		data []byte
	}{
		{"nil", nil},
		{"empty", []byte{}},
		{"short20", make([]byte, 20)},
		{"header_only", make([]byte, 21+Step2PayloadLen)},
		{"short_by_1", make([]byte, Step2ReplyTotalLen-1)},
		{"long_by_1", make([]byte, Step2ReplyTotalLen+1)},
		{"bad_magic", func() []byte {
			b := append([]byte(nil), setupReply...)
			b[0] = 0x03
			return b
		}()},
		{"bad_payload_len", func() []byte {
			b := append([]byte(nil), setupReply...)
			binary.BigEndian.PutUint32(b[17:21], Step2PayloadLen-16)
			return b
		}()},
		{"bad_trailer_magic", func() []byte {
			b := append([]byte(nil), setupReply...)
			b[21+Step2PayloadLen] = 0x00
			return b
		}()},
	}
	for _, c := range badReplies {
		if err := h.AcceptSetupReply(c.data); err == nil {
			t.Errorf("AcceptSetupReply(%s): got nil error, want error", c.name)
		}
		if h.P2 != nil || h.P3 != nil || h.PostPass != nil {
			t.Errorf("AcceptSetupReply(%s): malformed reply mutated handshake state", c.name)
		}
	}

	// Error messages should be descriptive and prefixed with "sap:".
	err = h.AcceptSetupReply(make([]byte, 3))
	if err == nil || !strings.HasPrefix(err.Error(), "sap:") {
		t.Errorf("AcceptSetupReply short error = %v, want sap:-prefixed error", err)
	}

	// Nil receiver must be rejected, not panic.
	var nilH *PureSAPHandshake
	if err := nilH.AcceptSetupReply(setupReply); err == nil {
		t.Error("nil receiver AcceptSetupReply: got nil error, want error")
	}

	// Valid reply still works after all rejected attempts.
	if err := h.AcceptSetupReply(setupReply); err != nil {
		t.Fatalf("AcceptSetupReply(valid after rejects): %v", err)
	}
	if len(h.P2) != Step2PayloadLen || len(h.P3) != Step2PayloadLen || h.PostPass == nil {
		t.Fatal("valid AcceptSetupReply did not populate state")
	}
}
