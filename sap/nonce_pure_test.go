package sap

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"sync"
	"testing"
)

// TestSAPNoncePure is the Go port of tools/sap_blob23_nonce_pure.py --selftest.
// It verifies, in order:
//  1. The three static tables (length + SHA-256).
//  2. The standard MT19937 reference vector init_genrand(5489) + one twist.
//  3. The exact baseline session state after 440 twists (first 4 words and
//     full-state SHA-256).
//  4. Four consecutive baseline NextNonce calls byte-for-byte (nonce, post
//     state, group/write counts, rejections).
//  5. The single baseline rejection on call 4.
func TestSAPNoncePure(t *testing.T) {
	t.Run("Tables", func(t *testing.T) {
		if err := VerifyStaticTables(); err != nil {
			t.Fatalf("VerifyStaticTables: %v", err)
		}
		st := LoadStaticTables()
		if len(st.T1) != 256 || len(st.T2) != 256 || len(st.T3) != 256 {
			t.Fatalf("unexpected table lengths")
		}
		if st.SHA256 != tableSHA256Hex {
			t.Fatalf("SHA mismatch")
		}
		if st.Sources != tableSources {
			t.Fatalf("sources mismatch")
		}
	})

	t.Run("MT19937ReferenceVector", func(t *testing.T) {
		reference := [5]uint32{
			3499211612, 581869302, 3890346734, 3586334585, 545404204,
		}
		mt := nonceTwist(nonceInitGenrand(5489))
		for i, want := range reference {
			if got := nonceTemper(mt[i]); got != want {
				t.Fatalf("nonceTemper(mt[%d]) = %d, want %d", i, got, want)
			}
		}
	})

	t.Run("BaselineInitialState", func(t *testing.T) {
		state := initialSessionState(DefaultR1, DefaultR2, DefaultR3, DefaultTime, SessionTwists)

		var first4 [16]byte
		for i := 0; i < 4; i++ {
			binary.LittleEndian.PutUint32(first4[i*4:(i+1)*4], state[i])
		}
		gotHex := hex.EncodeToString(first4[:])
		wantHex := "209d53685e472a3a7a6da814d484ac63"
		if gotHex != wantHex {
			t.Fatalf("first4 = %s, want %s", gotHex, wantHex)
		}

		buf := make([]byte, mtN*4)
		for i, w := range state {
			binary.LittleEndian.PutUint32(buf[i*4:(i+1)*4], w)
		}
		sum := sha256.Sum256(buf)
		gotSHA := hex.EncodeToString(sum[:])
		wantSHA := "c18d54cec479e41cc04ad547fc51880b776b3d3835b7c9031e9918b54721135a"
		if gotSHA != wantSHA {
			t.Fatalf("state SHA-256 = %s, want %s", gotSHA, wantSHA)
		}
	})

	t.Run("FourBaselineNonces", func(t *testing.T) {
		// (k_start, nonce hex, first 4 words of next state LE, groups, writes,
		//  rejections) — verbatim from the Python _BASELINE_CALLS table.
		type expected struct {
			kStart    int
			nonceHex  string
			next4Hex  string
			groups    int
			writes    int
			rejection []NonceRejection
		}
		baseline := []expected{
			{
				kStart: 440, nonceHex: "a211de44319e1598b31479bd89e9a48e",
				next4Hex: "9f531342a255344ed7ea2e2339df9493", groups: 4, writes: 16,
			},
			{
				kStart: 444, nonceHex: "9dd0ee36bf92276f62be7c52471cad3f",
				next4Hex: "39a15d08cc178f07e1d968c36ec4fdd8", groups: 4, writes: 16,
			},
			{
				kStart: 448, nonceHex: "678792681220bba1a5f14198dc56e3aa",
				next4Hex: "268860a0506890ffcd2a7c420ba4a9e9", groups: 4, writes: 16,
			},
			{
				kStart: 452, nonceHex: "63bc429cbc506cb84b52a53f91305b18",
				next4Hex: "8a6ed4a6f01ae2adc8315a9ed6db9990", groups: 5, writes: 17,
				rejection: []NonceRejection{{Group: 3, Index: 454, Shift: 0, Address: 0x7FED97}},
			},
		}

		g := NewSAPNonceGenerator(SessionParams{})
		for i, exp := range baseline {
			run := g.NextNonceDetailed()
			gotNonce := hex.EncodeToString(run.Nonce[:])
			if gotNonce != exp.nonceHex {
				t.Fatalf("call %d: nonce = %s, want %s", i+1, gotNonce, exp.nonceHex)
			}
			if run.KStart != exp.kStart {
				t.Fatalf("call %d: k_start = %d, want %d", i+1, run.KStart, exp.kStart)
			}
			if run.KEnd != exp.kStart+exp.groups {
				t.Fatalf("call %d: k_end = %d, want %d", i+1, run.KEnd, exp.kStart+exp.groups)
			}
			if run.Groups != exp.groups || run.Writes != exp.writes {
				t.Fatalf("call %d: groups/writes = %d/%d, want %d/%d",
					i+1, run.Groups, run.Writes, exp.groups, exp.writes)
			}
			var next4 [16]byte
			for j := 0; j < 4; j++ {
				binary.LittleEndian.PutUint32(next4[j*4:(j+1)*4], run.NextState[j])
			}
			gotNext4 := hex.EncodeToString(next4[:])
			if gotNext4 != exp.next4Hex {
				t.Fatalf("call %d: next4 = %s, want %s", i+1, gotNext4, exp.next4Hex)
			}
			// Rejections
			if len(run.Rejections) != len(exp.rejection) {
				t.Fatalf("call %d: rejections len = %d, want %d",
					i+1, len(run.Rejections), len(exp.rejection))
			}
			for j, r := range exp.rejection {
				if run.Rejections[j] != r {
					t.Fatalf("call %d: rejection %d = %+v, want %+v",
						i+1, j, run.Rejections[j], r)
				}
			}
		}
	})

	t.Run("Call4RejectionIsUnique", func(t *testing.T) {
		g := NewSAPNonceGenerator(SessionParams{})
		var lastRun NonceResult
		for i := 0; i < 4; i++ {
			lastRun = g.NextNonceDetailed()
		}
		if got := hex.EncodeToString(lastRun.Nonce[:]); got != "63bc429cbc506cb84b52a53f91305b18" {
			t.Fatalf("call 4 nonce = %s", got)
		}
		want := NonceRejection{Group: 3, Index: 454, Shift: 0, Address: 0x7FED97}
		if len(lastRun.Rejections) != 1 || lastRun.Rejections[0] != want {
			t.Fatalf("call 4 rejections = %+v, want [%+v]", lastRun.Rejections, want)
		}
	})
}

// TestSAPNoncePure_InstanceIsolation verifies that two independently
// constructed generators start from identical state and evolve independently
// — advancing one does not perturb the other.
func TestSAPNoncePure_InstanceIsolation(t *testing.T) {
	a := NewSAPNonceGenerator(SessionParams{})
	b := NewSAPNonceGenerator(SessionParams{})

	a1 := a.NextNonce()
	a2 := a.NextNonce()

	b1 := b.NextNonce()
	if a1 != b1 {
		t.Fatalf("first nonces differ across instances: %x vs %x", a1, b1)
	}
	b2 := b.NextNonce()
	if a2 != b2 {
		t.Fatalf("second nonces differ across instances: %x vs %x", a2, b2)
	}
	// 'a' has been advanced twice; a third call must not affect 'b'.
	_ = a.NextNonce()
	b3 := b.NextNonce()
	c := NewSAPNonceGenerator(SessionParams{})
	c.NextNonce()
	c.NextNonce()
	c3 := c.NextNonce()
	if b3 != c3 {
		t.Fatalf("third nonces diverge: %x vs %x", b3, c3)
	}
}

// TestSAPNoncePure_ConcurrentSafety runs many goroutines against a single
// generator and verifies (a) no race and (b) the produced set matches the
// serial baseline sequence exactly (order-independent).
func TestSAPNoncePure_ConcurrentSafety(t *testing.T) {
	const total = 32

	// Reference serial sequence.
	ref := make([][NonceSize]byte, total)
	refGen := NewSAPNonceGenerator(SessionParams{})
	for i := 0; i < total; i++ {
		ref[i] = refGen.NextNonce()
	}

	// Concurrent run on a single generator.
	got := make([][NonceSize]byte, total)
	seen := make([]bool, total)
	var mu sync.Mutex
	var wg sync.WaitGroup
	shared := NewSAPNonceGenerator(SessionParams{})
	wg.Add(total)
	for i := 0; i < total; i++ {
		go func(slot int) {
			defer wg.Done()
			n := shared.NextNonce()
			mu.Lock()
			got[slot] = n
			seen[slot] = true
			mu.Unlock()
		}(i)
	}
	wg.Wait()
	for i := range seen {
		if !seen[i] {
			t.Fatalf("slot %d not written", i)
		}
	}

	// Every reference nonce must appear exactly once in the concurrent run.
	counts := make(map[[NonceSize]byte]int, total)
	for _, n := range got {
		counts[n]++
	}
	if len(counts) != total {
		t.Fatalf("expected %d distinct nonces, got %d", total, len(counts))
	}
	for _, n := range ref {
		if counts[n] != 1 {
			t.Fatalf("reference nonce %x seen %d times", n, counts[n])
		}
	}
}

// TestSAPNoncePure_ConcurrentInstances is a second concurrency smoke test:
// many independent generators running in parallel must all produce the
// canonical baseline sequence.
func TestSAPNoncePure_ConcurrentInstances(t *testing.T) {
	const workers = 8
	const perWorker = 4

	var wg sync.WaitGroup
	errs := make(chan error, workers)
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			g := NewSAPNonceGenerator(SessionParams{})
			ref := NewSAPNonceGenerator(SessionParams{})
			for i := 0; i < perWorker; i++ {
				if g.NextNonce() != ref.NextNonce() {
					errs <- errMismatch
					return
				}
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
}

var errMismatch = &mismatchError{}

type mismatchError struct{}

func (*mismatchError) Error() string { return "nonce mismatch across instances" }

// TestSAPNoncePure_NonceSessionHelper verifies the NonceSession convenience
// wrapper against the canonical four-call baseline.
func TestSAPNoncePure_NonceSessionHelper(t *testing.T) {
	runs, err := NonceSession(4, SessionParams{})
	if err != nil {
		t.Fatalf("NonceSession: %v", err)
	}
	if len(runs) != 4 {
		t.Fatalf("got %d runs, want 4", len(runs))
	}
	wantHex := []string{
		"a211de44319e1598b31479bd89e9a48e",
		"9dd0ee36bf92276f62be7c52471cad3f",
		"678792681220bba1a5f14198dc56e3aa",
		"63bc429cbc506cb84b52a53f91305b18",
	}
	for i, r := range runs {
		if got := hex.EncodeToString(r.Nonce[:]); got != wantHex[i] {
			t.Fatalf("run %d nonce = %s, want %s", i, got, wantHex[i])
		}
	}
}
