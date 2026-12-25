package sap

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sync"
	"testing"
)

type fullDynCallOracle struct {
	msg        string
	wantNonce  string
	wantTag16  string
	wantSigLen int
	wantSigSHA string
}

type fullDynSessionOracle struct {
	name      string
	caseIdx   int
	wantE30   string
	blob4Hex  string
	calls     [3]fullDynCallOracle
}

var fullDynSessionOracles = []fullDynSessionOracle{
	{
		name:     "base",
		caseIdx:  0,
		wantE30:  "4f2a812339a3b106daf315d46860b3f8de89fc77b1f859fc5bdf562d06ab7366",
		blob4Hex: "0110263d851991d6fba4cdea68f11c5fb4f80942f1000000860206f3086466ede57655c5cf10ed42a7be776b281ac8ec59eb1a5059cf3720934abadbdf5025950aaaa203931fcef0ec01353be2649f439eb79b30274f15acb758a3a0d9d1a66e218f286402731e28913554e3786ee44422ba56e4326be5d0ac4ad492f27f7fb364bab4778d55cdf530833bd04ff9827f0d06bf80a1059526d63c89e2fdee3a",
		calls: [3]fullDynCallOracle{
			{"warmup", "a211de44319e1598b31479bd89e9a48e", "d03d46c643650c7f4afb34b724eb4c04", 501, "8b2d4e8338a2697c27c16491c13445757122d5a96b27460cb50d1f8435334a75"},
			{"hello", "9dd0ee36bf92276f62be7c52471cad3f", "13f14369315c30ce5f4ac1cb7f560463", 501, "ae7becbb92ce50439057a7b2269db3caae6ba240afe39ef8643614683ca3e238"},
			{"hello", "678792681220bba1a5f14198dc56e3aa", "bfcc32aa07b8c45b04394a31141dc3e4", 501, "c7edb9258ae789ec4e902b5e0b5033d1fe6e1a2d06da7b35cbfb97fc82e90690"},
		},
	},
	{
		name:     "live1",
		caseIdx:  2,
		wantE30:  "dcb3aba0cb422750b5bddd68532b78bb45011db6c135cea287a0a87517390dd7",
		blob4Hex: "0184a817bbc9d3f4c7c74a080c3e5fa8145ab762eb00000086000729a2ad2cbdb06ac44a8028a4d8083e1f6b29defa2a5a78c627673861654d8b32b131a2f8c9599df4a66debcff494fe9d8445e6846d5ea5658daadc0f4f084dc717982933f2d89e8f9f71263199321eae65cb3438e4dc4160918fac0078c4e58960650846f4996850aaf3b8532027099c674fa57c35ef863b72604c54221e426152c10f00",
		calls: [3]fullDynCallOracle{
			{"warmup", "8aaff817a882a25bd14050bf76a96dfb", "6f54587b5170fc5abb06dedfe3c31dcb", 501, "4ccc4c7c247e4f5ee630b43d0c6c7962c5f3960c150e82003b8eb59f29b544fa"},
			{"hello", "7a602fd7116574d96116aaf58798460e", "b704af8229530a45688f227d87f06d34", 501, "4376079129a8c2a2ec103801cb6678f08e7c19c9ab96bb23857eaab47c4b6dd2"},
			{"hello", "af64b7d9f76720a658cec7aac5cefb95", "5246167b3b347a019eaa8ef53ad17c17", 501, "4ef21bc78da9ec8c44e5a28f40a061d09cded3c56a30da4afb35284cf73341b4"},
		},
	},
	{
		name:     "live2",
		caseIdx:  3,
		wantE30:  "8787caa366fa39342204640d0561ac4e33e2dccb3625cbad68d0ed9716566dc6",
		blob4Hex: "01b4d9b8f139de34f39e699af3d6539af0b3c78820000000860003024e4d8ec4d04764660e4b51ce2a5a0b6b29defabc47611aeb8acce413fb59b10869a1fd110b48d39e45af3500dd92f4cb8ecc0aa87986a6a5db172ab0f82d6ef589d73318a6b9bd89b60c9270c4f1b6124f26be24506e78fdb1eca20640858870abee2663b4be8ff9723d09b6b10b5cfa6ca85afeeaf91b8c4f3f624a5ea5d90169f703",
		calls: [3]fullDynCallOracle{
			{"warmup", "02c7330c221b2856d8a393e86faaad48", "7a4263736cfdd3a0dc2e635a5a2c8662", 501, "fcb716e4f506888203391422d7875948d171eebeeae8ece44b283dccbd26cd26"},
			{"hello", "1c659fb81c51c3839f313faba0cbd202", "9855791ad257110056c56d40187d15de", 501, "4a806a87efba532d91cc6e00570ed5091b7070e75eac2345d082e5b3d61a3dbf"},
			{"hello", "84efe92fc85c4ab572dd2120e6b02bee", "b838ac0128e01a0d12af931c46580f5a", 501, "2692a98ee48ac2e139fdfb813e08ae23f08621143514e377c1054831289af712"},
		},
	},
}

func fullDynBuildSetupReply(t *testing.T, oracle fullDynSessionOracle) (step2Stack48SessionVector, []byte) {
	t.Helper()
	cases := step2DynSessionCases(t)
	vec := step2Stack48SessionVectors[oracle.caseIdx]
	tc := cases[oracle.caseIdx]
	if tc.name != oracle.name || vec.name != oracle.name {
		t.Fatalf("case[%d] name mismatch: tc=%q vec=%q oracle=%q", oracle.caseIdx, tc.name, vec.name, oracle.name)
	}
	payload, err := Step2Pass1(tc.inputs)
	if err != nil {
		t.Fatalf("Step2Pass1(%s): %v", oracle.name, err)
	}
	replyNonce := mustHex16(t, vec.nonceHex)
	reply := buildStep2ReplyFixture(replyNonce, payload)
	blob4 := ssaMustHex(t, oracle.blob4Hex)
	if len(blob4) != Step2ReplyTrailerLen {
		t.Fatalf("%s blob4 len = %d, want %d", oracle.name, len(blob4), Step2ReplyTrailerLen)
	}
	copy(reply[Step2ReplyTotalLen-Step2ReplyTrailerLen:], blob4)
	return vec, reply
}

func fullDynSHA256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func TestSAPSignFullDynPureThreeSessionsNineCalls(t *testing.T) {
	totalCalls := 0
	for _, oracle := range fullDynSessionOracles {
		oracle := oracle
		t.Run(oracle.name, func(t *testing.T) {
			vec, reply := fullDynBuildSetupReply(t, oracle)
			sess, err := NewPureSAPSession(vec.r1, vec.r2, vec.r3, vec.tvSec, vec.tvUsec, reply)
			if err != nil {
				t.Fatalf("NewPureSAPSession(%s): %v", oracle.name, err)
			}
			if gotE30 := fullDynSHA256Hex(sess.Handshake.PostPass.E30[:]); gotE30 != oracle.wantE30 {
				t.Fatalf("%s E30 sha256 = %s, want %s", oracle.name, gotE30, oracle.wantE30)
			}

			for cid, call := range oracle.calls {
				frame, err := sess.SignMessagePure([]byte(call.msg))
				if err != nil {
					t.Fatalf("%s call%d SignMessagePure(%q): %v", oracle.name, cid, call.msg, err)
				}
				if len(frame) != call.wantSigLen {
					t.Fatalf("%s call%d frame len = %d, want %d", oracle.name, cid, len(frame), call.wantSigLen)
				}
				gotNonce := hex.EncodeToString(frame[1:17])
				if gotNonce != call.wantNonce {
					t.Fatalf("%s call%d nonce = %s, want %s", oracle.name, cid, gotNonce, call.wantNonce)
				}
				gotTag := hex.EncodeToString(frame[17:33])
				if gotTag != call.wantTag16 {
					t.Fatalf("%s call%d tag16 = %s, want %s", oracle.name, cid, gotTag, call.wantTag16)
				}
				gotSHA := fullDynSHA256Hex(frame)
				if gotSHA != call.wantSigSHA {
					t.Fatalf("%s call%d frame sha256 = %s, want %s", oracle.name, cid, gotSHA, call.wantSigSHA)
				}
				if _, err := ParseSignEnvelope(frame); err != nil {
					t.Fatalf("%s call%d ParseSignEnvelope: %v", oracle.name, cid, err)
				}
				totalCalls++
				t.Logf("[PASS] %-5s call%d msg=%-6s tag16=%s frame=%dB sha=%s (501/501B 0-diff)",
					oracle.name, cid, call.msg, gotTag, len(frame), gotSHA[:16])
			}
		})
	}
	if totalCalls != 9 {
		t.Fatalf("verified %d calls, want 9", totalCalls)
	}

	// Also verify base session directly from the real setup-reply.bin fixture.
	t.Run("base_real_fixture", func(t *testing.T) {
		setupReply := readFixture(t, "setup-reply.bin")
		vec := step2Stack48SessionVectors[0]
		sess, err := NewPureSAPSession(vec.r1, vec.r2, vec.r3, vec.tvSec, vec.tvUsec, setupReply)
		if err != nil {
			t.Fatalf("NewPureSAPSession(setup-reply.bin): %v", err)
		}
		for cid, call := range fullDynSessionOracles[0].calls {
			frame, err := sess.SignMessagePure([]byte(call.msg))
			if err != nil {
				t.Fatalf("fixture call%d: %v", cid, err)
			}
			if gotSHA := fullDynSHA256Hex(frame); gotSHA != call.wantSigSHA {
				t.Fatalf("fixture call%d sha256 = %s, want %s", cid, gotSHA, call.wantSigSHA)
			}
		}
	})
}

func TestSAPSignFullDynPureVarLenElevenVectors(t *testing.T) {
	vec, reply := fullDynBuildSetupReply(t, fullDynSessionOracles[0])
	sess, err := NewPureSAPSession(vec.r1, vec.r2, vec.r3, vec.tvSec, vec.tvUsec, reply)
	if err != nil {
		t.Fatalf("NewPureSAPSession(base): %v", err)
	}
	fixedNonce := mustHex16(t, "9dd0ee36bf92276f62be7c52471cad3f")

	cases := ssaGoldenCases(t)
	if len(cases) != 11 {
		t.Fatalf("got %d golden cases, want 11", len(cases))
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			want := ssaMustHex(t, tc.want)
			got, err := ComputeSAPSignTag16Dyn(tc.msg, fixedNonce, sess.body, sess.Tables)
			if err != nil {
				t.Fatalf("ComputeSAPSignTag16Dyn(%s): %v", tc.name, err)
			}
			if !bytes.Equal(got[:], want) {
				t.Fatalf("%s (len=%d): got=%x want=%x", tc.name, len(tc.msg), got, want)
			}
		})
	}
}

func TestSAPSignFullDynPureNegativeAvalanche(t *testing.T) {
	vec0, reply0 := fullDynBuildSetupReply(t, fullDynSessionOracles[0])
	sess0, err := NewPureSAPSession(vec0.r1, vec0.r2, vec0.r3, vec0.tvSec, vec0.tvUsec, reply0)
	if err != nil {
		t.Fatalf("NewPureSAPSession(base): %v", err)
	}
	vec1, reply1 := fullDynBuildSetupReply(t, fullDynSessionOracles[1])
	sess1, err := NewPureSAPSession(vec1.r1, vec1.r2, vec1.r3, vec1.tvSec, vec1.tvUsec, reply1)
	if err != nil {
		t.Fatalf("NewPureSAPSession(live1): %v", err)
	}

	fixedNonce := mustHex16(t, "9dd0ee36bf92276f62be7c52471cad3f")
	refTag, err := ComputeSAPSignTag16Dyn([]byte("hello"), fixedNonce, sess0.body, sess0.Tables)
	if err != nil {
		t.Fatalf("ref tag: %v", err)
	}

	// 1. Single-bit flip in nonce
	badNonce := fixedNonce
	badNonce[0] ^= 1
	tagBadNonce, err := ComputeSAPSignTag16Dyn([]byte("hello"), badNonce, sess0.body, sess0.Tables)
	if err != nil {
		t.Fatalf("bad nonce tag: %v", err)
	}
	if tagBadNonce == refTag {
		t.Fatal("expected nonce^1 to change tag16")
	}

	// 2. Single-byte change in message
	tagBadMsg, err := ComputeSAPSignTag16Dyn([]byte("hellp"), fixedNonce, sess0.body, sess0.Tables)
	if err != nil {
		t.Fatalf("bad msg tag: %v", err)
	}
	if tagBadMsg == refTag {
		t.Fatal("expected message mutation to change tag16")
	}

	// 3. Different session tables (base vs live1) with identical msg/nonce/body
	tagDiffSess, err := ComputeSAPSignTag16Dyn([]byte("hello"), fixedNonce, sess0.body, sess1.Tables)
	if err != nil {
		t.Fatalf("diff session tag: %v", err)
	}
	if tagDiffSess == refTag {
		t.Fatal("expected different session E30 tables to change tag16")
	}

	countDiff := func(a, b [16]byte) int {
		d := 0
		for i := range a {
			if a[i] != b[i] {
				d++
			}
		}
		return d
	}
	t.Logf("[PASS] negative-control avalanche: nonce^1 diff=%d/16, msg diff=%d/16, sessionE30 diff=%d/16",
		countDiff(refTag, tagBadNonce), countDiff(refTag, tagBadMsg), countDiff(refTag, tagDiffSess))
}

func TestSAPSignFullDynPureConcurrent(t *testing.T) {
	vec, reply := fullDynBuildSetupReply(t, fullDynSessionOracles[0])
	sess, err := NewPureSAPSession(vec.r1, vec.r2, vec.r3, vec.tvSec, vec.tvUsec, reply)
	if err != nil {
		t.Fatalf("NewPureSAPSession(base): %v", err)
	}
	fixedNonce := mustHex16(t, "9dd0ee36bf92276f62be7c52471cad3f")
	cases := ssaGoldenCases(t)

	const workers = 4
	var wg sync.WaitGroup
	errCh := make(chan string, workers*(len(cases)+4))

	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(workerID int) {
			defer wg.Done()
			// Concurrent stateless tag16 checks against shared immutable SAPSessionTables
			for i := 0; i < len(cases); i++ {
				tc := cases[(i+workerID)%len(cases)]
				want := ssaMustHex(t, tc.want)
				got, err := ComputeSAPSignTag16Dyn(tc.msg, fixedNonce, sess.body, sess.Tables)
				if err != nil {
					errCh <- fmt.Sprintf("worker %d %s: %v", workerID, tc.name, err)
					return
				}
				if !bytes.Equal(got[:], want) {
					errCh <- fmt.Sprintf("worker %d %s: got=%x want=%x", workerID, tc.name, got, want)
					return
				}
			}
			// Concurrent stateful SignMessagePure on shared PureSAPSession
			for j := 0; j < 2; j++ {
				msg := []byte(fmt.Sprintf("concurrent-%d-%d", workerID, j))
				frame, err := sess.SignMessagePure(msg)
				if err != nil {
					errCh <- fmt.Sprintf("worker %d sign %d: %v", workerID, j, err)
					return
				}
				env, err := ParseSignEnvelope(frame)
				if err != nil {
					errCh <- fmt.Sprintf("worker %d parse %d: %v", workerID, j, err)
					return
				}
				// Recompute tag16 independently with the frame's emitted nonce and verify 16/16B match
				wantTag, err := ComputeSAPSignTag16Dyn(msg, env.Nonce, sess.body, sess.Tables)
				if err != nil {
					errCh <- fmt.Sprintf("worker %d verify %d: %v", workerID, j, err)
					return
				}
				if env.Tag != wantTag {
					errCh <- fmt.Sprintf("worker %d sign %d tag mismatch: %x != %x", workerID, j, env.Tag, wantTag)
					return
				}
			}
		}(w)
	}
	wg.Wait()
	close(errCh)
	for msg := range errCh {
		t.Error(msg)
	}
}
