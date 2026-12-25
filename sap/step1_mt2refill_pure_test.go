package sap

import (
	"bytes"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"sync"
	"testing"
)

type step1MT2RefillVector struct {
	name          string
	r1            uint32
	r2            uint32
	r3            uint32
	tvSec         uint32
	tvUsec        uint32
	wantTbl24SHA  string
	wantField256H string
}

var step1MT2RefillGoldenVectors = []step1MT2RefillVector{
	{
		name:         "base",
		r1:           286331153,
		r2:           572662306,
		r3:           858993459,
		tvSec:        1700000000,
		tvUsec:       0,
		wantTbl24SHA: "0064935556a11eb17f5cdde852ee7d8f51f43afb362ffc5d56287818cd9a4f25",
		wantField256H: "6c819204db0386ff6f7eeceb1b79a3fde8eb59eb2df7cf40cf0a15db65b49b313b0bcbb117e0a694b920f074b9d6ca5d4f51e4adced9b12d6af1dab9a61e3846" +
			"244ab9382ee8a557220021145e80efa17922f23b05df83ca2875440af6f18db6b59d57aba529a4d2748e8e243f1dc86f9f01673bc65d255c5a5eb336a0cb715e" +
			"e7a146774eaf1d2585c6be7bf5bd9e5745d64a1bf6d9a78613625e6dbe6f67051b49d65bcde2172bb9f6b8867adff1caef59de0811419a929888192149fadee3" +
			"eb13c191fcd74ee82e14b47b12e32d1fdbc4d19997d8bca8f633d308017e08ff1dbee5d2a44e28fdcec4125797afad19d8974cfe67475042b084a05c3e8c1e03",
	},
	{
		name:         "fresh1",
		r1:           195948557,
		r2:           3735928559,
		r3:           305419896,
		tvSec:        1712345678,
		tvUsec:       123456,
		wantTbl24SHA: "63c8a8df0fc0f2bfb5f92a9423d6fe05e163550f02b811a01e51b8fab721f235",
		wantField256H: "22ce077e284f170c638c4b7e41815d32a700a6f53c1669530a8127767115512b93c5f2252a68747aa8092a778448507b37a30cd195af06f6a196b334f3a206f9" +
			"780bb72793e869b0da1c4cc2bc2820a3faf09c373aeece5d9b3162c963944f5e9ebe86c6195e75fc23b050c0c02aded30784a752439d7080dc390cad884837cf" +
			"5ed0355207bfc60a0ffd5f06ca03679dfd99fb93e768a3cbb0536fabd2c90798472dd527bd261d245d14a5f1601b23b658917b9285e8735d513a3a7debc2c93b" +
			"db98490c45561642d99afd5a8045dc6422d5f2b035f11a52c4c60652d8d70840eb8f8436fcaf7931351c158981a01c4ee8523c8f226987943e9810ca2ddb977f",
	},
	{
		name:         "fresh2",
		r1:           2134776986,
		r2:           1294699105,
		r3:           3237998146,
		tvSec:        1600000123,
		tvUsec:       777,
		wantTbl24SHA: "6b262f8e8f5c108ba7e745242f404cd015bdec6f31e62084223a89c5ca5b25de",
		wantField256H: "6db7a9e1ff1ee560ecec1de840479c292af05143bb8f29f037f8c7b76b95cda18fbe78bfbb87424e98da534cabfa5b3e41fe122ed5f2219c42937ce86a9904a5" +
			"24ff2e73895035f26581beef625b74230331324453cf20c1ac4e3f0ca099a6cb39eb00a4ba0521e1b1b7f57f0ec66bd68387005c4be053d85d933dc1912f8dde" +
			"6c4d9b113971aeb39bcd26dca247742ea43b2cd6ece2ee373d5ac0067c7a20a64bd65c13b5c8bc853ddc34cb1b260f425f09d164559d6ef12a33050ed6b3b630" +
			"15e2f87c577624c4a3e553b1c8dac9cd4b9a27113677b9fdcd8af880c8efd540892bf06dd4194f015f6eb8033b025f2633c03f96cf40d42ae912c902043c2d87",
	},
	{
		name:         "unseen",
		r1:           3735928559,
		r2:           270544960,
		r3:           2712847316,
		tvSec:        1712345678,
		tvUsec:       918273,
		wantTbl24SHA: "64f69347452150ed50903cbd14694045a4a47c135d7f09901b017d66f8cca609",
		wantField256H: "2db155f536711534ea6338e347b9b0ee574fa3804578f81578d063c839a68c105c402d81e5ce77ba722ccedf9f4039723d01c00cad6747b177d2e3cec1b4a466" +
			"2b477d66574dd6777219109275454ebf64cf7bb030904ef02b20ccebf00368647e895190640a7585e5ba061e272022d4cfdb391c6ab7ecb8406971c8766dea82" +
			"f307ec44fa2b85fc51e58513c064f034ee7519cf05e2a7831eccf4476e7d3e9a22366a70e9f055c8f775978b377b7810b65a98156478e303071b12acfeba60f5" +
			"80fc59bad006bf4415f6cf6937900728d4a02f1df2d0268ffa6dc07d0cbb7cd75febe73486ed04235810f7677fa511b5710fe3b708594c8e90715b9eb53ae3d0",
	},
	{
		name:         "verify01",
		r1:           19088743,
		r2:           2309737967,
		r3:           4275878552,
		tvSec:        1800000001,
		tvUsec:       123456,
		wantTbl24SHA: "321a96a55a54b80ecf144384cf054cf5e56e3a0028b8740a5dedc85a666b6ed6",
		wantField256H: "209e88728a3302951e3b75deada3e5c5569d52c7f189d53f36efdd1e14858de9aa591a70205132e9220f8e9fd7120256608f2a0f7ca0f045f14b11a51de99f68" +
			"24974ff04ff9f5a363a7881fea2f9c5d130847b65014b64f82f7a1362868689e2949c257410f3c599eea39fe158e678dff923d206e5ef69a72146359ab403722" +
			"e212183d7f354d07b5adb9bc5edcf36885554082555436099eca5839003acb64c41a31a2a3c66432784946d1c2b409d285c55110b7086c32f207c91b3e388708" +
			"7fed184b25fd395c980fb839ffe991c0b2eb094f8174bd47365b3027c6fe69d211f300f27b6ef9d158883f3ec0172ebbf0649b75da4bdcf0baeb8d28224ed6d0",
	},
}

func sha256Tbl24(tbls [24][256]byte) string {
	h := sha256.New()
	for i := range tbls {
		h.Write(tbls[i][:])
	}
	return hex.EncodeToString(h.Sum(nil))
}

func TestStep1MT2RefillPureGoldenVectors(t *testing.T) {
	for _, tc := range step1MT2RefillGoldenVectors {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			tbls, err := DeriveStep1RefillTables(tc.r1, tc.r2, tc.r3, tc.tvSec, tc.tvUsec)
			if err != nil {
				t.Fatalf("DeriveStep1RefillTables failed: %v", err)
			}
			gotSHA := sha256Tbl24(tbls)
			if gotSHA != tc.wantTbl24SHA {
				t.Fatalf("tbl24 sha256 mismatch:\n got:  %s\n want: %s", gotSHA, tc.wantTbl24SHA)
			}

			gotField256, err := BuildStep1Field256Pure(tc.r1, tc.r2, tc.r3, tc.tvSec, tc.tvUsec)
			if err != nil {
				t.Fatalf("BuildStep1Field256Pure failed: %v", err)
			}
			wantField256, err := hex.DecodeString(tc.wantField256H)
			if err != nil {
				t.Fatalf("decode wantField256H: %v", err)
			}
			if len(wantField256) != 256 {
				t.Fatalf("wantField256 length=%d, want 256", len(wantField256))
			}
			if !bytes.Equal(gotField256[:], wantField256) {
				diffs := 0
				for i := 0; i < 256; i++ {
					if gotField256[i] != wantField256[i] {
						diffs++
					}
				}
				t.Fatalf("field256 mismatch (%d/256 bytes differ):\n got:  %x\n want: %x",
					diffs, gotField256, wantField256)
			}
		})
	}
}

func TestStep1MT2RefillPureNegativeControl(t *testing.T) {
	base := step1MT2RefillGoldenVectors[0]

	tbls0, err := DeriveStep1RefillTables(base.r1, base.r2, base.r3, base.tvSec, base.tvUsec)
	if err != nil {
		t.Fatalf("DeriveStep1RefillTables(base) failed: %v", err)
	}
	tbls1, err := DeriveStep1RefillTables(base.r1^1, base.r2, base.r3, base.tvSec, base.tvUsec)
	if err != nil {
		t.Fatalf("DeriveStep1RefillTables(r1^1) failed: %v", err)
	}

	if tbls0[16] == tbls1[16] {
		t.Fatalf("expected r1^1 to change tbl16, but tbl16 was identical")
	}
	for _, idx := range step1StaticIndices {
		if tbls0[idx] != tbls1[idx] {
			t.Fatalf("static table %d changed under r1^1", idx)
		}
	}

	f0, err := BuildStep1Field256Pure(base.r1, base.r2, base.r3, base.tvSec, base.tvUsec)
	if err != nil {
		t.Fatalf("BuildStep1Field256Pure(base) failed: %v", err)
	}
	f1, err := BuildStep1Field256Pure(base.r1^1, base.r2, base.r3, base.tvSec, base.tvUsec)
	if err != nil {
		t.Fatalf("BuildStep1Field256Pure(r1^1) failed: %v", err)
	}
	if f0 == f1 {
		t.Fatalf("expected r1^1 to change field256, but field256 was identical")
	}
}

func TestStep1MT2RefillPureConcurrency(t *testing.T) {
	const workers = 4
	var wg sync.WaitGroup
	errCh := make(chan error, workers*len(step1MT2RefillGoldenVectors))

	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(workerID int) {
			defer wg.Done()
			for i := 0; i < len(step1MT2RefillGoldenVectors); i++ {
				tc := step1MT2RefillGoldenVectors[(workerID+i)%len(step1MT2RefillGoldenVectors)]
				tbls, err := DeriveStep1RefillTables(tc.r1, tc.r2, tc.r3, tc.tvSec, tc.tvUsec)
				if err != nil {
					errCh <- err
					return
				}
				if got := sha256Tbl24(tbls); got != tc.wantTbl24SHA {
					t.Errorf("worker %d (%s): tbl24 sha256=%s want=%s", workerID, tc.name, got, tc.wantTbl24SHA)
					return
				}
				f256, err := BuildStep1Field256Pure(tc.r1, tc.r2, tc.r3, tc.tvSec, tc.tvUsec)
				if err != nil {
					errCh <- err
					return
				}
				want, err := hex.DecodeString(tc.wantField256H)
				if err != nil {
					errCh <- err
					return
				}
				if !bytes.Equal(f256[:], want) {
					t.Errorf("worker %d (%s): field256 mismatch", workerID, tc.name)
					return
				}
			}
		}(w)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("concurrent execution error: %v", err)
	}
}

func TestStep1B0CompressMatchesSHA1(t *testing.T) {
	ent := step1PermuteState(step1IVState)
	var state uint64 = 0x9e3779b97f4a7c15
	nextByte := func() byte {
		state = state*6364136223846793005 + 1442695040888963407
		return byte(state >> 56)
	}
	for trial := 0; trial < 128; trial++ {
		msgLen := trial % 56 // fits in one padded 64B SHA-1 block
		raw := make([]byte, msgLen)
		for i := range raw {
			raw[i] = nextByte()
		}
		var blk [64]byte
		copy(blk[:], raw)
		blk[msgLen] = 0x80
		binary.BigEndian.PutUint64(blk[56:64], uint64(msgLen*8))

		got := step1B0Compress(ent, blk)
		wantSum := sha1.Sum(raw)
		for i := 0; i < 5; i++ {
			gotWord := got[i] ^ step1B0Mask
			wantWord := binary.BigEndian.Uint32(wantSum[4*i : 4*i+4])
			if gotWord != wantWord {
				t.Fatalf("trial %d (len=%d) word %d: got %#08x want %#08x", trial, msgLen, i, gotWord, wantWord)
			}
		}
	}
}
