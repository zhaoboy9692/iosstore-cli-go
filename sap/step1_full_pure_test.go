package sap

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sync"
	"testing"
)

type step1Full354Vector struct {
	name          string
	r1, r2, r3    uint32
	tvSec, tvUsec uint32
	wantSHA256    string
	wantTail88Hex string // optional full 88B tail golden check
}

var step1Full354Vectors = []step1Full354Vector{
	{
		name:       "base",
		r1:         0x11111111,
		r2:         0x22222222,
		r3:         0x33333333,
		tvSec:      1700000000,
		tvUsec:     0,
		wantSHA256: "e644c99eb7ed63a53d85f5b4e27c5bd419accea00e7c3e25aabe16e2799f76ef",
		wantTail88Hex: "407420742134c6bd0ab2e162633ccc33" +
			"00000030" +
			"1b2930270ffb8ea1c6989bfe5f56033a3f675066316bb67f3871008190be8d5f" +
			"39c101717713b3cee1114a52c27f3df9" +
			"0c379a698ad15e7814c493d883fb56fdb8c766f4",
	},
	{
		name:       "rand",
		r1:         0xAAAAAAAA,
		r2:         0x22222222,
		r3:         0x33333333,
		tvSec:      1700000000,
		tvUsec:     0,
		wantSHA256: "b2ab102a378e7b5e6d6f62008094b2381619834c93cb1c1c5d9a5c04adfa3ad4",
		wantTail88Hex: "825328f37061392ac1129cedda90eb54" +
			"00000030" +
			"c639a12214ffa208a5839c8ff54300a9d1ae584b137bbaba062c733a363dbd48" +
			"cd5f43174211ba5e6b7ab27a7259dcb2" +
			"8dc493889ce0715fb0327bb3405a33e3c57aebd2",
	},
	{
		name:       "time",
		r1:         0x11111111,
		r2:         0x22222222,
		r3:         0x33333333,
		tvSec:      1700000001,
		tvUsec:     0,
		wantSHA256: "c3065ac34187ab10e001ecaac460ed52b033bbef0ca15a81b4c174a448154e14",
		wantTail88Hex: "ff7debc5f04dabb51229171b829e49e4" +
			"00000030" +
			"5a2a59b44b6e253288552244f4a71f66dd440e317812344ad8380b65d439db3a" +
			"e8a8f13d75547417b93a9e279d3374cc" +
			"4d406797c112dc61fe1c809f431fc51aefbd99cd",
	},
	{
		name:       "fresh1",
		r1:         0x0BADF00D,
		r2:         0xDEADBEEF,
		r3:         0x12345678,
		tvSec:      1712345678,
		tvUsec:     123456,
		wantSHA256: "63630a60f032448bac0cac0eb9c7375a3433df697fb7b268d37e9bcea3b0f0ff",
	},
	{
		name:       "fresh2",
		r1:         0x7F3E1C9A,
		r2:         0x4D2B8A61,
		r3:         0xC0FFEE42,
		tvSec:      1600000123,
		tvUsec:     777,
		wantSHA256: "632ae43b5ee44b699f321adf737f7f86d337f3f3542fe2e49df41735f2a4612b",
	},
	{
		name:       "novel1",
		r1:         0x12349876,
		r2:         0x5678FEDC,
		r3:         0x9ABCDEF0,
		tvSec:      1740000000,
		tvUsec:     314159,
		wantSHA256: "3122794bf7a8667343633d694c7b471f07af3ee7b498785ab716ecd759e9f83b",
	},
	{
		// novel2 exercises the non-zero SPN skip boundary (aesKey skips 1 zero byte).
		name:       "novel2",
		r1:         0xCAFEBABE,
		r2:         0x1337C0DE,
		r3:         0xFEEDFACE,
		tvSec:      1767225600,
		tvUsec:     888888,
		wantSHA256: "2eb7e0871d2a401c6156c5c68241459a047c1f17c9b5fa7bc4cb6e30b73351be",
	},
}

func TestStep1FullPureGolden354B(t *testing.T) {
	for _, vec := range step1Full354Vectors {
		vec := vec
		t.Run(vec.name, func(t *testing.T) {
			req354, raw16, postKey, err := BuildStep1SetupRequestPure(vec.r1, vec.r2, vec.r3, vec.tvSec, vec.tvUsec)
			if err != nil {
				t.Fatalf("BuildStep1SetupRequestPure: %v", err)
			}

			// Verify wire structure via ParseStep1Request.
			if _, err := ParseStep1Request(req354[:]); err != nil {
				t.Fatalf("ParseStep1Request: %v", err)
			}

			// Verify 354/354B golden SHA-256.
			sum := sha256.Sum256(req354[:])
			if got := hex.EncodeToString(sum[:]); got != vec.wantSHA256 {
				t.Fatalf("req354 sha256 = %s, want %s", got, vec.wantSHA256)
			}

			// Verify optional 88B tail exact match.
			if vec.wantTail88Hex != "" {
				wantTail, err := hex.DecodeString(vec.wantTail88Hex)
				if err != nil {
					t.Fatalf("decode wantTail88Hex: %v", err)
				}
				if !bytes.Equal(req354[266:354], wantTail) {
					t.Fatalf("tail88 mismatch:\ngot  %x\nwant %x", req354[266:354], wantTail)
				}
			}

			// Verify DeriveStep1Raw16Pure matches BuildStep1SetupRequestPure's raw16.
			raw16Direct, err := DeriveStep1Raw16Pure(vec.r1, vec.r2, vec.r3, vec.tvSec, vec.tvUsec)
			if err != nil {
				t.Fatalf("DeriveStep1Raw16Pure: %v", err)
			}
			if raw16Direct != raw16 {
				t.Fatalf("DeriveStep1Raw16Pure = %x, want %x", raw16Direct, raw16)
			}

			// Verify postKey matches DeriveStep2PostKey.
			wantPostKey := DeriveStep2PostKey(vec.r1, vec.r2, vec.r3, vec.tvSec, vec.tvUsec)
			if postKey != wantPostKey {
				t.Fatalf("postKey = %08x, want %08x", postKey, wantPostKey)
			}
		})
	}
}

func TestStep1FullPureStep2FourSessionsEndToEnd(t *testing.T) {
	cases := step2DynSessionCases(t)
	if len(cases) != len(step2Stack48SessionVectors) {
		t.Fatalf("case count = %d, want %d", len(cases), len(step2Stack48SessionVectors))
	}

	totalP2Bytes := 0
	totalP3Bytes := 0

	for idx, vec := range step2Stack48SessionVectors {
		tc := cases[idx]
		if tc.name != vec.name {
			t.Fatalf("case[%d] name = %q, want %q", idx, tc.name, vec.name)
		}

		t.Run(vec.name, func(t *testing.T) {
			wantRaw16 := mustHex16(t, vec.raw16Hex)
			nonce16 := mustHex16(t, vec.nonceHex)

			// 1. Derive raw16 via both standalone and full one-shot entrypoints.
			raw16Direct, err := DeriveStep1Raw16Pure(vec.r1, vec.r2, vec.r3, vec.tvSec, vec.tvUsec)
			if err != nil {
				t.Fatalf("DeriveStep1Raw16Pure: %v", err)
			}
			if raw16Direct != wantRaw16 {
				t.Fatalf("DeriveStep1Raw16Pure = %x, want %x", raw16Direct, wantRaw16)
			}

			req354, raw16, postKey, err := BuildStep1SetupRequestPure(vec.r1, vec.r2, vec.r3, vec.tvSec, vec.tvUsec)
			if err != nil {
				t.Fatalf("BuildStep1SetupRequestPure: %v", err)
			}
			if _, err := ParseStep1Request(req354[:]); err != nil {
				t.Fatalf("ParseStep1Request: %v", err)
			}
			if raw16 != wantRaw16 {
				t.Fatalf("BuildStep1SetupRequestPure raw16 = %x, want %x", raw16, wantRaw16)
			}

			// 2. Chain directly into UnpackStep2DynamicPure and verify p2 & p3 (0-diff).
			payload, err := Step2Pass1(tc.inputs)
			if err != nil {
				t.Fatalf("Step2Pass1: %v", err)
			}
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
				t.Fatalf("p3 != step2Pass3WithPostKey(p2_want, postKey)")
			}
			sum := sha256.Sum256(p3Got)
			if gotHex := hex.EncodeToString(sum[:]); gotHex != vec.wantP3SHA256 {
				t.Fatalf("p3 sha256 = %s, want %s", gotHex, vec.wantP3SHA256)
			}
			totalP3Bytes += len(p3Got)
		})
	}

	if totalP2Bytes != 4992 {
		t.Fatalf("total p2 verified = %d, want 4992", totalP2Bytes)
	}
	if totalP3Bytes != 4992 {
		t.Fatalf("total p3 verified = %d, want 4992", totalP3Bytes)
	}
}

func TestStep1FullPureNegativeControl(t *testing.T) {
	base := step1Full354Vectors[0]
	req0, raw0, pk0, err := BuildStep1SetupRequestPure(base.r1, base.r2, base.r3, base.tvSec, base.tvUsec)
	if err != nil {
		t.Fatalf("base: %v", err)
	}

	// Flip 1 bit in r1.
	req1, raw1, pk1, err := BuildStep1SetupRequestPure(base.r1^1, base.r2, base.r3, base.tvSec, base.tvUsec)
	if err != nil {
		t.Fatalf("r1^1: %v", err)
	}
	if req1 == req0 {
		t.Fatalf("r1^1 produced identical req354")
	}
	if bytes.Equal(req1[10:266], req0[10:266]) {
		t.Fatalf("r1^1 produced identical field256")
	}
	if bytes.Equal(req1[266:282], req0[266:282]) {
		t.Fatalf("r1^1 produced identical tag16")
	}
	if bytes.Equal(req1[286:334], req0[286:334]) {
		t.Fatalf("r1^1 produced identical field48")
	}
	if bytes.Equal(req1[334:354], req0[334:354]) {
		t.Fatalf("r1^1 produced identical field20")
	}
	if raw1 == raw0 {
		t.Fatalf("r1^1 produced identical raw16")
	}
	if pk1 == pk0 {
		t.Fatalf("r1^1 produced identical postKey")
	}

	// Flip 1 bit in tvUsec.
	req2, raw2, pk2, err := BuildStep1SetupRequestPure(base.r1, base.r2, base.r3, base.tvSec, base.tvUsec^1)
	if err != nil {
		t.Fatalf("tvUsec^1: %v", err)
	}
	if req2 == req0 {
		t.Fatalf("tvUsec^1 produced identical req354")
	}
	if bytes.Equal(req2[10:266], req0[10:266]) {
		t.Fatalf("tvUsec^1 produced identical field256")
	}
	if bytes.Equal(req2[266:282], req0[266:282]) {
		t.Fatalf("tvUsec^1 produced identical tag16")
	}
	if bytes.Equal(req2[286:334], req0[286:334]) {
		t.Fatalf("tvUsec^1 produced identical field48")
	}
	if bytes.Equal(req2[334:354], req0[334:354]) {
		t.Fatalf("tvUsec^1 produced identical field20")
	}
	if raw2 == raw0 {
		t.Fatalf("tvUsec^1 produced identical raw16")
	}
	if pk2 == pk0 {
		t.Fatalf("tvUsec^1 produced identical postKey")
	}
}

func TestStep1FullPureConcurrent(t *testing.T) {
	const workers = 4
	errCh := make(chan error, workers)
	var wg sync.WaitGroup
	for g := 0; g < workers; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < len(step1Full354Vectors); i++ {
				vec := step1Full354Vectors[(id+i)%len(step1Full354Vectors)]
				req354, raw16, _, err := BuildStep1SetupRequestPure(vec.r1, vec.r2, vec.r3, vec.tvSec, vec.tvUsec)
				if err != nil {
					errCh <- fmt.Errorf("worker %d (%s): BuildStep1SetupRequestPure: %w", id, vec.name, err)
					return
				}
				sum := sha256.Sum256(req354[:])
				if got := hex.EncodeToString(sum[:]); got != vec.wantSHA256 {
					errCh <- fmt.Errorf("worker %d (%s): sha256 = %s, want %s", id, vec.name, got, vec.wantSHA256)
					return
				}
				raw16Direct, err := DeriveStep1Raw16Pure(vec.r1, vec.r2, vec.r3, vec.tvSec, vec.tvUsec)
				if err != nil {
					errCh <- fmt.Errorf("worker %d (%s): DeriveStep1Raw16Pure: %w", id, vec.name, err)
					return
				}
				if raw16Direct != raw16 {
					errCh <- fmt.Errorf("worker %d (%s): raw16 mismatch", id, vec.name)
					return
				}
			}
		}(g)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}
}
