package sap

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"strings"
	"sync"
	"testing"
)

type step2DynPostKeyVector struct {
	name          string
	r1, r2, r3    uint32
	tvSec, tvUsec uint32
	want          uint32
}

var step2DynPostKeyVectors = []step2DynPostKeyVector{
	{name: "base", r1: 0x11111111, r2: 0x22222222, r3: 0x33333333, tvSec: 1700000000, tvUsec: 0, want: 0x95CB2148},
	{name: "rand2", r1: 0xAAAAAAAA, r2: 0xBBBBBBBB, r3: 0xCCCCCCCC, tvSec: 1700000000, tvUsec: 0, want: 0x573B64C7},
	{name: "time2", r1: 0x11111111, r2: 0x22222222, r3: 0x33333333, tvSec: 1800000000, tvUsec: 0, want: 0xDF50F966},
	{name: "time_usec_1", r1: 0x11111111, r2: 0x22222222, r3: 0x33333333, tvSec: 1700000000, tvUsec: 1, want: 0xE091AC56},
	{name: "live1", r1: 0xB42F73F8, r2: 0x08F6164B, r3: 0x6CFC6909, tvSec: 1797906168, tvUsec: 93048, want: 0xA9262480},
	{name: "live2", r1: 0xFFEEE2A6, r2: 0xB3B44147, r3: 0x971D6BA7, tvSec: 1797906168, tvUsec: 72854, want: 0x8B48D740},
	{name: "usec93048", r1: 0x11111111, r2: 0x22222222, r3: 0x33333333, tvSec: 1700000000, tvUsec: 93048, want: 0xC0E787A2},
	{name: "random1", r1: 0x4A9F5601, r2: 0x235EAD01, r3: 0x1393D64F, tvSec: 0x5EF0CD54, tvUsec: 0xE5A8E, want: 0xE7AEF1F8},
	{name: "random2", r1: 0xEEC92D02, r2: 0x3DDB5FA4, r3: 0x31909143, tvSec: 0x4ACA831C, tvUsec: 0x57416, want: 0x8AD13F33},
	{name: "random3", r1: 0x55DC859C, r2: 0xF8DD7398, r3: 0x3D0FBFDD, tvSec: 0x6D3E8EEC, tvUsec: 0x15FC7, want: 0xB3105F47},
}

func TestStep2DynPurePostKeyVectors(t *testing.T) {
	for _, tc := range step2DynPostKeyVectors {
		t.Run(tc.name, func(t *testing.T) {
			got := DeriveStep2PostKey(tc.r1, tc.r2, tc.r3, tc.tvSec, tc.tvUsec)
			if got != tc.want {
				t.Fatalf("DeriveStep2PostKey() = %08x, want %08x", got, tc.want)
			}
		})
	}
}

func step2DynDecodeB64(t *testing.T, s string) []byte {
	t.Helper()
	raw, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(s), ""))
	if err != nil {
		t.Fatalf("decode embedded step2 dynamic data: %v", err)
	}
	return raw
}

func step2DynInflate(t *testing.T, text, expectedSHA string) []byte {
	t.Helper()
	raw, err := step2DynInflateText(text, expectedSHA)
	if err != nil {
		t.Fatalf("inflate embedded step2 dynamic data: %v", err)
	}
	return raw
}

type step2DynSessionCase struct {
	name   string
	inputs []byte
	want   []byte
	states []byte
}

func step2DynSessionCases(t *testing.T) []step2DynSessionCase {
	t.Helper()
	raw := step2DynInflate(t, step2DynCasesB64, step2DynCasesSHA256)
	const recordSize = 2*Step2PayloadLen + step2BlockCount*Step2DynStack53Size
	if len(raw) != 4*recordSize {
		t.Fatalf("embedded case data length = %d, want %d", len(raw), 4*recordSize)
	}
	cases := make([]step2DynSessionCase, 0, 4)
	for i, name := range []string{"base", "rand2", "live1", "live2"} {
		record := raw[i*recordSize : (i+1)*recordSize]
		cases = append(cases, step2DynSessionCase{
			name:   name,
			inputs: record[:Step2PayloadLen],
			want:   record[Step2PayloadLen : 2*Step2PayloadLen],
			states: record[2*Step2PayloadLen:],
		})
	}
	return cases
}

func step2DynStates(t *testing.T, packed []byte) [][]uint32 {
	t.Helper()
	if len(packed)%Step2DynStack53Size != 0 {
		t.Fatalf("packed states length = %d, not a multiple of %d", len(packed), Step2DynStack53Size)
	}
	states := make([][]uint32, len(packed)/Step2DynStack53Size)
	for i := range states {
		var err error
		states[i], err = Step2DynStack53Words(packed[i*Step2DynStack53Size : (i+1)*Step2DynStack53Size])
		if err != nil {
			t.Fatalf("decode state %d: %v", i, err)
		}
	}
	return states
}

func TestStep2DynPureGoldenSessions(t *testing.T) {
	totalBytes := 0
	for _, tc := range step2DynSessionCases(t) {
		t.Run(tc.name, func(t *testing.T) {
			got, err := Step2Pass2CBCDynamic(tc.inputs, tc.states)
			if err != nil {
				t.Fatalf("Step2Pass2CBCDynamic: %v", err)
			}
			if !bytes.Equal(got, tc.want) {
				t.Fatalf("dynamic pass2 mismatch in %s: %d differing bytes", tc.name, step2DynByteDiff(got, tc.want))
			}
			totalBytes += len(got)
			states := step2DynStates(t, tc.states)
			for block := 0; block < step2BlockCount; block++ {
				gotBlock, err := Step2Pass2BlockDynamic(
					tc.inputs[block*16:(block+1)*16], states[block])
				if err != nil {
					t.Fatalf("block %d: %v", block, err)
				}
				wantBlock := tc.want[block*16 : (block+1)*16]
				if !bytes.Equal(gotBlock, wantBlock) {
					t.Fatalf("block %d = %x, want %x", block, gotBlock, wantBlock)
				}
			}
		})
	}
	if totalBytes != 4992 {
		t.Fatalf("validated %d golden bytes, want 4992", totalBytes)
	}
}

func step2DynByteDiff(a, b []byte) int {
	if len(a) != len(b) {
		return -1
	}
	n := 0
	for i := range a {
		if a[i] != b[i] {
			n++
		}
	}
	return n
}

func TestStep2DynPureRejectsMalformedLengths(t *testing.T) {
	tc := step2DynSessionCases(t)[0]
	states := step2DynStates(t, tc.states)
	for _, n := range []int{0, 1, 15, 17, 32} {
		if got, err := Step2Pass2BlockDynamic(make([]byte, n), states[0]); err == nil || got != nil {
			t.Errorf("single block length %d: got %x, err %v; want nil, error", n, got, err)
		}
	}
	if got, err := Step2Pass2BlockDynamic(tc.inputs[:16], tc.states[:Step2DynStack53Size]); err != nil || !bytes.Equal(got, tc.want[:16]) {
		t.Errorf("packed first block = %x, err %v; want %x", got, err, tc.want[:16])
	}
	if got, err := Step2DynStack53Bytes(states[0]); err != nil || !bytes.Equal(got, tc.states[:Step2DynStack53Size]) {
		t.Errorf("state round trip = %x, err %v", got, err)
	}
	for _, n := range []int{0, 1, 51, 52, 54} {
		words := make([]uint32, n)
		if n >= 52 {
			copy(words, states[0])
		}
		if got, err := Step2Pass2BlockDynamic(tc.inputs[:16], words); err == nil || got != nil {
			t.Errorf("word-state length %d: got %x, err %v; want nil, error", n, got, err)
		}
	}
	for _, n := range []int{0, 1, Step2DynStack53Size - 1, Step2DynStack53Size + 1, 2 * Step2DynStack53Size} {
		if got, err := Step2DynStack53Words(make([]byte, n)); err == nil || got != nil {
			t.Errorf("packed-state length %d: got %v, err %v; want nil, error", n, got, err)
		}
	}
	for _, n := range []int{0, 1, Step2PayloadLen - 1, Step2PayloadLen + 1, 2 * Step2PayloadLen} {
		if got, err := Step2Pass2CBCDynamic(make([]byte, n), tc.states); err == nil || got != nil {
			t.Errorf("CBC input length %d: got %d bytes, err %v; want nil, error", n, len(got), err)
		}
	}
	for _, n := range []int{0, 1, len(tc.states) - 1, len(tc.states) + 1, 2 * len(tc.states)} {
		if got, err := Step2Pass2CBCDynamic(tc.inputs, make([]byte, n)); err == nil || got != nil {
			t.Errorf("CBC packed-state length %d: got %d bytes, err %v; want nil, error", n, len(got), err)
		}
	}
	if got, err := Step2Pass2CBCDynamic(tc.inputs, tc.states[:Step2DynStack53Size]); err == nil || got != nil {
		t.Errorf("one state for 78 blocks: got %d bytes, err %v; want nil, error", len(got), err)
	}
}

func TestStep2DynPureStateHelpers(t *testing.T) {
	packed := step2DynSessionCases(t)[0].states[:Step2DynStack53Size]
	words, err := Step2DynStack53Words(packed)
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range []int{0, 52, 54} {
		if _, err := Step2DynStack53Bytes(make([]uint32, n)); err == nil {
			t.Errorf("packing %d words: expected error", n)
		}
	}
	full := make([]byte, 0x600)
	for i, off := range step2DynStackOffsets {
		full[off] = packed[i*4]
		full[off+1] = packed[i*4+1]
		full[off+2] = packed[i*4+2]
		full[off+3] = packed[i*4+3]
	}
	got, err := Step2DynStack53FromFullStack(full)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != len(words) {
		t.Fatalf("extracted %d words, want %d", len(got), len(words))
	}
	for i := range words {
		if got[i] != words[i] {
			t.Fatalf("extracted word %d = %08x, want %08x", i, got[i], words[i])
		}
	}
	for _, n := range []int{0, 0x5ff, 0x601} {
		if _, err := Step2DynStack53FromFullStack(make([]byte, n)); err == nil {
			t.Errorf("full-stack length %d: expected error", n)
		}
	}
	for _, state := range []any{nil, "not a state", []int{1, 2, 3}} {
		if _, err := Step2Pass2BlockDynamic(make([]byte, 16), state); err == nil {
			t.Errorf("state type %T: expected error", state)
		}
	}
}

func TestStep2DynPureConcurrent(t *testing.T) {
	cases := step2DynSessionCases(t)
	var wg sync.WaitGroup
	errs := make(chan error, 4*len(step2DynPostKeyVectors)+4*len(cases))
	for i := 0; i < 4; i++ {
		for _, tc := range step2DynPostKeyVectors {
			tc := tc
			wg.Add(1)
			go func() {
				defer wg.Done()
				if got := DeriveStep2PostKey(tc.r1, tc.r2, tc.r3, tc.tvSec, tc.tvUsec); got != tc.want {
					errs <- fmt.Errorf("%s: got %08x, want %08x", tc.name, got, tc.want)
				}
			}()
		}
		for _, tc := range cases {
			tc := tc
			wg.Add(1)
			go func() {
				defer wg.Done()
				got, err := Step2Pass2CBCDynamic(tc.inputs, tc.states)
				if err != nil {
					errs <- fmt.Errorf("%s: %v", tc.name, err)
					return
				}
				if !bytes.Equal(got, tc.want) {
					errs <- fmt.Errorf("%s: concurrent output differs", tc.name)
				}
			}()
		}
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
}

func TestStep2DynPureEmbeddedDigests(t *testing.T) {
	cases := step2DynInflate(t, step2DynCasesB64, step2DynCasesSHA256)
	const recordSize = 2*Step2PayloadLen + step2BlockCount*Step2DynStack53Size
	if len(cases) != 4*recordSize {
		t.Fatalf("verified case data length = %d, want %d", len(cases), 4*recordSize)
	}
}

const step2DynCasesSHA256 = "90a8f5affbaea63d83f29416f542cc55181e8236e13a8fd83a07758c6e4af8a8"
const step2DynCasesB64 = `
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
`
