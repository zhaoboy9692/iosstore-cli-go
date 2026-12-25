package sap

import (
	"bytes"
	"encoding/hex"
	"sync"
	"testing"
)

func ssaMessageForLength(n int) []byte {
	out := make([]byte, n)
	for i := 0; i < n; i++ {
		out[i] = byte((i*73 + n*11 + 0x5A) & 0xFF)
	}
	return out
}

func ssaMustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("invalid hex %q: %v", s, err)
	}
	return b
}

type ssaGoldenCase struct {
	name string
	msg  []byte
	want string
}

func ssaGoldenCases(t *testing.T) []ssaGoldenCase {
	t.Helper()
	return []ssaGoldenCase{
		{"baseline_len_0", ssaMessageForLength(0), "1b4c6ff996b56a547a3acb7e0905f0a5"},
		{"baseline_len_1", ssaMessageForLength(1), "670783a6a36e6aba65a1d078fddfc344"},
		{"baseline_len_16", ssaMessageForLength(16), "a5820015152937cc16273ba0c500ee99"},
		{"baseline_len_48", ssaMessageForLength(48), "308cd0f5555c39bc45f2dff5986f05bf"},
		{"baseline_len_64", ssaMessageForLength(64), "95eb010aac8f440762fc12c4ea5e8f85"},
		{"baseline_len_128", ssaMessageForLength(128), "af5b07b8921587e327734a9ce8d2b977"},
		{"same16_a", bytes.Repeat([]byte{0x01}, 16), "8e03cc34edafd6951f6f87b6c95e0f8c"},
		{"same16_b", bytes.Repeat([]byte{0x02}, 16), "2596df9f051410ffc0d72f87900f9eb9"},
		{"random_len_8", ssaMustHex(t, "13a7c05e916bd428"), "e32103b85196d50cf8ddff294695354f"},
		{"random_len_23", ssaMustHex(t, "7e4b2c99d103a8f65421bc09de7733a18f02556c90ab12"), "64319fef379c1f3f91f637e91f60370b"},
		{"random_len_32", append(bytes.Repeat([]byte{0xF0}, 31), 0x0D), "99158bab3cea3ff757a53515553b4faf"},
	}
}

func TestSAPSignSSAPureGoldenVectors(t *testing.T) {
	cases := ssaGoldenCases(t)
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			want := ssaMustHex(t, tc.want)
			got := ComputeSAPSignTag16SSAPure(tc.msg)
			diff := 0
			for i := 0; i < 16; i++ {
				if got[i] != want[i] {
					diff++
				}
			}
			if diff != 0 {
				t.Fatalf("%s (len=%d): got=%x want=%x diff=%d/16", tc.name, len(tc.msg), got, want, diff)
			}
		})
	}
}

func TestSAPSignSSAPureDigest20Deterministic(t *testing.T) {
	msg := []byte("determinism-check")
	d1 := ComputeSAPSignDigest20SSAPure(msg)
	d2 := ComputeSAPSignDigest20SSAPure(msg)
	if d1 != d2 {
		t.Fatalf("digest20 not deterministic: %x != %x", d1, d2)
	}
	t1 := ComputeSAPSignTag16SSAPure(msg)
	t2 := ComputeSAPSignTag16SSAPure(msg)
	if t1 != t2 {
		t.Fatalf("tag16 not deterministic: %x != %x", t1, t2)
	}
}

func TestSAPSignSSAPureConcurrent(t *testing.T) {
	cases := ssaGoldenCases(t)
	const workers = 4
	var wg sync.WaitGroup
	errCh := make(chan string, workers*len(cases))

	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(workerID int) {
			defer wg.Done()
			for i := 0; i < len(cases); i++ {
				tc := cases[(i+workerID)%len(cases)]
				want := ssaMustHex(t, tc.want)
				got := ComputeSAPSignTag16SSAPure(tc.msg)
				if !bytes.Equal(got[:], want) {
					errCh <- tc.name + ": mismatch"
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
