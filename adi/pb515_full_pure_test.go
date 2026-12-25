package adi

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

func testPB515SyntheticInput(seed byte) []byte {
	buf := make([]byte, pb515ADIPBLen)
	for i := range buf {
		buf[i] = byte((i*37 + int(seed)*13 + 11) & 0xFF)
	}
	return buf
}

func TestADIPB515FullPureLengthValidation(t *testing.T) {
	t.Parallel()
	for _, length := range []int{0, 1, 63, 491, 517, 1024} {
		in := make([]byte, length)
		if _, _, _, err := UnpackADIPB515Pure(in); err == nil {
			t.Errorf("UnpackADIPB515Pure accepted invalid length %d", length)
		}
		if _, _, err := GenerateStoreAMDHeadersPure(in, 1700000000); err == nil {
			t.Errorf("GenerateStoreAMDHeadersPure accepted invalid length %d", length)
		}
	}
}

func TestADIPB515FullPureSyntheticDeterminismAndAvalanche(t *testing.T) {
	t.Parallel()
	const tsec = int64(1700000010)
	syn := testPB515SyntheticInput(0)

	n1a, n2a, n3a, err := UnpackADIPB515Pure(syn)
	if err != nil {
		t.Fatalf("UnpackADIPB515Pure #1: %v", err)
	}
	n1b, n2b, n3b, err := UnpackADIPB515Pure(syn)
	if err != nil {
		t.Fatalf("UnpackADIPB515Pure #2: %v", err)
	}
	if n1a != n1b || n2a != n2b || n3a != n3b {
		t.Fatal("UnpackADIPB515Pure is not deterministic across repeated calls")
	}

	amdA, amdmA, err := GenerateStoreAMDHeadersPure(syn, tsec)
	if err != nil {
		t.Fatalf("GenerateStoreAMDHeadersPure #1: %v", err)
	}
	amdB, amdmB, err := GenerateStoreAMDHeadersPure(syn, tsec)
	if err != nil {
		t.Fatalf("GenerateStoreAMDHeadersPure #2: %v", err)
	}
	if len(amdA) != 24 || len(amdmA) != 60 {
		t.Fatalf("unexpected header lengths: amd=%d amdm=%d, want 24/60", len(amdA), len(amdmA))
	}
	if !bytes.Equal(amdA, amdB) || !bytes.Equal(amdmA, amdmB) {
		t.Fatal("GenerateStoreAMDHeadersPure is not deterministic across repeated calls")
	}
	wantPrefix := []byte{0, 0, 0, 4, 0, 0, 0, 16}
	if !bytes.Equal(amdA[:8], wantPrefix) {
		t.Fatalf("unexpected F=2 envelope header %x, want %x", amdA[:8], wantPrefix)
	}

	// Body 1-bit flip sensitivity
	mutBody := append([]byte(nil), syn...)
	mutBody[100] ^= 0x01
	n1m, n2m, n3m, err := UnpackADIPB515Pure(mutBody)
	if err != nil {
		t.Fatalf("UnpackADIPB515Pure(mutBody): %v", err)
	}
	if n1m == n1a && n2m == n2a && n3m == n3a {
		t.Fatal("body 1-bit flip did not change unpacked outputs")
	}
	amdM, amdmM, err := GenerateStoreAMDHeadersPure(mutBody, tsec)
	if err != nil {
		t.Fatalf("GenerateStoreAMDHeadersPure(mutBody): %v", err)
	}
	if bytes.Equal(amdM, amdA) && bytes.Equal(amdmM, amdmA) {
		t.Fatal("body 1-bit flip did not change AMD/AMD-M headers")
	}

	// Second distinct body 1-bit flip sensitivity (different offset and bit)
	mutBody2 := append([]byte(nil), syn...)
	mutBody2[101] ^= 0x80
	n1m2, n2m2, n3m2, err := UnpackADIPB515Pure(mutBody2)
	if err != nil {
		t.Fatalf("UnpackADIPB515Pure(mutBody2): %v", err)
	}
	if n1m2 == n1a && n2m2 == n2a && n3m2 == n3a {
		t.Fatal("second body 1-bit flip did not change unpacked outputs")
	}
	if n1m2 == n1m && n2m2 == n2m && n3m2 == n3m {
		t.Fatal("distinct 1-bit flips produced identical outputs")
	}

	// Timestamp window change: amd24 must change, amdm60 must stay identical
	amdNext, amdmNext, err := GenerateStoreAMDHeadersPure(syn, tsec+30)
	if err != nil {
		t.Fatalf("GenerateStoreAMDHeadersPure(tsec+30): %v", err)
	}
	if !bytes.Equal(amdmNext, amdmA) {
		t.Fatal("X-Apple-AMD-M changed across timestamp windows")
	}
	if bytes.Equal(amdNext, amdA) {
		t.Fatal("X-Apple-AMD did not change across 30s TOTP window boundary")
	}
}

func TestADIPB515FullPureConcurrentSafety(t *testing.T) {
	t.Parallel()
	const workers = 4
	const tsec = int64(1700000120)

	type baseline struct {
		in     []byte
		n1     [60]byte
		n2     [32]byte
		n3     [272]byte
		amd24  []byte
		amdm60 []byte
	}
	bases := make([]baseline, workers)
	for i := 0; i < workers; i++ {
		in := testPB515SyntheticInput(byte(i + 1))
		n1, n2, n3, err := UnpackADIPB515Pure(in)
		if err != nil {
			t.Fatalf("baseline unpack %d: %v", i, err)
		}
		amd24, amdm60, err := GenerateStoreAMDHeadersPure(in, tsec+int64(i*30))
		if err != nil {
			t.Fatalf("baseline headers %d: %v", i, err)
		}
		bases[i] = baseline{in: in, n1: n1, n2: n2, n3: n3, amd24: amd24, amdm60: amdm60}
	}

	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		i := i
		b := bases[i]
		wg.Add(1)
		go func() {
			defer wg.Done()
			for iter := 0; iter < 2; iter++ {
				n1, n2, n3, err := UnpackADIPB515Pure(b.in)
				if err != nil {
					t.Errorf("worker %d iter %d unpack: %v", i, iter, err)
					return
				}
				if n1 != b.n1 || n2 != b.n2 || n3 != b.n3 {
					t.Errorf("worker %d iter %d unpack mismatch", i, iter)
					return
				}
				amd24, amdm60, err := GenerateStoreAMDHeadersPure(b.in, tsec+int64(i*30))
				if err != nil {
					t.Errorf("worker %d iter %d headers: %v", i, iter, err)
					return
				}
				if !bytes.Equal(amd24, b.amd24) || !bytes.Equal(amdm60, b.amdm60) {
					t.Errorf("worker %d iter %d headers mismatch", i, iter)
					return
				}
			}
		}()
	}
	wg.Wait()
}

func TestADIPB515FullPureRealDump(t *testing.T) {
	dir := os.Getenv("IOSSTORE_REAL_DUMP_DIR")
	if dir == "" {
		t.Skip("IOSSTORE_REAL_DUMP_DIR is unset")
	}
	t.Parallel()

	adiPB, err := os.ReadFile(filepath.Join(dir, "adi.pb"))
	if err != nil {
		t.Fatalf("read adi.pb: %v", err)
	}
	if len(adiPB) != pb515ADIPBLen {
		t.Fatalf("real adi.pb length = %d, want %d", len(adiPB), pb515ADIPBLen)
	}

	metaRaw, err := os.ReadFile(filepath.Join(dir, "meta.json"))
	if err != nil {
		t.Fatalf("read meta.json: %v", err)
	}
	var meta struct {
		Timestamp int64 `json:"timestamp"`
	}
	if err := json.Unmarshal(metaRaw, &meta); err != nil {
		t.Fatalf("parse meta.json: %v", err)
	}

	headersRaw, err := os.ReadFile(filepath.Join(dir, "headers_after.json"))
	if err != nil {
		t.Fatalf("read headers_after.json: %v", err)
	}
	var headers struct {
		AMD  string `json:"amd"`
		AMDM string `json:"amdm"`
	}
	if err := json.Unmarshal(headersRaw, &headers); err != nil {
		t.Fatalf("parse headers_after.json: %v", err)
	}
	wantAMD, err := base64.StdEncoding.DecodeString(headers.AMD)
	if err != nil {
		t.Fatalf("decode expected amd: %v", err)
	}
	wantAMDM, err := base64.StdEncoding.DecodeString(headers.AMDM)
	if err != nil {
		t.Fatalf("decode expected amdm: %v", err)
	}

	// Verify 0 uninitialized memory reads on the real dump.
	if _, _, _, err := unpackADIPB515Pure(adiPB, true); err != nil {
		t.Fatalf("unpackADIPB515Pure(checkUninit=true): %v", err)
	}

	gotAMD, gotAMDM, err := GenerateStoreAMDHeadersPure(adiPB, meta.Timestamp)
	if err != nil {
		t.Fatalf("GenerateStoreAMDHeadersPure: %v", err)
	}

	if len(gotAMDM) != 60 || len(wantAMDM) != 60 {
		t.Fatalf("X-Apple-AMD-M length got=%d want=%d", len(gotAMDM), len(wantAMDM))
	}
	diffAMDM := 0
	for i := range gotAMDM {
		if gotAMDM[i] != wantAMDM[i] {
			diffAMDM++
		}
	}
	if diffAMDM != 0 {
		t.Fatalf("X-Apple-AMD-M mismatch: %d/60 bytes differ", diffAMDM)
	}

	if len(gotAMD) != 24 || len(wantAMD) != 24 {
		t.Fatalf("X-Apple-AMD length got=%d want=%d", len(gotAMD), len(wantAMD))
	}
	diffAMD := 0
	for i := range gotAMD {
		if gotAMD[i] != wantAMD[i] {
			diffAMD++
		}
	}
	if diffAMD != 0 {
		t.Fatalf("X-Apple-AMD mismatch: %d/24 bytes differ", diffAMD)
	}
	t.Logf("real dump verified: X-Apple-AMD-M 60/60B 0-diff, X-Apple-AMD 24/24B 0-diff (tsec=%d)", meta.Timestamp)
}
