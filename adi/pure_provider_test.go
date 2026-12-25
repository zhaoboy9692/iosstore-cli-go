package adi

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

// testPureProviderADIPB builds a synthetic 515-byte adi.pb with a valid
// trailer tag computed by ComputeADIPBTag.
func testPureProviderADIPB(t *testing.T, seed byte) []byte {
	t.Helper()
	buf := make([]byte, pb515ADIPBLen)
	for i := range buf {
		buf[i] = byte((i*53 + int(seed)*29 + 17) & 0xFF)
	}
	tag, err := ComputeADIPBTag(buf)
	if err != nil {
		t.Fatalf("ComputeADIPBTag: %v", err)
	}
	copy(buf[len(buf)-len(tag):], tag[:])
	if err := VerifyADIPBTag(buf); err != nil {
		t.Fatalf("synthetic adi.pb tag invalid: %v", err)
	}
	return buf
}

func TestPureADIHeadersProviderRejectsMalformedInput(t *testing.T) {
	t.Parallel()
	for _, length := range []int{0, 1, 63, 494, 514, 516, 1024} {
		in := make([]byte, length)
		if _, err := NewPureADIHeadersProvider(in); err == nil {
			t.Errorf("NewPureADIHeadersProvider accepted invalid length %d", length)
		}
	}

	valid := testPureProviderADIPB(t, 1)

	// Tampered tag byte must be rejected.
	tamperedTag := append([]byte(nil), valid...)
	tamperedTag[len(tamperedTag)-1] ^= 0x01
	if _, err := NewPureADIHeadersProvider(tamperedTag); err == nil {
		t.Error("NewPureADIHeadersProvider accepted tampered tag trailer")
	}

	// Tampered body byte (covered by the tag) must be rejected.
	tamperedBody := append([]byte(nil), valid...)
	tamperedBody[100] ^= 0x01
	if _, err := NewPureADIHeadersProvider(tamperedBody); err == nil {
		t.Error("NewPureADIHeadersProvider accepted tampered body")
	}

	// Tampered tag prefix byte must be rejected.
	tamperedPrefix := append([]byte(nil), valid...)
	tamperedPrefix[len(tamperedPrefix)-20] ^= 0x80
	if _, err := NewPureADIHeadersProvider(tamperedPrefix); err == nil {
		t.Error("NewPureADIHeadersProvider accepted tampered tag prefix")
	}

	// FromFile: missing file, malformed length, and valid file.
	if _, err := NewPureADIHeadersProviderFromFile(filepath.Join(t.TempDir(), "missing.pb")); err == nil {
		t.Error("NewPureADIHeadersProviderFromFile accepted missing file")
	}
	badPath := filepath.Join(t.TempDir(), "bad.pb")
	if err := os.WriteFile(badPath, make([]byte, 514), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := NewPureADIHeadersProviderFromFile(badPath); err == nil {
		t.Error("NewPureADIHeadersProviderFromFile accepted malformed length")
	}
	goodPath := filepath.Join(t.TempDir(), "adi.pb")
	if err := os.WriteFile(goodPath, valid, 0o600); err != nil {
		t.Fatal(err)
	}
	fromFile, err := NewPureADIHeadersProviderFromFile(goodPath)
	if err != nil {
		t.Fatalf("NewPureADIHeadersProviderFromFile(valid): %v", err)
	}
	fromBytes, err := NewPureADIHeadersProvider(valid)
	if err != nil {
		t.Fatalf("NewPureADIHeadersProvider(valid): %v", err)
	}
	amdA, amdmA, err := fromFile.HeadersAt(1700000010)
	if err != nil {
		t.Fatalf("fromFile.HeadersAt: %v", err)
	}
	amdB, amdmB, err := fromBytes.HeadersAt(1700000010)
	if err != nil {
		t.Fatalf("fromBytes.HeadersAt: %v", err)
	}
	if amdA != amdB || amdmA != amdmB {
		t.Fatal("file-backed and byte-backed providers disagree")
	}
}

func TestPureADIHeadersProviderHeadersMatchGeneratePure(t *testing.T) {
	t.Parallel()
	adiPB := testPureProviderADIPB(t, 2)
	p, err := NewPureADIHeadersProvider(adiPB)
	if err != nil {
		t.Fatalf("NewPureADIHeadersProvider: %v", err)
	}
	for _, tsec := range []int64{0, 1, 29, 30, 59, 60, 1700000010, 1797901636} {
		amd, amdm, err := p.HeadersAt(tsec)
		if err != nil {
			t.Fatalf("HeadersAt(%d): %v", tsec, err)
		}
		wantAMD, wantAMDM, err := GenerateStoreAMDHeadersPure(adiPB, tsec)
		if err != nil {
			t.Fatalf("GenerateStoreAMDHeadersPure(%d): %v", tsec, err)
		}
		if amd != base64.StdEncoding.EncodeToString(wantAMD) {
			t.Errorf("HeadersAt(%d) amd mismatch", tsec)
		}
		if amdm != base64.StdEncoding.EncodeToString(wantAMDM) {
			t.Errorf("HeadersAt(%d) amdm mismatch", tsec)
		}
		rawAMD, err := base64.StdEncoding.DecodeString(amd)
		if err != nil || len(rawAMD) != 24 {
			t.Errorf("HeadersAt(%d) decoded amd len=%d err=%v, want 24/nil", tsec, len(rawAMD), err)
		}
		rawAMDM, err := base64.StdEncoding.DecodeString(amdm)
		if err != nil || len(rawAMDM) != 60 {
			t.Errorf("HeadersAt(%d) decoded amdm len=%d err=%v, want 60/nil", tsec, len(rawAMDM), err)
		}
	}
}

func TestPureADIHeadersProviderTOTPWindowJump(t *testing.T) {
	t.Parallel()
	adiPB := testPureProviderADIPB(t, 3)
	p, err := NewPureADIHeadersProvider(adiPB)
	if err != nil {
		t.Fatalf("NewPureADIHeadersProvider: %v", err)
	}

	// Same 30-second window: t=30 and t=59 must be identical.
	amd30, amdm30, err := p.HeadersAt(30)
	if err != nil {
		t.Fatal(err)
	}
	amd59, amdm59, err := p.HeadersAt(59)
	if err != nil {
		t.Fatal(err)
	}
	if amd30 != amd59 || amdm30 != amdm59 {
		t.Fatal("headers changed inside a single 30s TOTP window")
	}

	// Across the window boundary: amd must jump, amdm must stay fixed.
	amd29, amdm29, err := p.HeadersAt(29)
	if err != nil {
		t.Fatal(err)
	}
	if amd29 == amd30 {
		t.Fatal("X-Apple-AMD did not jump across 30s TOTP window boundary (29 vs 30)")
	}
	if amdm29 != amdm30 {
		t.Fatal("X-Apple-AMD-M changed across TOTP window boundary")
	}
	for i := 0; i < 5; i++ {
		base := int64(1700000010) + int64(i*30)
		a0, m0, err := p.HeadersAt(base)
		if err != nil {
			t.Fatal(err)
		}
		a1, m1, err := p.HeadersAt(base + 29)
		if err != nil {
			t.Fatal(err)
		}
		a2, m2, err := p.HeadersAt(base + 30)
		if err != nil {
			t.Fatal(err)
		}
		if a0 != a1 || m0 != m1 {
			t.Errorf("window at base %d: headers changed within 30s window", base)
		}
		if a0 == a2 {
			t.Errorf("window at base %d: amd did not jump at +30s", base)
		}
		if m0 != m2 {
			t.Errorf("window at base %d: amdm changed at +30s", base)
		}
	}
}

func TestPureADIHeadersProviderHeadersUsesNow(t *testing.T) {
	t.Parallel()
	p, err := NewPureADIHeadersProvider(testPureProviderADIPB(t, 4))
	if err != nil {
		t.Fatalf("NewPureADIHeadersProvider: %v", err)
	}
	t0 := time.Now().Unix()
	amd, amdm, err := p.Headers()
	if err != nil {
		t.Fatalf("Headers: %v", err)
	}
	t1 := time.Now().Unix()

	amd0, amdm0, err := p.HeadersAt(t0)
	if err != nil {
		t.Fatal(err)
	}
	amd1, amdm1, err := p.HeadersAt(t1)
	if err != nil {
		t.Fatal(err)
	}
	if amdm != amdm0 || amdm != amdm1 {
		t.Fatal("Headers amdm disagrees with HeadersAt(now)")
	}
	if t0/30 == t1/30 {
		if amd != amd0 || amd != amd1 {
			t.Fatal("Headers amd disagrees with HeadersAt(now) in same 30s window")
		}
	} else if amd != amd0 && amd != amd1 {
		t.Fatal("Headers amd matches neither start nor end window timestamp")
	}
}

func TestPureADIHeadersProviderConcurrentSafety(t *testing.T) {
	t.Parallel()
	const workers = 8
	const iterations = 4
	adiPB := testPureProviderADIPB(t, 5)
	p, err := NewPureADIHeadersProvider(adiPB)
	if err != nil {
		t.Fatalf("NewPureADIHeadersProvider: %v", err)
	}

	type result struct {
		amd  string
		amdm string
	}
	baselines := make([]result, workers)
	for i := range baselines {
		amd, amdm, err := p.HeadersAt(int64(1700000000 + i*30))
		if err != nil {
			t.Fatalf("baseline %d: %v", i, err)
		}
		baselines[i] = result{amd: amd, amdm: amdm}
	}

	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		i := i
		want := baselines[i]
		wg.Add(1)
		go func() {
			defer wg.Done()
			for iter := 0; iter < iterations; iter++ {
				amd, amdm, err := p.HeadersAt(int64(1700000000 + i*30))
				if err != nil {
					t.Errorf("worker %d iter %d: %v", i, iter, err)
					return
				}
				if amd != want.amd || amdm != want.amdm {
					t.Errorf("worker %d iter %d: result mismatch", i, iter)
					return
				}
			}
		}()
	}
	// Concurrent constructors sharing package caches must also be clean.
	for i := 0; i < 4; i++ {
		i := i
		wg.Add(1)
		go func() {
			defer wg.Done()
			other, err := NewPureADIHeadersProvider(adiPB)
			if err != nil {
				t.Errorf("concurrent constructor %d: %v", i, err)
				return
			}
			amd, amdm, err := other.HeadersAt(int64(1700000000 + i*30))
			if err != nil {
				t.Errorf("concurrent HeadersAt %d: %v", i, err)
				return
			}
			if amd != baselines[i].amd || amdm != baselines[i].amdm {
				t.Errorf("concurrent provider %d: result mismatch", i)
			}
		}()
	}
	wg.Wait()
}

func TestPureADIHeadersProviderRealDump(t *testing.T) {
	dir := os.Getenv("IOSSTORE_REAL_DUMP_DIR")
	if dir == "" {
		t.Skip("IOSSTORE_REAL_DUMP_DIR is unset")
	}
	t.Logf("IOSSTORE_REAL_DUMP_DIR=%s", dir)

	p, err := NewPureADIHeadersProviderFromFile(filepath.Join(dir, "adi.pb"))
	if err != nil {
		t.Fatalf("NewPureADIHeadersProviderFromFile: %v", err)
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
	if headers.AMD == "" || headers.AMDM == "" {
		t.Fatal("headers_after.json missing amd/amdm strings")
	}

	// Strict exact string equality against the recorded headers.
	gotAMD, gotAMDM, err := p.HeadersAt(meta.Timestamp)
	if err != nil {
		t.Fatalf("HeadersAt(%d): %v", meta.Timestamp, err)
	}
	if gotAMD != headers.AMD {
		t.Errorf("X-Apple-AMD mismatch at tsec=%d: got %q want %q", meta.Timestamp, gotAMD, headers.AMD)
	}
	if gotAMDM != headers.AMDM {
		t.Errorf("X-Apple-AMD-M mismatch at tsec=%d: got %q want %q", meta.Timestamp, gotAMDM, headers.AMDM)
	}

	// Also verify decoded bytes are exactly 24 / 60 bytes.
	rawAMD, err := base64.StdEncoding.DecodeString(gotAMD)
	if err != nil || len(rawAMD) != 24 {
		t.Errorf("decoded amd len=%d err=%v, want 24/nil", len(rawAMD), err)
	}
	rawAMDM, err := base64.StdEncoding.DecodeString(gotAMDM)
	if err != nil || len(rawAMDM) != 60 {
		t.Errorf("decoded amdm len=%d err=%v, want 60/nil", len(rawAMDM), err)
	}
	if !bytes.Equal([]byte(gotAMD), []byte(headers.AMD)) {
		t.Error("amd byte strings differ")
	}
	t.Logf("real dump verified: HeadersAt(%d) matches amd and amdm 100%%", meta.Timestamp)
}
