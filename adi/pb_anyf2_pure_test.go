package adi

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func makeValidShapeADIPB(magic, f2 uint32, length int, seed byte) []byte {
	buf := make([]byte, length)
	if length >= 4 {
		binary.BigEndian.PutUint32(buf[0:4], magic)
	}
	if length >= 8 {
		binary.BigEndian.PutUint32(buf[4:8], f2)
	}
	for i := 8; i < length; i++ {
		buf[i] = byte((i*31 + int(seed)*17 + 5) & 0xFF)
	}
	return buf
}

func read16ByteDeviceID(path string) ([16]byte, error) {
	var id [16]byte
	raw, err := os.ReadFile(path)
	if err != nil {
		return id, err
	}
	if len(raw) == 16 {
		copy(id[:], raw)
		return id, nil
	}
	trimmed := strings.TrimSpace(string(raw))
	if len(trimmed) == 16 {
		copy(id[:], trimmed)
		return id, nil
	}
	return id, os.ErrInvalid
}

func TestAnyF2ShapeAndNegativeValidation(t *testing.T) {
	t.Parallel()
	var dev [16]byte
	for i := range dev {
		dev[i] = byte(0x41 + i)
	}

	// 1. Out-of-range lengths (<492, >516)
	for _, length := range []int{0, 1, 7, 8, 64, 491, 517, 520, 1024} {
		in := makeValidShapeADIPB(1, 16, length, 1)
		if _, _, _, err := UnpackADIPBPure(in, dev); err == nil {
			t.Errorf("UnpackADIPBPure accepted invalid length %d", length)
		}
		if _, _, err := GenerateStoreAMDHeadersWithDeviceIDPure(in, dev, 1700000000); err == nil {
			t.Errorf("GenerateStoreAMDHeadersWithDeviceIDPure accepted invalid length %d", length)
		}
		if _, err := NewPureADIHeadersProviderWithDeviceID(in, dev); err == nil {
			t.Errorf("NewPureADIHeadersProviderWithDeviceID accepted invalid length %d", length)
		}
	}

	// 2. Invalid magic (not in {1,2,3})
	for _, magic := range []uint32{0, 4, 5, 0xFFFFFFFF} {
		in := makeValidShapeADIPB(magic, 17, 493, 2)
		if _, _, _, err := UnpackADIPBPure(in, dev); err == nil {
			t.Errorf("UnpackADIPBPure accepted invalid magic %#x", magic)
		}
	}

	// 3. Mismatched f2 vs len-476 and out-of-range f2
	mismatchCases := []struct {
		name   string
		f2     uint32
		length int
	}{
		{"f2_below_16", 15, 492},
		{"f2_above_40", 41, 516},
		{"f2_16_len_493", 16, 493},
		{"f2_17_len_492", 17, 492},
		{"f2_32_len_515", 32, 515},
		{"f2_39_len_508", 39, 508},
		{"f2_zero_len_500", 0, 500},
		{"f2_max_len_500", 0xFFFFFFFF, 500},
	}
	for _, tc := range mismatchCases {
		in := makeValidShapeADIPB(1, tc.f2, tc.length, 3)
		if _, _, _, err := UnpackADIPBPure(in, dev); err == nil {
			t.Errorf("UnpackADIPBPure(%s): expected error, got nil", tc.name)
		}
	}

	// 4. Valid shape (magic in {1,2,3}, f2 in [16..40], len == 476+f2) with synthetic
	//    unauthenticated payload must be rejected by the 0x52dc4 tag gate.
	for _, tc := range []struct {
		magic uint32
		f2    uint32
	}{
		{1, 16},
		{2, 17},
		{3, 32},
		{1, 39},
		{2, 40},
	} {
		in := makeValidShapeADIPB(tc.magic, tc.f2, 476+int(tc.f2), byte(tc.f2))
		if _, _, _, err := UnpackADIPBPure(in, dev); err == nil {
			t.Errorf("UnpackADIPBPure(magic=%d, f2=%d) accepted synthetic unauthenticated payload", tc.magic, tc.f2)
		}
	}
}

// build493FromEndProvisioning generates a genuine 493B (f2=17) adi.pb and its
// plaintext (N1, N2, N3) using StartProvisioningWithSessionPure +
// EndProvisioningWithSessionAndSecretsPure bound to devID, without bypassing
// any CoreADI verification gate.
func build493FromEndProvisioning(t *testing.T, dumpDir string, devID [16]byte) (pb493 []byte, n1 [60]byte, n2 [32]byte, n3 [272]byte, tsec int64) {
	t.Helper()
	spim, err := os.ReadFile(filepath.Join(dumpDir, "spim.bin"))
	if err != nil {
		t.Skipf("spim.bin not available in %s: %v", dumpDir, err)
	}
	ptm, err := os.ReadFile(filepath.Join(dumpDir, "ptm.bin"))
	if err != nil {
		t.Skipf("ptm.bin not available in %s: %v", dumpDir, err)
	}
	tkRaw, err := os.ReadFile(filepath.Join(dumpDir, "tk.bin"))
	if err != nil || len(tkRaw) != 16 {
		t.Skipf("tk.bin not available in %s: %v", dumpDir, err)
	}
	var tk [16]byte
	copy(tk[:], tkRaw)

	metaRaw, err := os.ReadFile(filepath.Join(dumpDir, "meta.json"))
	if err != nil {
		t.Skipf("meta.json not available in %s: %v", dumpDir, err)
	}
	var meta struct {
		Session   uint32 `json:"session"`
		Timestamp int64  `json:"timestamp"`
	}
	if err := json.Unmarshal(metaRaw, &meta); err != nil {
		t.Fatalf("parse meta.json: %v", err)
	}

	// Step 1: Run pure-Go StartProvisioning to obtain a valid session for this devID.
	seeds := [5]uint32{0x11223344, 0x55667788, 0x99AABBCC, 0xDDEEFF00, 0x13579BDF}
	session, _, baseSess, err := StartProvisioningWithSessionPure(spim, devID, seeds, meta.Timestamp)
	if err != nil {
		t.Fatalf("StartProvisioningWithSessionPure: %v", err)
	}

	// Step 2: Run Stage 1 via EndProvisioningWithSessionPure to derive the PTM's
	// authentic 32B digest32 for this session.
	_, _, digest32, err := EndProvisioningWithSessionPure(session, ptm, tk, devID, baseSess, meta.Timestamp, 0)
	if err != nil {
		t.Fatalf("EndProvisioningWithSessionPure(stage1 digest): %v", err)
	}

	// Step 3: Patch the session digest with digest32 so Gate 1 passes
	// naturally inside EndProvisioningWithSessionAndSecretsPure.
	patchedSess := *baseSess
	patchedSess.Digest = digest32

	ret32, pb493, n1, n2, n3, err := EndProvisioningWithSessionAndSecretsPure(
		session, ptm, tk, devID, &patchedSess, meta.Timestamp, 0,
	)
	if err != nil {
		t.Fatalf("EndProvisioningWithSessionAndSecretsPure: %v", err)
	}
	if ret32 != 0 {
		t.Fatalf("EndProvisioningWithSessionAndSecretsPure ret32=%d, want 0", ret32)
	}
	if len(pb493) != 493 {
		t.Fatalf("EndProvisioningWithSessionAndSecretsPure produced %dB adi.pb, want 493B", len(pb493))
	}
	f2 := binary.BigEndian.Uint32(pb493[4:8])
	if f2 != 17 {
		t.Fatalf("493B adi.pb f2=%d, want 17", f2)
	}
	return pb493, n1, n2, n3, meta.Timestamp
}

func resolveRealDumpDir() string {
	if d := os.Getenv("IOSSTORE_REAL_DUMP_DIR"); d != "" {
		return d
	}
	if _, err := os.Stat("/tmp/adi_real_dump/ptm.bin"); err == nil {
		return "/tmp/adi_real_dump"
	}
	return ""
}

func TestAnyF2EndProvisioning493Roundtrip(t *testing.T) {
	dumpDir := resolveRealDumpDir()
	if dumpDir == "" {
		t.Skip("real dump dir not available (set IOSSTORE_REAL_DUMP_DIR)")
	}
	t.Parallel()

	// Test four diverse 16-byte device_ids (lowercase hex + uppercase ASCII + raw bytes)
	// to prove full device_id generality across EndProvisioning -> UnpackADIPBPure.
	devIDs := [][16]byte{
		{'0', '1', '2', '3', '4', '5', '6', '7', '8', '9', 'a', 'b', 'c', 'd', 'e', 'f'},
		{'f', 'e', 'd', 'c', 'b', 'a', '9', '8', '7', '6', '5', '4', '3', '2', '1', '0'},
		{'a', '1', 'b', '2', 'c', '3', 'd', '4', 'e', '5', 'f', '6', '0', '7', '1', '8'},
		{'A', 'N', 'Y', 'F', '2', '_', 'D', 'E', 'V', 'I', 'C', 'E', '0', '0', '0', '1'},
	}

	for idx, devID := range devIDs {
		pb493, wantN1, wantN2, wantN3, tsec := build493FromEndProvisioning(t, dumpDir, devID)

		// Public UnpackADIPBPure API roundtrip
		pubN1, pubN2, pubN3, err := UnpackADIPBPure(pb493, devID)
		if err != nil {
			t.Fatalf("dev[%d] UnpackADIPBPure(493B): %v", idx, err)
		}
		if pubN1 != wantN1 || pubN2 != wantN2 || pubN3 != wantN3 {
			t.Fatalf("dev[%d] UnpackADIPBPure N1/N2/N3 mismatch against EndProvisioningWithSessionAndSecretsPure (n1Eq=%v n2Eq=%v n3Eq=%v)", idx, pubN1 == wantN1, pubN2 == wantN2, pubN3 == wantN3)
		}

		// Provider headers from pb493 must match provider headers from direct N1/N2/N3
		pFromPB, err := NewPureADIHeadersProviderWithDeviceID(pb493, devID)
		if err != nil {
			t.Fatalf("dev[%d] NewPureADIHeadersProviderWithDeviceID: %v", idx, err)
		}
		pFromN123, err := NewPureADIHeadersProviderFromN123(wantN1, wantN2, wantN3)
		if err != nil {
			t.Fatalf("dev[%d] NewPureADIHeadersProviderFromN123: %v", idx, err)
		}
		amd1, amdm1, err := pFromPB.HeadersAt(tsec)
		if err != nil {
			t.Fatalf("dev[%d] pFromPB.HeadersAt: %v", idx, err)
		}
		amd2, amdm2, err := pFromN123.HeadersAt(tsec)
		if err != nil {
			t.Fatalf("dev[%d] pFromN123.HeadersAt: %v", idx, err)
		}
		if amd1 != amd2 || amdm1 != amdm2 {
			t.Fatalf("dev[%d] headers mismatch: fromPB=(%s,%s) fromN123=(%s,%s)", idx, amd1, amdm1, amd2, amdm2)
		}

		// Negative checks on genuine 493B pb: wrong device_id, tampered tag, body, f2
		badDev := devID
		badDev[idx*5] ^= 0x01
		if _, _, _, err := UnpackADIPBPure(pb493, badDev); err == nil {
			t.Fatalf("dev[%d] wrong device_id was not rejected by 0x52dc4 tag gate", idx)
		}

		tamperTag := append([]byte(nil), pb493...)
		tamperTag[len(tamperTag)-1] ^= 0x01
		if _, _, _, err := UnpackADIPBPure(tamperTag, devID); err == nil {
			t.Fatalf("dev[%d] tampered tag was not rejected", idx)
		}

		tamperBody := append([]byte(nil), pb493...)
		tamperBody[100] ^= 0x40
		if _, _, _, err := UnpackADIPBPure(tamperBody, devID); err == nil {
			t.Fatalf("dev[%d] tampered body was not rejected", idx)
		}

		tamperF2 := append([]byte(nil), pb493...)
		binary.BigEndian.PutUint32(tamperF2[4:8], 18)
		if _, _, _, err := UnpackADIPBPure(tamperF2, devID); err == nil {
			t.Fatalf("dev[%d] tampered f2 was not rejected", idx)
		}
	}
}

func TestAnyF2RealDump515(t *testing.T) {
	dir := os.Getenv("IOSSTORE_REAL_DUMP_DIR")
	if dir == "" {
		t.Skip("IOSSTORE_REAL_DUMP_DIR is unset")
	}
	t.Parallel()

	pb, err := os.ReadFile(filepath.Join(dir, "adi.pb"))
	if err != nil {
		t.Fatalf("read adi.pb: %v", err)
	}
	if len(pb) != 515 {
		t.Fatalf("expected 515B adi.pb, got %dB", len(pb))
	}
	devID, err := read16ByteDeviceID(filepath.Join(dir, "device_id"))
	if err != nil {
		t.Fatalf("read device_id: %v", err)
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
		t.Fatalf("decode want amd: %v", err)
	}
	wantAMDM, err := base64.StdEncoding.DecodeString(headers.AMDM)
	if err != nil {
		t.Fatalf("decode want amdm: %v", err)
	}

	gotAMD, gotAMDM, err := GenerateStoreAMDHeadersWithDeviceIDPure(pb, devID, meta.Timestamp)
	if err != nil {
		t.Fatalf("GenerateStoreAMDHeadersWithDeviceIDPure(515B): %v", err)
	}
	if !bytes.Equal(gotAMD, wantAMD) {
		t.Fatalf("515B X-Apple-AMD mismatch: got %x want %x", gotAMD, wantAMD)
	}
	if !bytes.Equal(gotAMDM, wantAMDM) {
		t.Fatalf("515B X-Apple-AMD-M mismatch: got %x want %x", gotAMDM, wantAMDM)
	}

	// Wrong device_id and tampered tag/body must fail.
	badDev := devID
	badDev[15] ^= 0x80
	if _, _, err := GenerateStoreAMDHeadersWithDeviceIDPure(pb, badDev, meta.Timestamp); err == nil {
		t.Fatal("515B wrong device_id was not rejected")
	}
	badTag := append([]byte(nil), pb...)
	badTag[len(badTag)-3] ^= 0x04
	if _, _, err := GenerateStoreAMDHeadersWithDeviceIDPure(badTag, devID, meta.Timestamp); err == nil {
		t.Fatal("515B tampered tag was not rejected")
	}
	badBody := append([]byte(nil), pb...)
	badBody[200] ^= 0x02
	if _, _, err := GenerateStoreAMDHeadersWithDeviceIDPure(badBody, devID, meta.Timestamp); err == nil {
		t.Fatal("515B tampered body was not rejected")
	}
	t.Logf("515B real dump verified: X-Apple-AMD 24/24B 0-diff, X-Apple-AMD-M 60/60B 0-diff")
}

func TestAnyF2RealDump508(t *testing.T) {
	dir := os.Getenv("IOSSTORE_REAL_508_DIR")
	if dir == "" {
		t.Skip("IOSSTORE_REAL_508_DIR is unset")
	}
	t.Parallel()

	pbPath := filepath.Join(dir, "vfs", "adi.pb")
	if _, err := os.Stat(pbPath); err != nil {
		pbPath = filepath.Join(dir, "adi.pb")
	}
	pb, err := os.ReadFile(pbPath)
	if err != nil {
		t.Fatalf("read 508B adi.pb: %v", err)
	}
	if len(pb) != 508 {
		t.Fatalf("expected 508B adi.pb, got %dB", len(pb))
	}
	if f2 := binary.BigEndian.Uint32(pb[4:8]); f2 != 32 {
		t.Fatalf("expected f2=32, got %d", f2)
	}
	devID, err := read16ByteDeviceID(filepath.Join(dir, "device_id"))
	if err != nil {
		t.Fatalf("read 508B device_id: %v", err)
	}

	const tsec = int64(1797901636)
	if _, _, _, err := UnpackADIPBPure(pb, devID); err != nil {
		t.Fatalf("508B UnpackADIPBPure: %v", err)
	}

	amd, amdm, err := GenerateStoreAMDHeadersWithDeviceIDPure(pb, devID, tsec)
	if err != nil {
		t.Fatalf("GenerateStoreAMDHeadersWithDeviceIDPure(508B): %v", err)
	}
	if len(amd) != 24 || len(amdm) != 60 {
		t.Fatalf("508B header lengths = (%d,%d), want (24,60)", len(amd), len(amdm))
	}
	wantPrefix := []byte{0, 0, 0, 4, 0, 0, 0, 16}
	if !bytes.Equal(amd[:8], wantPrefix) {
		t.Fatalf("508B AMD F=2 header prefix = %x, want %x", amd[:8], wantPrefix)
	}

	// Verify 30s TOTP rotation: AMD changes, AMD-M stays constant
	amdNext, amdmNext, err := GenerateStoreAMDHeadersWithDeviceIDPure(pb, devID, tsec+30)
	if err != nil {
		t.Fatalf("GenerateStoreAMDHeadersWithDeviceIDPure(508B, tsec+30): %v", err)
	}
	if !bytes.Equal(amdm, amdmNext) {
		t.Fatal("508B X-Apple-AMD-M changed across 30s window")
	}
	if bytes.Equal(amd, amdNext) {
		t.Fatal("508B X-Apple-AMD did not rotate across 30s window")
	}

	// Verify PureADIStoreClient & PureADIHeadersProviderFromFileWithDeviceID
	client, err := NewPureADIStoreClient(pbPath, devID)
	if err != nil {
		t.Fatalf("NewPureADIStoreClient(508B): %v", err)
	}
	hdrs, err := client.HeadersAt(tsec)
	if err != nil {
		t.Fatalf("client.HeadersAt(508B): %v", err)
	}
	if hdrs.AMD != base64.StdEncoding.EncodeToString(amd) || hdrs.AMDM != base64.StdEncoding.EncodeToString(amdm) {
		t.Fatal("PureADIStoreClient(508B) headers differ from GenerateStoreAMDHeadersWithDeviceIDPure")
	}

	// Negative checks
	badDev := devID
	badDev[7] ^= 0x01
	if _, _, _, err := UnpackADIPBPure(pb, badDev); err == nil {
		t.Fatal("508B wrong device_id was not rejected")
	}
	badTag := append([]byte(nil), pb...)
	badTag[len(badTag)-1] ^= 0x01
	if _, _, _, err := UnpackADIPBPure(badTag, devID); err == nil {
		t.Fatal("508B tampered tag was not rejected")
	}
	badBody := append([]byte(nil), pb...)
	badBody[120] ^= 0x10
	if _, _, _, err := UnpackADIPBPure(badBody, devID); err == nil {
		t.Fatal("508B tampered body was not rejected")
	}
	t.Logf("508B real state verified: AMD=%s AMDM=%s", hdrs.AMD, hdrs.AMDM)
}

func TestAnyF2ConcurrentSafety(t *testing.T) {
	t.Parallel()
	const tsec = int64(1797901636)

	type job struct {
		name      string
		pb        []byte
		devID     [16]byte
		expectErr bool
		wantAMD   []byte
		wantAMDM  []byte
	}
	var jobs []job

	// Always include negative/rejection jobs across multiple f2 layouts (16, 28, 40)
	for _, f2 := range []uint32{16, 28, 40} {
		var dev [16]byte
		for i := range dev {
			dev[i] = byte(int(f2) + i)
		}
		jobs = append(jobs, job{
			name:      "synth_reject",
			pb:        makeValidShapeADIPB(1, f2, 476+int(f2), byte(f2)),
			devID:     dev,
			expectErr: true,
		})
	}

	// Add 493B (f2=17) job if dump dir is available
	if dumpDir := resolveRealDumpDir(); dumpDir != "" {
		dev493 := [16]byte{'a', '1', 'b', '2', 'c', '3', 'd', '4', 'e', '5', 'f', '6', '0', '7', '1', '8'}
		pb493, _, _, _, _ := build493FromEndProvisioning(t, dumpDir, dev493)
		amd, amdm, err := GenerateStoreAMDHeadersWithDeviceIDPure(pb493, dev493, tsec)
		if err != nil {
			t.Fatalf("baseline 493B: %v", err)
		}
		jobs = append(jobs, job{name: "493B_f2_17", pb: pb493, devID: dev493, wantAMD: amd, wantAMDM: amdm})

		if pb515, err := os.ReadFile(filepath.Join(dumpDir, "adi.pb")); err == nil && len(pb515) == 515 {
			if dev515, err := read16ByteDeviceID(filepath.Join(dumpDir, "device_id")); err == nil {
				amd515, amdm515, err := GenerateStoreAMDHeadersWithDeviceIDPure(pb515, dev515, tsec)
				if err != nil {
					t.Fatalf("baseline 515B: %v", err)
				}
				jobs = append(jobs, job{name: "515B_f2_39", pb: pb515, devID: dev515, wantAMD: amd515, wantAMDM: amdm515})
			}
		}
	}

	// Add 508B (f2=32) job if local state dir is available
	dir508 := os.Getenv("IOSSTORE_REAL_508_DIR")
	if dir508 == "" {
		if home, err := os.UserHomeDir(); err == nil {
			cand := filepath.Join(home, ".iosstore-cli", "state", "adi")
			if _, err := os.Stat(filepath.Join(cand, "vfs", "adi.pb")); err == nil {
				dir508 = cand
			}
		}
	}
	if dir508 != "" {
		pb508, err1 := os.ReadFile(filepath.Join(dir508, "vfs", "adi.pb"))
		dev508, err2 := read16ByteDeviceID(filepath.Join(dir508, "device_id"))
		if err1 == nil && err2 == nil && len(pb508) == 508 {
			amd508, amdm508, err := GenerateStoreAMDHeadersWithDeviceIDPure(pb508, dev508, tsec)
			if err != nil {
				t.Fatalf("baseline 508B: %v", err)
			}
			jobs = append(jobs, job{name: "508B_f2_32", pb: pb508, devID: dev508, wantAMD: amd508, wantAMDM: amdm508})
		}
	}

	var wg sync.WaitGroup
	for _, j := range jobs {
		j := j
		for w := 0; w < 2; w++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for iter := 0; iter < 2; iter++ {
					amd, amdm, err := GenerateStoreAMDHeadersWithDeviceIDPure(j.pb, j.devID, tsec)
					if j.expectErr {
						if err == nil {
							t.Errorf("%s: expected error, got nil", j.name)
						}
						continue
					}
					if err != nil {
						t.Errorf("%s iter %d: unexpected error: %v", j.name, iter, err)
						return
					}
					if !bytes.Equal(amd, j.wantAMD) || !bytes.Equal(amdm, j.wantAMDM) {
						t.Errorf("%s iter %d: concurrent output mismatch", j.name, iter)
						return
					}
				}
			}()
		}
	}
	wg.Wait()
}
