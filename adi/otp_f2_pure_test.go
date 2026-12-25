package adi

import (
	"bytes"
	"crypto/cipher"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

// otpF2CoreN2FromRaw converts a raw provisioned N2[32] (as stored in the
// serialized adi.pb payload and consumed by ComputeAMDSync) into the whitened
// CoreADI object-base N2[32] consumed by ComputeOTPF2.
func otpF2CoreN2FromRaw(t *testing.T, rawN2 []byte) []byte {
	t.Helper()
	syncInit()
	if syncInitErr != nil {
		t.Fatalf("syncInit: %v", syncInitErr)
	}
	var data32 [otpF2KeyLen]byte
	copy(data32[:], rawN2)
	blk, err := syncNewCBC(syncStreamStoreCipher.Key)
	if err != nil {
		t.Fatalf("syncNewCBC: %v", err)
	}
	cipher.NewCBCDecrypter(blk, syncStreamStoreCipher.IV[:]).CryptBlocks(data32[:], data32[:])
	out := make([]byte, otpF2KeyLen)
	for i := range out {
		out[i] = data32[i] ^ otpF2N2Mask[i]
	}
	return out
}

// TestOTPF2PureMatchesAppleseumFixture verifies 24/24B agreement against the
// independent Appleseum provisioned fixture and 117/117B agreement between
// ComputeAMDSyncCoreADIPure (via ComputeOTPF2) and ComputeAMDSync.
func TestOTPF2PureMatchesAppleseumFixture(t *testing.T) {
	rawN2 := mustSyncHex(t, "N2", syncFixtureN2)
	n3 := mustSyncHex(t, "N3", syncFixtureN3)
	sim := mustSyncHex(t, "SIM", syncFixtureSIM)
	wantSRM := mustSyncHex(t, "SRM", syncFixtureSRM)
	coreN2 := otpF2CoreN2FromRaw(t, rawN2)

	wantEnv := wantSRM[:otpF2EnvelopeLen]
	x1 := OTPF2WindowX1(syncFixtureTime)

	got, err := ComputeOTPF2(coreN2, n3, syncFixtureTime)
	if err != nil {
		t.Fatalf("ComputeOTPF2: %v", err)
	}
	if !bytes.Equal(got, wantEnv) {
		t.Fatalf("ComputeOTPF2 mismatch:\n got %x\nwant %x", got, wantEnv)
	}

	fromX1, err := ComputeOTPF2FromX1(coreN2, n3, x1)
	if err != nil {
		t.Fatalf("ComputeOTPF2FromX1: %v", err)
	}
	if !bytes.Equal(fromX1, wantEnv) {
		t.Fatalf("ComputeOTPF2FromX1 mismatch:\n got %x\nwant %x", fromX1, wantEnv)
	}

	body, err := ComputeOTPF2BodyFromX1(coreN2, n3, x1)
	if err != nil {
		t.Fatalf("ComputeOTPF2BodyFromX1: %v", err)
	}
	if len(body) != otpF2BodyLen || !bytes.Equal(body, wantEnv[8:]) {
		t.Fatalf("ComputeOTPF2BodyFromX1 mismatch: got %x want %x", body, wantEnv[8:])
	}

	// Cross-check full 117-byte Sync SRM: CoreADI whitened path vs raw path.
	pad := bytes.Repeat([]byte{0x35}, 13)
	srmCore, err := ComputeAMDSyncCoreADIPure(coreN2, n3, sim, syncFixtureTime, bytes.NewReader(pad))
	if err != nil {
		t.Fatalf("ComputeAMDSyncCoreADIPure: %v", err)
	}
	if !bytes.Equal(srmCore, wantSRM) {
		t.Fatalf("ComputeAMDSyncCoreADIPure 117B mismatch:\n got %x\nwant %x", srmCore, wantSRM)
	}
}

func TestOTPF2PureTOTPWindowBoundary(t *testing.T) {
	rawN2 := mustSyncHex(t, "N2", syncFixtureN2)
	n3 := mustSyncHex(t, "N3", syncFixtureN3)
	wantSRM := mustSyncHex(t, "SRM", syncFixtureSRM)
	key := otpF2CoreN2FromRaw(t, rawN2)
	want := wantSRM[:otpF2EnvelopeLen]

	const window = syncFixtureTime / 30 // 56666666
	x1 := OTPF2WindowX1(syncFixtureTime)
	if got := OTPF2WindowX1(window*30 + 29); got != x1 {
		t.Fatalf("OTPF2WindowX1(window end) = %#x, want %#x", got, x1)
	}
	if got := OTPF2WindowX1(window*30 + 30); got != x1+1 {
		t.Fatalf("next window x1 = %#x, want %#x", got, x1+1)
	}
	// Python's // is floor division, including for negative timestamps.
	if got := OTPF2WindowX1(-1); got != 0x18e3f2bb {
		t.Fatalf("tsec -1 x1 = %#x", got)
	}

	for _, tsec := range []int64{window * 30, window*30 + 1, window*30 + 17, window*30 + 29} {
		got, err := ComputeOTPF2(key, n3, tsec)
		if err != nil {
			t.Fatalf("ComputeOTPF2(%d): %v", tsec, err)
		}
		if !bytes.Equal(got, want) {
			t.Errorf("same-window tsec=%d: got %x want %x", tsec, got, want)
		}
	}
	next, err := ComputeOTPF2(key, n3, window*30+30)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(next, want) {
		t.Error("next TOTP window did not change the envelope")
	}
	for _, tc := range []struct {
		tsec int64
		want int64
	}{{-1, -1}, {-30, -1}, {-31, -2}, {0, 0}, {29, 0}, {30, 1}} {
		if got := otpF2FloorDiv30(tc.tsec); got != tc.want {
			t.Errorf("floorDiv30(%d) = %d, want %d", tc.tsec, got, tc.want)
		}
	}
}

func TestOTPF2PureInputValidation(t *testing.T) {
	key := make([]byte, otpF2KeyLen)
	n3 := mustSyncHex(t, "N3", syncFixtureN3)
	for _, tc := range []struct {
		name string
		key  []byte
		n3   []byte
	}{
		{"nil", nil, nil},
		{"short key", key[:31], n3},
		{"long key", append(append([]byte(nil), key...), 0), n3},
		{"short n3", key, n3[:271]},
		{"long n3", key, append(append([]byte(nil), n3...), 0)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := []struct {
				name string
				call func() ([]byte, error)
			}{
				{"x1", func() ([]byte, error) { return ComputeOTPF2FromX1(tc.key, tc.n3, 0) }},
				{"time", func() ([]byte, error) { return ComputeOTPF2(tc.key, tc.n3, 0) }},
				{"body", func() ([]byte, error) { return ComputeOTPF2BodyFromX1(tc.key, tc.n3, 0) }},
			}
			for _, c := range calls {
				got, err := c.call()
				if err == nil || got != nil {
					t.Errorf("%s: got (%x, %v), want (nil, error)", c.name, got, err)
				}
			}
		})
	}
}

func TestOTPF2PureConcurrent(t *testing.T) {
	rawN2 := mustSyncHex(t, "N2", syncFixtureN2)
	n3 := mustSyncHex(t, "N3", syncFixtureN3)
	key := otpF2CoreN2FromRaw(t, rawN2)
	want := mustSyncHex(t, "SRM", syncFixtureSRM)[:otpF2EnvelopeLen]
	x1 := OTPF2WindowX1(syncFixtureTime)

	const workers = 8
	start := make(chan struct{})
	errs := make(chan error, workers)
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			<-start
			got, err := ComputeOTPF2FromX1(key, n3, x1)
			if err != nil {
				errs <- err
				return
			}
			if !bytes.Equal(got, want) {
				errs <- fmt.Errorf("worker %d: got %x want %x", id, got, want)
			}
		}(i)
	}
	close(start)
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
}

func TestOTPF2PureRealDumpsIfPresent(t *testing.T) {
	sim := mustSyncHex(t, "SIM", syncFixtureSIM)
	pad := bytes.Repeat([]byte{0x35}, 13)

	check := func(name, pbPath, didPath string) {
		pb, err := os.ReadFile(pbPath)
		if err != nil {
			t.Skipf("%s not present: %v", name, err)
			return
		}
		didBytes, err := os.ReadFile(didPath)
		if err != nil || len(didBytes) != 16 {
			t.Skipf("%s device_id not present: %v", name, err)
			return
		}
		var did [16]byte
		copy(did[:], didBytes)
		_, n2, n3, err := UnpackADIPBPure(pb, did)
		if err != nil {
			t.Fatalf("%s UnpackADIPBPure: %v", name, err)
		}
		env, err := ComputeOTPF2(n2[:], n3[:], syncFixtureTime)
		if err != nil {
			t.Fatalf("%s ComputeOTPF2: %v", name, err)
		}
		if len(env) != otpF2EnvelopeLen || hex.EncodeToString(env[:8]) != "0000000400000010" {
			t.Fatalf("%s unexpected envelope header: %x", name, env)
		}
		srm, err := ComputeAMDSyncCoreADIPure(n2[:], n3[:], sim, syncFixtureTime, bytes.NewReader(pad))
		if err != nil {
			t.Fatalf("%s ComputeAMDSyncCoreADIPure: %v", name, err)
		}
		if !bytes.Equal(srm[:24], env) {
			t.Fatalf("%s SRM window mismatch:\n got %x\nwant %x", name, srm[:24], env)
		}
	}

	if d := os.Getenv("IOSSTORE_REAL_DUMP_DIR"); d != "" {
		t.Run("real_515B", func(t *testing.T) {
			check("real_515B", filepath.Join(d, "adi.pb"), filepath.Join(d, "device_id"))
		})
	}
	if d := os.Getenv("IOSSTORE_REAL_508_DIR"); d != "" {
		t.Run("real_508B", func(t *testing.T) {
			check("real_508B", filepath.Join(d, "vfs", "adi.pb"), filepath.Join(d, "device_id"))
		})
	}
}
