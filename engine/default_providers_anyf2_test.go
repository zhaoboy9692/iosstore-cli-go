package engine

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"testing"

	"iosstore/adi"
)

func TestDefaultAmdProviderFactoryLoads508PureWithoutCache(t *testing.T) {
	home, err := os.UserHomeDir()
	if err != nil {
		t.Skipf("resolve home: %v", err)
	}
	srcDir := filepath.Join(home, ".iosstore-cli", "state", "adi")
	pbBytes, err := os.ReadFile(filepath.Join(srcDir, "vfs", "adi.pb"))
	if err != nil {
		t.Skipf("508B adi.pb not present at %s: %v", srcDir, err)
	}
	devBytes, err := os.ReadFile(filepath.Join(srcDir, "device_id"))
	if err != nil || len(devBytes) != 16 {
		t.Skipf("508B device_id not present at %s: %v", srcDir, err)
	}
	if len(pbBytes) != 508 {
		t.Skipf("expected 508B adi.pb, got %dB", len(pbBytes))
	}

	// Copy only device_id and vfs/adi.pb (no .n123 cache) into an isolated temp stateDir,
	// and point HOME to an empty dir so no arm64 binary cache exists anywhere.
	stateDir := t.TempDir()
	emptyHome := t.TempDir()
	t.Setenv("HOME", emptyHome)

	if err := os.MkdirAll(filepath.Join(stateDir, "adi", "vfs"), 0o700); err != nil {
		t.Fatalf("mkdir vfs: %v", err)
	}
	if err := os.WriteFile(filepath.Join(stateDir, "adi", "device_id"), devBytes, 0o600); err != nil {
		t.Fatalf("write device_id: %v", err)
	}
	if err := os.WriteFile(filepath.Join(stateDir, "adi", "vfs", "adi.pb"), pbBytes, 0o600); err != nil {
		t.Fatalf("write adi.pb: %v", err)
	}

	provider, err := defaultAmdProviderFactory(stateDir)
	if err != nil {
		t.Fatalf("defaultAmdProviderFactory(508B, no arm64 cache) failed: %v", err)
	}
	pureClient, ok := provider.(*adi.PureADIStoreClient)
	if !ok {
		t.Fatalf("expected *adi.PureADIStoreClient (pure Go, no emulator fallback), got %T", provider)
	}

	const tsec = int64(1797901636)
	hdrs, err := pureClient.HeadersAt(tsec)
	if err != nil {
		t.Fatalf("pureClient.HeadersAt: %v", err)
	}
	if hdrs == nil {
		t.Fatal("pureClient.HeadersAt returned nil")
	}

	var devID [16]byte
	copy(devID[:], devBytes)
	wantAMD, wantAMDM, err := adi.GenerateStoreAMDHeadersWithDeviceIDPure(pbBytes, devID, tsec)
	if err != nil {
		t.Fatalf("GenerateStoreAMDHeadersWithDeviceIDPure: %v", err)
	}
	if hdrs.AMD != base64.StdEncoding.EncodeToString(wantAMD) {
		t.Fatalf("AMD mismatch: got %s want %s", hdrs.AMD, base64.StdEncoding.EncodeToString(wantAMD))
	}
	if hdrs.AMDM != base64.StdEncoding.EncodeToString(wantAMDM) {
		t.Fatalf("AMDM mismatch: got %s want %s", hdrs.AMDM, base64.StdEncoding.EncodeToString(wantAMDM))
	}

	// Also verify Headers() works at current time
	liveHdrs, err := provider.Headers()
	if err != nil {
		t.Fatalf("provider.Headers(): %v", err)
	}
	if liveHdrs == nil || liveHdrs.AMDM != hdrs.AMDM {
		t.Fatalf("provider.Headers() AMDM mismatch or nil")
	}
	t.Logf("defaultAmdProviderFactory loaded 508B purely in Go with HOME=%s (no arm64 cache): AMD=%s AMDM=%s", emptyHome, hdrs.AMD, hdrs.AMDM)
}
