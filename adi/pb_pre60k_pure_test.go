package adi

import (
	"bytes"
	"encoding/base64"
	"os"
	"path/filepath"
	"testing"
)

func TestRunPre60kPure515B(t *testing.T) {
	pb, err := os.ReadFile("/tmp/adi_real_dump/adi.pb")
	if err != nil {
		t.Skipf("real 515B dump not present: %v", err)
	}
	devRaw, err := os.ReadFile("/tmp/adi_real_dump/device_id")
	if err != nil || len(devRaw) != 16 {
		t.Skipf("real 515B device_id not present: %v", err)
	}
	var dev [16]byte
	copy(dev[:], devRaw)

	kL3, err := deriveADIPBKL3Pure(pb, dev)
	if err != nil {
		t.Fatalf("deriveADIPBKL3Pure(515B) failed: %v", err)
	}
	if kL3 != adipbRefKL3 {
		t.Fatalf("515B K_L3 = %x, want %x", kL3, adipbRefKL3)
	}

	plain, err := decryptADIPBBody(pb, kL3)
	if err != nil {
		t.Fatalf("decryptADIPBBody: %v", err)
	}
	n1, n2, n3, err := UnpackPlainSer432Pure(plain[:])
	if err != nil {
		t.Fatalf("UnpackPlainSer432Pure: %v", err)
	}
	wantN1, wantN2, wantN3, err := UnpackADIPB515Pure(pb)
	if err != nil {
		t.Fatalf("UnpackADIPB515Pure: %v", err)
	}
	if !bytes.Equal(n1[:], wantN1[:]) || !bytes.Equal(n2[:], wantN2[:]) || !bytes.Equal(n3[:], wantN3[:]) {
		t.Fatalf("515B N1/N2/N3 mismatch against UnpackADIPB515Pure")
	}
}

func TestRunPre60kPure508B(t *testing.T) {
	home, err := os.UserHomeDir()
	if err != nil {
		t.Skip(err)
	}
	pb, err := os.ReadFile(filepath.Join(home, ".iosstore-cli/state/adi/vfs/adi.pb"))
	if err != nil {
		t.Skipf("real 508B state not present: %v", err)
	}
	devRaw, err := os.ReadFile(filepath.Join(home, ".iosstore-cli/state/adi/device_id"))
	if err != nil || len(devRaw) != 16 {
		t.Skipf("real 508B device_id not present: %v", err)
	}
	var dev [16]byte
	copy(dev[:], devRaw)

	kL3, err := deriveADIPBKL3Pure(pb, dev)
	if err != nil {
		t.Fatalf("deriveADIPBKL3Pure(508B) failed: %v", err)
	}
	plain, err := decryptADIPBBody(pb, kL3)
	if err != nil {
		t.Fatalf("decryptADIPBBody(508B): %v", err)
	}
	n1, n2, n3, err := UnpackPlainSer432Pure(plain[:])
	if err != nil {
		t.Fatalf("UnpackPlainSer432Pure(508B): %v", err)
	}
	mid := ComputeMID(n1[:], pb515Pre60, pb515MIDTables)
	otp, err := ComputeOTPF2(n2[:], n3[:], 1797901636)
	if err != nil {
		t.Fatalf("ComputeOTPF2: %v", err)
	}
	t.Logf("508B MID=%s", base64.StdEncoding.EncodeToString(mid))
	t.Logf("508B OTP=%s", base64.StdEncoding.EncodeToString(otp))
}

func TestRunPre60kPureRejectsInvalid(t *testing.T) {
	pb, err := os.ReadFile("/tmp/adi_real_dump/adi.pb")
	if err != nil {
		t.Skipf("real 515B dump not present: %v", err)
	}
	devRaw, err := os.ReadFile("/tmp/adi_real_dump/device_id")
	if err != nil || len(devRaw) != 16 {
		t.Skipf("real 515B device_id not present: %v", err)
	}
	var dev [16]byte
	copy(dev[:], devRaw)

	// Wrong device_id
	badDev := dev
	badDev[0] ^= 0x01
	if _, err := deriveADIPBKL3Pure(pb, badDev); err == nil {
		t.Fatalf("expected error on wrong device_id, got nil")
	}

	// Tampered adi.pb byte
	badPB := append([]byte(nil), pb...)
	badPB[len(badPB)-1] ^= 0x80
	if _, err := deriveADIPBKL3Pure(badPB, dev); err == nil {
		t.Fatalf("expected error on tampered adi.pb, got nil")
	}

	// Out-of-range length
	if _, err := deriveADIPBKL3Pure(make([]byte, 400), dev); err == nil {
		t.Fatalf("expected error on 400B adi.pb, got nil")
	}
}
