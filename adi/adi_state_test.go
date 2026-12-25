package adi

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func fixedRandomEnv() *ShimEnvironment {
	return &ShimEnvironment{RandomFunc: func(out []byte) {
		seed := []byte{0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef}
		for i := range out {
			out[i] = seed[i%len(seed)]
		}
	}}
}

func TestCheckADI(t *testing.T) {
	if err := CheckADI("ctx", 0); err != nil {
		t.Fatalf("CheckADI(0) = %v", err)
	}
	cases := []struct {
		code int32
		desc string
	}{
		{-45001, "invalid parameters or missing initialization"},
		{-45002, "decipher failure"},
		{-45003, "invalid trust key"},
		{-45006, "ptm/tk mismatch with cpim"},
		{-45018, "invalid input header"},
		{-45019, "unknown ADI function"},
		{-45020, "invalid input data"},
		{-45025, "unknown provisioning session"},
		{-45026, "empty provisioning session"},
		{-45031, "malformed provisioning payload"},
		{-45032, "malformed provisioning payload"},
		{-45033, "malformed provisioning payload"},
		{-45036, "clock skew error"},
		{-45046, "empty hardware identifier"},
		{-45054, "filesystem or libc error"},
		{-45061, "machine is not provisioned"},
		{-45062, "not provisioned (cannot erase)"},
		{-45063, "provisioning session already pending"},
		{-45066, "provisioning session already consumed"},
		{-45075, "CoreADI library loading error"},
	}
	for _, tc := range cases {
		if got := ADIDescription(tc.code); got != tc.desc {
			t.Errorf("ADIDescription(%d) = %q, want %q", tc.code, got, tc.desc)
		}
		err := CheckADI("request Store OTP", tc.code)
		var adiErr *ADIError
		if !errors.As(err, &adiErr) {
			t.Fatalf("CheckADI(%d) = %v, want *ADIError", tc.code, err)
		}
		if adiErr.Code != tc.code || adiErr.Context != "request Store OTP" || adiErr.Description != tc.desc {
			t.Errorf("ADIError = %+v", adiErr)
		}
		wantMsg := "ADI request Store OTP: " + tc.desc + " (" + itoa(tc.code) + ")"
		if err.Error() != wantMsg {
			t.Errorf("error string = %q, want %q", err.Error(), wantMsg)
		}
	}
	// -45070 is not in the C++ table: it must map to the generic description,
	// not a fabricated constant.
	if got := ADIDescription(-45070); got != "unexpected CoreADI error" {
		t.Errorf("ADIDescription(-45070) = %q, want generic description", got)
	}
	err := CheckADI("op", -45070)
	if err == nil || err.Error() != "ADI op: unexpected CoreADI error (-45070)" {
		t.Errorf("CheckADI(-45070) = %v", err)
	}
	err = CheckADI("op", -123456)
	if err == nil || !strings.Contains(err.Error(), "unexpected CoreADI error") {
		t.Errorf("CheckADI(unknown) = %v", err)
	}
}

func itoa(v int32) string {
	if v == 0 {
		return "0"
	}
	neg := v < 0
	if neg {
		v = -v
	}
	var buf [12]byte
	i := len(buf)
	for v > 0 {
		i--
		buf[i] = byte('0' + v%10)
		v /= 10
	}
	if neg {
		i--
		buf[i] = '-'
	}
	return string(buf[i:])
}

func TestSessionTable(t *testing.T) {
	tab := NewSessionTable()
	id, err := tab.Allocate()
	if err != nil || id == 0 || tab.State(id) != SessionPending {
		t.Fatalf("Allocate = %d,%v state=%v", id, err, tab.State(id))
	}
	if err := tab.Begin(id); err == nil || !strings.Contains(err.Error(), "-45063") {
		t.Fatalf("Begin pending duplicate = %v, want -45063", err)
	}
	if err := tab.Begin(99); err != nil {
		t.Fatalf("Begin new = %v", err)
	}
	if err := tab.Destroy(99); err != nil {
		t.Fatalf("Destroy = %v", err)
	}
	if err := tab.Destroy(99); err == nil || !strings.Contains(err.Error(), "-45025") {
		t.Fatalf("Destroy unknown = %v, want -45025", err)
	}
	if err := tab.Destroy(0); err == nil || !strings.Contains(err.Error(), "-45026") {
		t.Fatalf("Destroy empty = %v, want -45026", err)
	}
	if err := tab.End(1234); err == nil || !strings.Contains(err.Error(), "-45025") {
		t.Fatalf("End unknown = %v, want -45025", err)
	}
	if err := tab.End(0); err == nil || !strings.Contains(err.Error(), "-45026") {
		t.Fatalf("End empty = %v, want -45026", err)
	}
	if err := tab.End(id); err != nil {
		t.Fatalf("End pending = %v", err)
	}
	if tab.State(id) != SessionConsumed {
		t.Fatalf("state after End = %v", tab.State(id))
	}
	if err := tab.End(id); err == nil || !strings.Contains(err.Error(), "-45066") {
		t.Fatalf("End consumed = %v, want -45066", err)
	}
	if err := tab.Begin(id); err == nil || !strings.Contains(err.Error(), "-45066") {
		t.Fatalf("Begin consumed = %v, want -45066", err)
	}
}

func TestLoadOrCreateDeviceID(t *testing.T) {
	env := fixedRandomEnv()
	stateDir := t.TempDir()
	id, err := LoadOrCreateDeviceID(stateDir, env)
	if err != nil {
		t.Fatalf("LoadOrCreateDeviceID: %v", err)
	}
	if id != "0123456789abcdef" {
		t.Fatalf("id = %q, want 0123456789abcdef", id)
	}
	path := filepath.Join(stateDir, "device_id")
	data, err := os.ReadFile(path)
	if err != nil || string(data) != id {
		t.Fatalf("device_id file = %q,%v", data, err)
	}
	st, err := os.Stat(path)
	if err != nil || st.Mode().Perm() != 0600 {
		t.Fatalf("device_id mode = %v,%v", st.Mode(), err)
	}
	dirSt, err := os.Stat(stateDir)
	if err != nil || dirSt.Mode().Perm() != 0700 {
		t.Fatalf("state dir mode = %v,%v", dirSt.Mode(), err)
	}
	// Reuse with surrounding whitespace and uppercase hex lowercases the result
	// without calling Random (RandomFunc would produce a different value).
	if err := os.WriteFile(path, []byte("  \u00a00123456789ABCDEF\n"), 0600); err != nil {
		t.Fatal(err)
	}
	env2 := &ShimEnvironment{RandomFunc: func(out []byte) {
		t.Fatal("Random must not be called when reusing a valid device_id")
	}}
	got, err := LoadOrCreateDeviceID(stateDir, env2)
	if err != nil || got != "0123456789abcdef" {
		t.Fatalf("reuse = %q,%v", got, err)
	}
	// Invalid stored value must be refused and left untouched.
	if err := os.WriteFile(path, []byte("not-hex!"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadOrCreateDeviceID(stateDir, env); err == nil ||
		!strings.Contains(err.Error(), "is invalid; refusing to overwrite") {
		t.Fatalf("invalid stored device_id err = %v", err)
	}
	after, _ := os.ReadFile(path)
	if string(after) != "not-hex!" {
		t.Fatalf("invalid device_id was overwritten: %q", after)
	}
	// Invalid UTF-8 is treated as a read failure (fs::read_to_string) and a new
	// identifier is generated and atomically installed.
	if err := os.WriteFile(path, []byte{0xff, 0xfe}, 0600); err != nil {
		t.Fatal(err)
	}
	got, err = LoadOrCreateDeviceID(stateDir, env)
	if err != nil || got != "0123456789abcdef" {
		t.Fatalf("regenerate after invalid UTF-8 = %q,%v", got, err)
	}
	// No leftover .partial files.
	entries, _ := os.ReadDir(stateDir)
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".partial") {
			t.Errorf("leftover temp file %s", e.Name())
		}
	}
	// Empty state directory maps to "adi"; trailing slash is preserved.
	if ADIStateDirectory("") != "adi" || ADIStateDirectory("/tmp/x") != "/tmp/x/adi" || ADIStateDirectory("/tmp/x/") != "/tmp/x/adi" {
		t.Fatal("ADIStateDirectory misbehaves")
	}
}

func TestDeviceIDRandomUsesEightBytes(t *testing.T) {
	env := &ShimEnvironment{RandomFunc: func(out []byte) {
		if len(out) != 8 {
			t.Fatalf("random buffer = %d, want 8", len(out))
		}
		copy(out, []byte{0xde, 0xad, 0xbe, 0xef, 0x00, 0x11, 0x22, 0x33})
	}}
	id, err := LoadOrCreateDeviceID(t.TempDir(), env)
	if err != nil {
		t.Fatal(err)
	}
	if id != "deadbeef00112233" {
		t.Fatalf("id = %q", id)
	}
}


func TestAmdProviderInterfaceCompiles(t *testing.T) {
	var _ AmdProvider = (*PureADIStoreClient)(nil)
}
