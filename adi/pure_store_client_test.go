package adi

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
)

func testPureStoreClientWriteADIPB(t *testing.T, seed byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "adi.pb")
	if err := os.WriteFile(path, testPureProviderADIPB(t, seed), 0o600); err != nil {
		t.Fatalf("write adi.pb: %v", err)
	}
	return path
}

func testPureStoreClientDeviceID(seed byte) [16]byte {
	var id [16]byte
	for i := range id {
		id[i] = byte(seed) + byte(i)
	}
	return id
}

func TestPureADIStoreClientInterfaceSignature(t *testing.T) {
	t.Parallel()

	// Compile-time and reflection checks against AmdProvider (the exact
	// interface aliased by store.AmdProvider).
	iface := reflect.TypeOf((*AmdProvider)(nil)).Elem()
	clientType := reflect.TypeOf((*PureADIStoreClient)(nil))
	if !clientType.Implements(iface) {
		t.Fatal("PureADIStoreClient does not implement AmdProvider")
	}
	for i := 0; i < iface.NumMethod(); i++ {
		want := iface.Method(i)
		got, ok := clientType.MethodByName(want.Name)
		if !ok {
			t.Fatalf("PureADIStoreClient missing method %s", want.Name)
		}
		if got.Type.NumIn() != want.Type.NumIn()+1 {
			t.Errorf("method %s has %d params, want %d + receiver", want.Name, got.Type.NumIn()-1, want.Type.NumIn())
			continue
		}
		if got.Type.NumOut() != want.Type.NumOut() {
			t.Errorf("method %s has %d results, want %d", want.Name, got.Type.NumOut(), want.Type.NumOut())
			continue
		}
		for p := 0; p < want.Type.NumIn(); p++ {
			if got.Type.In(p+1) != want.Type.In(p) {
				t.Errorf("method %s param %d = %v, want %v", want.Name, p, got.Type.In(p+1), want.Type.In(p))
			}
		}
		for r := 0; r < want.Type.NumOut(); r++ {
			if got.Type.Out(r) != want.Type.Out(r) {
				t.Errorf("method %s result %d = %v, want %v", want.Name, r, got.Type.Out(r), want.Type.Out(r))
			}
		}
	}

	wantSignatures := map[string]string{
		"Headers":             "func(*adi.PureADIStoreClient) (*adi.AmdHeaders, error)",
		"StartProvisioning":   "func(*adi.PureADIStoreClient, []uint8) ([]uint8, uint32, error)",
		"EndProvisioning":     "func(*adi.PureADIStoreClient, uint32, []uint8, []uint8) error",
		"DestroyProvisioning": "func(*adi.PureADIStoreClient, uint32) error",
		"Synchronize":         "func(*adi.PureADIStoreClient, []uint8) ([]uint8, []uint8, error)",
		"EraseProvisioning":   "func(*adi.PureADIStoreClient) error",
		"DeviceID":            "func(*adi.PureADIStoreClient) [16]uint8",
		"ReloadFromDisk":      "func(*adi.PureADIStoreClient) error",
		"HeadersAt":           "func(*adi.PureADIStoreClient, int64) (*adi.AmdHeaders, error)",
		"AdiPBPath":           "func(*adi.PureADIStoreClient) string",
	}
	for name, want := range wantSignatures {
		m, ok := clientType.MethodByName(name)
		if !ok {
			t.Errorf("PureADIStoreClient missing extra method %s", name)
			continue
		}
		if got := m.Type.String(); got != want {
			t.Errorf("method %s type = %s, want %s", name, got, want)
		}
	}

	// Constructor rejects missing or malformed dumps eagerly.
	if _, err := NewPureADIStoreClient("", testPureStoreClientDeviceID(1)); err == nil {
		t.Error("NewPureADIStoreClient accepted empty path")
	}
	if _, err := NewPureADIStoreClient(filepath.Join(t.TempDir(), "missing.pb"), testPureStoreClientDeviceID(1)); err == nil {
		t.Error("NewPureADIStoreClient accepted missing adi.pb")
	}
	badPath := filepath.Join(t.TempDir(), "bad.pb")
	if err := os.WriteFile(badPath, make([]byte, pb515ADIPBLen-1), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := NewPureADIStoreClient(badPath, testPureStoreClientDeviceID(1)); err == nil {
		t.Error("NewPureADIStoreClient accepted malformed adi.pb")
	}

	// Nil receiver returns explicit errors rather than panicking.
	var nilClient *PureADIStoreClient
	if _, err := nilClient.Headers(); err == nil {
		t.Error("nil Headers returned nil error")
	}
	if _, err := nilClient.HeadersAt(0); err == nil {
		t.Error("nil HeadersAt returned nil error")
	}
	if _, _, err := nilClient.StartProvisioning([]byte{1}); err == nil {
		t.Error("nil StartProvisioning returned nil error")
	}
	if err := nilClient.EndProvisioning(1, nil, nil); err == nil {
		t.Error("nil EndProvisioning returned nil error")
	}
	if err := nilClient.DestroyProvisioning(1); err == nil {
		t.Error("nil DestroyProvisioning returned nil error")
	}
	if _, _, err := nilClient.Synchronize(nil); err == nil {
		t.Error("nil Synchronize returned nil error")
	}
	if err := nilClient.EraseProvisioning(); err == nil {
		t.Error("nil EraseProvisioning returned nil error")
	}
	if err := nilClient.ReloadFromDisk(); err == nil {
		t.Error("nil ReloadFromDisk returned nil error")
	}
	if err := nilClient.SetHooks(nil, nil); err == nil {
		t.Error("nil SetHooks returned nil error")
	}
}

func TestPureADIStoreClientHeadersAndDeviceID(t *testing.T) {
	t.Parallel()
	path := testPureStoreClientWriteADIPB(t, 7)
	wantID := testPureStoreClientDeviceID(9)
	client, err := NewPureADIStoreClient(path, wantID)
	if err != nil {
		t.Fatalf("NewPureADIStoreClient: %v", err)
	}
	if got := client.AdiPBPath(); got != path {
		t.Errorf("AdiPBPath = %q, want %q", got, path)
	}
	if got := client.DeviceID(); got != wantID {
		t.Errorf("DeviceID = %x, want %x", got, wantID)
	}
	// Mutating the returned copy must not affect the client.
	gotID := client.DeviceID()
	gotID[0] ^= 0xFF
	if again := client.DeviceID(); again != wantID {
		t.Error("DeviceID returned an aliased copy")
	}

	prov, err := NewPureADIHeadersProviderFromFile(path)
	if err != nil {
		t.Fatalf("NewPureADIHeadersProviderFromFile: %v", err)
	}
	for _, tsec := range []int64{0, 29, 30, 1700000010, 1797901636} {
		wantAMD, wantAMDM, err := prov.HeadersAt(tsec)
		if err != nil {
			t.Fatalf("provider HeadersAt(%d): %v", tsec, err)
		}
		got, err := client.HeadersAt(tsec)
		if err != nil {
			t.Fatalf("client HeadersAt(%d): %v", tsec, err)
		}
		if got == nil || got.AMD != wantAMD || got.AMDM != wantAMDM {
			t.Errorf("client HeadersAt(%d) mismatch: got %+v want {%s %s}", tsec, got, wantAMD, wantAMDM)
		}
	}

	t0 := time.Now().Unix()
	h, err := client.Headers()
	if err != nil {
		t.Fatalf("client Headers: %v", err)
	}
	t1 := time.Now().Unix()
	if h == nil || h.AMD == "" || h.AMDM == "" {
		t.Fatal("client Headers returned empty headers")
	}
	h0, err := client.HeadersAt(t0)
	if err != nil {
		t.Fatal(err)
	}
	h1, err := client.HeadersAt(t1)
	if err != nil {
		t.Fatal(err)
	}
	if h.AMDM != h0.AMDM || h.AMDM != h1.AMDM {
		t.Error("client Headers amdm disagrees with HeadersAt(now)")
	}
	if t0/30 == t1/30 && h.AMD != h0.AMD {
		t.Error("client Headers amd disagrees with HeadersAt(now) in same window")
	}
	rawAMD, err := base64.StdEncoding.DecodeString(h.AMD)
	if err != nil || len(rawAMD) != 24 {
		t.Errorf("decoded amd len=%d err=%v, want 24/nil", len(rawAMD), err)
	}
	rawAMDM, err := base64.StdEncoding.DecodeString(h.AMDM)
	if err != nil || len(rawAMDM) != 60 {
		t.Errorf("decoded amdm len=%d err=%v, want 60/nil", len(rawAMDM), err)
	}
}

func TestPureADIStoreClientMockHookLifecycle(t *testing.T) {
	t.Parallel()
	path := testPureStoreClientWriteADIPB(t, 11)
	deviceID := testPureStoreClientDeviceID(21)
	client, err := NewPureADIStoreClient(path, deviceID)
	if err != nil {
		t.Fatalf("NewPureADIStoreClient: %v", err)
	}

	// Without hooks, provisioning entry points return explicit errors.
	spim := []byte("mock-spim-challenge")
	if _, _, err := client.StartProvisioning(spim); err == nil || !strings.Contains(err.Error(), "StartProvisioning hook not configured") {
		t.Errorf("StartProvisioning without hook err = %v, want explicit hook error", err)
	}
	if err := client.EndProvisioning(1, []byte("ptm"), []byte("tk")); err == nil || !strings.Contains(err.Error(), "EndProvisioning hook not configured") {
		t.Errorf("EndProvisioning without hook err = %v, want explicit hook error", err)
	}
	if mid, srm, err := client.Synchronize([]byte("sim")); err == nil || mid != nil || srm != nil {
		t.Errorf("Synchronize = (%v, %v, %v), want explicit unsupported error", mid, srm, err)
	}

	type startCall struct {
		spim     []byte
		deviceID [16]byte
	}
	type endCall struct {
		session uint32
		ptm     []byte
		tk      []byte
	}
	var mu sync.Mutex
	var starts []startCall
	var ends []endCall
	var endErr error

	client.StartFunc = func(gotSPIM []byte, gotDeviceID [16]byte) (uint32, []byte, error) {
		mu.Lock()
		starts = append(starts, startCall{spim: append([]byte(nil), gotSPIM...), deviceID: gotDeviceID})
		mu.Unlock()
		return 0x1234ABCD, []byte("mock-cpim-bytes"), nil
	}
	client.EndFunc = func(session uint32, ptm, tk []byte) error {
		mu.Lock()
		ends = append(ends, endCall{session: session, ptm: append([]byte(nil), ptm...), tk: append([]byte(nil), tk...)})
		err := endErr
		mu.Unlock()
		return err
	}

	// Empty challenge is rejected before invoking the hook.
	if _, _, err := client.StartProvisioning(nil); err == nil {
		t.Error("StartProvisioning accepted empty spim")
	}
	mu.Lock()
	if len(starts) != 0 {
		t.Errorf("StartFunc called for empty spim: %d calls", len(starts))
	}
	mu.Unlock()

	// Full happy path: Start -> End.
	gotCPIM, gotSession, err := client.StartProvisioning(spim)
	if err != nil {
		t.Fatalf("StartProvisioning: %v", err)
	}
	if string(gotCPIM) != "mock-cpim-bytes" {
		t.Errorf("StartProvisioning cpim = %q", gotCPIM)
	}
	if gotSession != 0x1234ABCD {
		t.Errorf("StartProvisioning session = %#x, want %#x", gotSession, uint32(0x1234ABCD))
	}
	mu.Lock()
	if len(starts) != 1 || !bytes.Equal(starts[0].spim, spim) || starts[0].deviceID != deviceID {
		t.Errorf("StartFunc call = %+v, want spim/deviceID passed through", starts)
	}
	mu.Unlock()

	// Ending an unknown session fails without invoking the hook.
	if err := client.EndProvisioning(0xDEAD, []byte("ptm"), []byte("tk")); err == nil || !strings.Contains(err.Error(), "unknown provisioning session") {
		t.Errorf("EndProvisioning(unknown) err = %v", err)
	}

	// End hook failure keeps the session active.
	mu.Lock()
	endErr = errString("mock end failure")
	mu.Unlock()
	if err := client.EndProvisioning(gotSession, []byte("ptm"), []byte("tk")); err == nil || err.Error() != "mock end failure" {
		t.Errorf("EndProvisioning hook error = %v, want mock end failure", err)
	}
	if err := client.DestroyProvisioning(gotSession); err != nil {
		t.Errorf("DestroyProvisioning after failed EndProvisioning: %v", err)
	}
	if err := client.DestroyProvisioning(gotSession); err == nil {
		t.Error("second DestroyProvisioning succeeded, want unknown session error")
	}

	// Fresh session: End succeeds and removes the session exactly once.
	mu.Lock()
	endErr = nil
	mu.Unlock()
	if _, session2, err := client.StartProvisioning(spim); err != nil || session2 != gotSession {
		t.Fatalf("second StartProvisioning = session %#x err %v", session2, err)
	}
	ptm := []byte("mock-ptm-375")
	tk := []byte("mock-tk-16-bytes")
	if err := client.EndProvisioning(gotSession, ptm, tk); err != nil {
		t.Fatalf("EndProvisioning: %v", err)
	}
	mu.Lock()
	if len(ends) != 2 {
		t.Errorf("EndFunc call count = %d, want 2", len(ends))
	}
	last := ends[len(ends)-1]
	if last.session != gotSession || !bytes.Equal(last.ptm, ptm) || !bytes.Equal(last.tk, tk) {
		t.Errorf("EndFunc call = %+v, want session/ptm/tk", last)
	}
	mu.Unlock()
	if err := client.EndProvisioning(gotSession, ptm, tk); err == nil || !strings.Contains(err.Error(), "unknown provisioning session") {
		t.Errorf("EndProvisioning after completion err = %v, want unknown session", err)
	}

	// EraseProvisioning clears pending sessions.
	if _, s3, err := client.StartProvisioning(spim); err != nil {
		t.Fatalf("StartProvisioning before erase: %v", err)
	} else if err := client.EraseProvisioning(); err != nil {
		t.Fatalf("EraseProvisioning: %v", err)
	} else if err := client.EndProvisioning(s3, ptm, tk); err == nil {
		t.Error("EndProvisioning succeeded after EraseProvisioning")
	}

	// Hook failure on Start propagates and leaves no session behind.
	client.StartFunc = func([]byte, [16]byte) (uint32, []byte, error) {
		return 0x55, nil, errString("mock start failure")
	}
	if _, _, err := client.StartProvisioning(spim); err == nil || err.Error() != "mock start failure" {
		t.Errorf("StartProvisioning hook error = %v, want mock start failure", err)
	}

	// Invalid hook results are rejected.
	client.StartFunc = func([]byte, [16]byte) (uint32, []byte, error) { return 0, []byte("cpim"), nil }
	if _, _, err := client.StartProvisioning(spim); err == nil {
		t.Error("StartProvisioning accepted session 0")
	}
	client.StartFunc = func([]byte, [16]byte) (uint32, []byte, error) { return 7, nil, nil }
	if _, _, err := client.StartProvisioning(spim); err == nil {
		t.Error("StartProvisioning accepted empty cpim")
	}

	// SetHooks replaces/clears hooks.
	if err := client.SetHooks(nil, nil); err != nil {
		t.Fatalf("SetHooks(nil,nil): %v", err)
	}
	if _, _, err := client.StartProvisioning(spim); err == nil || !strings.Contains(err.Error(), "hook not configured") {
		t.Errorf("StartProvisioning after clearing hooks err = %v", err)
	}
	if err := client.SetHooks(func(spim []byte, id [16]byte) (uint32, []byte, error) {
		return 2, []byte("cpim"), nil
	}, nil); err != nil {
		t.Fatalf("SetHooks(start): %v", err)
	}
	if _, session, err := client.StartProvisioning(spim); err != nil || session != 2 {
		t.Errorf("StartProvisioning after SetHooks = session %d err %v", session, err)
	}
}

type errString string

func (e errString) Error() string { return string(e) }

func TestPureADIStoreClientConcurrentSafety(t *testing.T) {
	t.Parallel()
	path := testPureStoreClientWriteADIPB(t, 13)
	deviceID := testPureStoreClientDeviceID(31)
	client, err := NewPureADIStoreClient(path, deviceID)
	if err != nil {
		t.Fatalf("NewPureADIStoreClient: %v", err)
	}
	prov, err := NewPureADIHeadersProviderFromFile(path)
	if err != nil {
		t.Fatal(err)
	}
	baseline, err := client.HeadersAt(1700000010)
	if err != nil {
		t.Fatal(err)
	}
	wantAMD, wantAMDM, err := prov.HeadersAt(1700000010)
	if err != nil {
		t.Fatal(err)
	}
	if baseline.AMD != wantAMD || baseline.AMDM != wantAMDM {
		t.Fatal("baseline headers mismatch")
	}

	var seqMu sync.Mutex
	nextSession := uint32(1000)
	client.StartFunc = func(spim []byte, id [16]byte) (uint32, []byte, error) {
		if id != deviceID {
			return 0, nil, errString("device id mismatch")
		}
		// Re-entering Headers from a hook must not deadlock.
		if _, err := client.Headers(); err != nil {
			return 0, nil, err
		}
		seqMu.Lock()
		nextSession++
		session := nextSession
		seqMu.Unlock()
		return session, []byte("cpim"), nil
	}
	client.EndFunc = func(session uint32, ptm, tk []byte) error {
		if session < 1000 {
			return errString("unexpected session")
		}
		return nil
	}

	const workers = 8
	const iterations = 10
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		i := i
		wg.Add(1)
		go func() {
			defer wg.Done()
			for iter := 0; iter < iterations; iter++ {
				switch (i + iter) % 4 {
				case 0:
					h, err := client.HeadersAt(1700000010)
					if err != nil {
						t.Errorf("HeadersAt: %v", err)
						return
					}
					if h.AMD != baseline.AMD || h.AMDM != baseline.AMDM {
						t.Errorf("HeadersAt mismatch under concurrency")
						return
					}
				case 1:
					if h, err := client.Headers(); err != nil || h == nil || h.AMD == "" || h.AMDM == "" {
						t.Errorf("Headers: %v %+v", err, h)
						return
					}
				case 2:
					if id := client.DeviceID(); id != deviceID {
						t.Errorf("DeviceID mismatch under concurrency")
						return
					}
					if got := client.AdiPBPath(); got != path {
						t.Errorf("AdiPBPath mismatch under concurrency")
						return
					}
				case 3:
					cpim, session, err := client.StartProvisioning([]byte("spim"))
					if err != nil {
						t.Errorf("StartProvisioning: %v", err)
						return
					}
					if err := client.EndProvisioning(session, []byte("ptm"), []byte("tk")); err != nil {
						t.Errorf("EndProvisioning: %v", err)
						return
					}
					if len(cpim) == 0 || session < 1000 {
						t.Errorf("unexpected provisioning result")
						return
					}
				}
			}
		}()
	}
	// Concurrent reloads from disk while readers and provisioning run.
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for iter := 0; iter < iterations; iter++ {
				if err := client.ReloadFromDisk(); err != nil {
					t.Errorf("ReloadFromDisk: %v", err)
					return
				}
			}
		}()
	}
	wg.Wait()

	// A failed reload must retain the last valid cached provider.
	if err := os.WriteFile(path, []byte("corrupt"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := client.ReloadFromDisk(); err == nil {
		t.Error("ReloadFromDisk accepted corrupt adi.pb")
	}
	after, err := client.HeadersAt(1700000010)
	if err != nil {
		t.Fatalf("HeadersAt after failed reload: %v", err)
	}
	if after.AMD != baseline.AMD || after.AMDM != baseline.AMDM {
		t.Error("failed ReloadFromDisk changed cached provider")
	}
	if err := client.EraseProvisioning(); err != nil {
		t.Errorf("EraseProvisioning: %v", err)
	}
}

func TestPureADIStoreClientEraseProvisioningClearsProviderAndDisk(t *testing.T) {
	t.Parallel()
	path := testPureStoreClientWriteADIPB(t, 19)
	n123Path := path + ".n123"
	if err := os.WriteFile(n123Path, make([]byte, pb515N1Len+pb515N2Len+pb515N3Len), 0o600); err != nil {
		t.Fatalf("write .n123: %v", err)
	}
	client, err := NewPureADIStoreClient(path, testPureStoreClientDeviceID(41))
	if err != nil {
		t.Fatalf("NewPureADIStoreClient: %v", err)
	}
	if h, err := client.Headers(); err != nil || h == nil {
		t.Fatalf("Headers before erase = (%v, %v), want non-nil headers", h, err)
	}

	if err := client.EraseProvisioning(); err != nil {
		t.Fatalf("EraseProvisioning: %v", err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Errorf("expected %s to be removed, stat err=%v", path, err)
	}
	if _, err := os.Stat(n123Path); !os.IsNotExist(err) {
		t.Errorf("expected %s to be removed, stat err=%v", n123Path, err)
	}
	// After erasing, Headers() must report unprovisioned (nil, nil) instead of serving stale headers.
	if h, err := client.Headers(); err != nil || h != nil {
		t.Fatalf("Headers after erase = (%v, %v), want (nil, nil)", h, err)
	}
	// Second EraseProvisioning is idempotent when files are already absent.
	if err := client.EraseProvisioning(); err != nil {
		t.Fatalf("second EraseProvisioning: %v", err)
	}
}

func TestPureADIStoreClientRealDump(t *testing.T) {
	dir := os.Getenv("IOSSTORE_REAL_DUMP_DIR")
	if dir == "" {
		t.Skip("IOSSTORE_REAL_DUMP_DIR is unset")
	}
	t.Logf("IOSSTORE_REAL_DUMP_DIR=%s", dir)

	client, err := NewPureADIStoreClient(filepath.Join(dir, "adi.pb"), [16]byte{})
	if err != nil {
		t.Fatalf("NewPureADIStoreClient: %v", err)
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

	got, err := client.HeadersAt(meta.Timestamp)
	if err != nil {
		t.Fatalf("HeadersAt(%d): %v", meta.Timestamp, err)
	}
	if got == nil {
		t.Fatalf("HeadersAt(%d) returned nil headers", meta.Timestamp)
	}
	// Strict exact string equality against the recorded headers.
	if got.AMD != headers.AMD {
		t.Errorf("X-Apple-AMD mismatch at tsec=%d: got %q want %q", meta.Timestamp, got.AMD, headers.AMD)
	}
	if got.AMDM != headers.AMDM {
		t.Errorf("X-Apple-AMD-M mismatch at tsec=%d: got %q want %q", meta.Timestamp, got.AMDM, headers.AMDM)
	}
	rawAMD, err := base64.StdEncoding.DecodeString(got.AMD)
	if err != nil || len(rawAMD) != 24 {
		t.Errorf("decoded amd len=%d err=%v, want 24/nil", len(rawAMD), err)
	}
	rawAMDM, err := base64.StdEncoding.DecodeString(got.AMDM)
	if err != nil || len(rawAMDM) != 60 {
		t.Errorf("decoded amdm len=%d err=%v, want 60/nil", len(rawAMDM), err)
	}

	// Headers() against live wall clock must also produce well-formed headers.
	live, err := client.Headers()
	if err != nil {
		t.Fatalf("Headers: %v", err)
	}
	if live == nil || live.AMD == "" || live.AMDM == "" {
		t.Fatal("Headers returned empty header pair")
	}
	if _, err := base64.StdEncoding.DecodeString(live.AMD); err != nil {
		t.Errorf("live amd not valid base64: %v", err)
	}
	if _, err := base64.StdEncoding.DecodeString(live.AMDM); err != nil {
		t.Errorf("live amdm not valid base64: %v", err)
	}
	t.Logf("real dump verified through PureADIStoreClient: HeadersAt(%d) matches amd and amdm 100%%", meta.Timestamp)
}
