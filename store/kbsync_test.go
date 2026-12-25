package store

import (
	"errors"
	"strings"
	"testing"

	"iosstore/core"
)

func kbsyncTestBagXML() []byte {
	bag := core.PlistDictValue(
		core.PlistMember{
			Key: "urlBag",
			Value: core.PlistDictValue(
				core.PlistMember{Key: "volumeStoreDownloadProduct", Value: core.PlistStringValue(storeEntDownloadURL)},
				core.PlistMember{Key: "redownloadProduct", Value: core.PlistStringValue(storeRedownloadURL)},
				core.PlistMember{Key: "updateProduct", Value: core.PlistStringValue(storeUpdateURL)},
			),
		},
	)
	raw, _ := bag.ToXML()
	return raw
}

func kbsyncTestSongPlist(appID int64, version, pkgURL string) []byte {
	resp := core.PlistDictValue(
		core.PlistMember{
			Key: "songList",
			Value: core.PlistArrayValue(
				core.PlistDictValue(
					core.PlistMember{Key: "URL", Value: core.PlistStringValue(pkgURL)},
					core.PlistMember{
						Key: "metadata",
						Value: core.PlistDictValue(
							core.PlistMember{Key: "itemId", Value: core.PlistIntValue(appID)},
							core.PlistMember{Key: "softwareVersionBundleId", Value: core.PlistStringValue("com.example.test")},
							core.PlistMember{Key: "softwareVersionExternalIdentifier", Value: core.PlistStringValue(version)},
						),
					},
				),
			),
		},
	)
	raw, _ := resp.ToXML()
	return raw
}

func kbsyncTestFailurePlist(code string) []byte {
	resp := core.PlistDictValue(
		core.PlistMember{Key: "failureType", Value: core.PlistStringValue(code)},
	)
	raw, _ := resp.ToXML()
	return raw
}

func extractKbsyncFromRequest(t *testing.T, req Request) string {
	t.Helper()
	p, err := core.ParsePlist(req.Body)
	if err != nil {
		t.Fatalf("parse ent/download request plist: %v", err)
	}
	v, ok := plistGet(p, "kbsync")
	if !ok {
		t.Fatal("ent/download request missing kbsync field")
	}
	s, ok := v.AsString()
	if !ok {
		t.Fatal("ent/download kbsync field is not a string")
	}
	return s
}

func TestSetDefaultKbsyncGeneratorAndOpenClient(t *testing.T) {
	t.Cleanup(func() { SetDefaultKbsyncGenerator(nil) })
	core.SetConfig(core.EngineConfig{
		StateDir:    t.TempDir(),
		CacheDir:    t.TempDir(),
		HardwareMAC: "02:11:22:33:44:55",
	})

	// Default is nil.
	SetDefaultKbsyncGenerator(nil)
	t.Setenv("IOSSTORE_NO_KBSYNC", "")
	c1, err := OpenDownloadProductClient(t.TempDir(), nil)
	if err != nil {
		t.Fatalf("OpenDownloadProductClient(nil default): %v", err)
	}
	if c1.kbsyncGenerator != nil {
		t.Fatal("expected nil kbsyncGenerator by default")
	}

	// Registering a default generator wires it into OpenDownloadProductClient.
	called := false
	SetDefaultKbsyncGenerator(func(hw HardwareID, dsid uint64) ([]byte, error) {
		called = true
		return []byte{0x01, 0x02}, nil
	})
	c2, err := OpenDownloadProductClient(t.TempDir(), nil)
	if err != nil {
		t.Fatalf("OpenDownloadProductClient(with default): %v", err)
	}
	if c2.kbsyncGenerator == nil {
		t.Fatal("expected default kbsyncGenerator to be wired into OpenDownloadProductClient")
	}
	blob, err := c2.kbsyncGenerator(HardwareID{}, 42)
	if err != nil || !called || len(blob) != 2 {
		t.Fatalf("default kbsyncGenerator invocation = (%x, %v, called=%v)", blob, err, called)
	}

	// IOSSTORE_NO_KBSYNC disables default generator wiring.
	t.Setenv("IOSSTORE_NO_KBSYNC", "1")
	c3, err := OpenDownloadProductClient(t.TempDir(), nil)
	if err != nil {
		t.Fatalf("OpenDownloadProductClient(IOSSTORE_NO_KBSYNC=1): %v", err)
	}
	if c3.kbsyncGenerator != nil {
		t.Fatal("expected IOSSTORE_NO_KBSYNC=1 to skip default kbsyncGenerator")
	}
}

func TestKbsyncCacheHitPersistenceAndGeneratorInvocation(t *testing.T) {
	dir := t.TempDir()
	creds, err := NewFileCredentials(dir, "test-pass")
	if err != nil {
		t.Fatalf("NewFileCredentials: %v", err)
	}
	defer creds.Close()

	hw := HardwareID{0x11, 0x22, 0x33, 0x44, 0x55, 0x66}
	account := Account{
		DirectoryServicesID: "123456789",
		StoreFront:          "143441-1,29",
		PasswordToken:       "tok-abc",
	}
	app := App{ID: 424242}
	const version = "8600001"
	wantBlob := []byte("pure-kbsync-blob-v1")
	wantB64 := core.Base64Encode(wantBlob)

	genCalls := 0
	var seenKbsync []string
	sender := func(req Request) (Response, error) {
		u := req.URL.String()
		if strings.Contains(u, "init.itunes.apple.com/bag.xml") {
			return Response{Status: 200, Body: kbsyncTestBagXML()}, nil
		}
		if strings.HasPrefix(u, storeEntDownloadURL) {
			seenKbsync = append(seenKbsync, extractKbsyncFromRequest(t, req))
			return Response{Status: 200, Body: kbsyncTestSongPlist(app.ID, version, "https://example.invalid/app.ipa")}, nil
		}
		t.Fatalf("unexpected request URL: %s", u)
		return Response{}, nil
	}
	gen := func(gotHW HardwareID, gotDSID uint64) ([]byte, error) {
		genCalls++
		if gotHW != hw || gotDSID != 123456789 {
			t.Errorf("generator args = (%x, %d), want (%x, 123456789)", gotHW, gotDSID, hw)
		}
		return append([]byte(nil), wantBlob...), nil
	}

	c1 := NewDownloadProductClientWithSender(hw, sender).WithCredentialStore(creds).WithKbsyncGenerator(gen)
	// 1. Cold miss -> invokes generator, caches in memory and credential store.
	resp1, err := c1.SendProductForPlatformWithMode(account, app, version, PlatformIPhone, true, nil)
	if err != nil {
		t.Fatalf("first SendProduct: %v", err)
	}
	if len(resp1.Data.Items) != 1 || resp1.Data.Items[0].URL != "https://example.invalid/app.ipa" {
		t.Fatalf("unexpected resp1: %+v", resp1)
	}
	if genCalls != 1 {
		t.Fatalf("genCalls after cold miss = %d, want 1", genCalls)
	}

	// 2. Warm in-memory cache hit on same client -> generator not called again.
	if _, err := c1.SendProductForPlatformWithMode(account, app, version, PlatformIPhone, true, nil); err != nil {
		t.Fatalf("second SendProduct (memory cache): %v", err)
	}
	if genCalls != 1 {
		t.Fatalf("genCalls after in-memory hit = %d, want 1", genCalls)
	}

	// 3. New client with empty memory cache hits persisted CredentialStore (kbsync-v1).
	c2 := NewDownloadProductClientWithSender(hw, sender).WithCredentialStore(creds).WithKbsyncGenerator(gen)
	if _, err := c2.SendProductForPlatformWithMode(account, app, version, PlatformIPhone, true, nil); err != nil {
		t.Fatalf("third SendProduct (persisted cache): %v", err)
	}
	if genCalls != 1 {
		t.Fatalf("genCalls after persisted cache hit = %d, want 1", genCalls)
	}
	if len(seenKbsync) != 3 {
		t.Fatalf("seenKbsync count = %d, want 3", len(seenKbsync))
	}
	for i, got := range seenKbsync {
		if got != wantB64 {
			t.Errorf("request[%d] kbsync = %q, want %q", i, got, wantB64)
		}
	}
}

func TestKbsyncCacheInvalidationAndRegeneration(t *testing.T) {
	dir := t.TempDir()
	creds, err := NewFileCredentials(dir, "test-pass")
	if err != nil {
		t.Fatalf("NewFileCredentials: %v", err)
	}
	defer creds.Close()

	hw := HardwareID{0x01, 0x02, 0x03, 0x04, 0x05, 0x06}
	account := Account{
		DirectoryServicesID: "987654321",
		StoreFront:          "143441-1,29",
		PasswordToken:       "tok-xyz",
	}
	app := App{ID: 7777}
	const version = "1001"
	staleB64 := core.Base64Encode([]byte("stale-kbsync"))
	freshBlob := []byte("fresh-kbsync-v2")
	freshB64 := core.Base64Encode(freshBlob)

	// Pre-populate stale kbsync-v1 in credential store.
	if err := creds.Set(KbsyncCacheKey, []byte(encodeKbsyncEntry(987654321, GuidFor(hw), staleB64))); err != nil {
		t.Fatalf("seed stale kbsync: %v", err)
	}

	genCalls := 0
	var entSeen []string
	sender := func(req Request) (Response, error) {
		u := req.URL.String()
		if strings.Contains(u, "init.itunes.apple.com/bag.xml") {
			return Response{Status: 200, Body: kbsyncTestBagXML()}, nil
		}
		if strings.HasPrefix(u, storeEntDownloadURL) {
			kb := extractKbsyncFromRequest(t, req)
			entSeen = append(entSeen, kb)
			if kb == staleB64 {
				// Non-account error triggers cache invalidation + regeneration.
				return Response{Status: 200, Body: kbsyncTestFailurePlist("5000")}, nil
			}
			return Response{Status: 200, Body: kbsyncTestSongPlist(app.ID, version, "https://example.invalid/fresh.ipa")}, nil
		}
		t.Fatalf("unexpected request URL: %s", u)
		return Response{}, nil
	}

	c := NewDownloadProductClientWithSender(hw, sender).
		WithCredentialStore(creds).
		WithKbsyncGenerator(func(HardwareID, uint64) ([]byte, error) {
			genCalls++
			return append([]byte(nil), freshBlob...), nil
		})

	resp, err := c.SendProductForPlatformWithMode(account, app, version, PlatformIPhone, true, nil)
	if err != nil {
		t.Fatalf("SendProduct after stale invalidation: %v", err)
	}
	if len(resp.Data.Items) != 1 || resp.Data.Items[0].URL != "https://example.invalid/fresh.ipa" {
		t.Fatalf("unexpected resp: %+v", resp)
	}
	if genCalls != 1 {
		t.Fatalf("genCalls = %d, want 1", genCalls)
	}
	if len(entSeen) != 2 || entSeen[0] != staleB64 || entSeen[1] != freshB64 {
		t.Fatalf("entSeen = %v, want [%s, %s]", entSeen, staleB64, freshB64)
	}
	// Verify persisted cache was updated to freshB64.
	saved, ok, err := creds.Get(KbsyncCacheKey)
	if err != nil || !ok {
		t.Fatalf("creds.Get(kbsync-v1) = (%v, %v)", ok, err)
	}
	entry, ok := decodeKbsyncEntry(saved)
	if !ok || entry.data != freshB64 {
		t.Fatalf("persisted kbsync entry = %+v (ok=%v), want data=%q", entry, ok, freshB64)
	}
}

func TestKbsyncLicenseRequiredCachesBlobAndPreservesCacheOnAccountErrors(t *testing.T) {
	dir := t.TempDir()
	creds, err := NewFileCredentials(dir, "test-pass")
	if err != nil {
		t.Fatalf("NewFileCredentials: %v", err)
	}
	defer creds.Close()

	hw := HardwareID{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff}
	account := Account{
		DirectoryServicesID: "555555",
		StoreFront:          "143441-1,29",
		PasswordToken:       "tok-555",
	}
	app := App{ID: 8888}
	const version = "2002"
	blob := []byte("valid-kbsync-for-license-check")
	wantB64 := core.Base64Encode(blob)

	genCalls := 0
	failCode := "9610" // LicenseRequired
	sender := func(req Request) (Response, error) {
		u := req.URL.String()
		if strings.Contains(u, "init.itunes.apple.com/bag.xml") {
			return Response{Status: 200, Body: kbsyncTestBagXML()}, nil
		}
		if strings.HasPrefix(u, storeEntDownloadURL) {
			return Response{Status: 200, Body: kbsyncTestFailurePlist(failCode)}, nil
		}
		t.Fatalf("unexpected request URL: %s", u)
		return Response{}, nil
	}

	c := NewDownloadProductClientWithSender(hw, sender).
		WithCredentialStore(creds).
		WithKbsyncGenerator(func(HardwareID, uint64) ([]byte, error) {
			genCalls++
			return append([]byte(nil), blob...), nil
		})

	// 1. Cold miss + LicenseRequired (9610) -> returns LicenseRequired AND caches blob.
	_, err = c.SendProductForPlatformWithMode(account, app, version, PlatformIPhone, true, nil)
	if err == nil || !core.ToError(err).HasKind(core.ErrorKindLicenseRequired) {
		t.Fatalf("expected ErrorKindLicenseRequired, got %v", err)
	}
	if genCalls != 1 {
		t.Fatalf("genCalls = %d, want 1", genCalls)
	}
	saved, ok, err := creds.Get(KbsyncCacheKey)
	if err != nil || !ok {
		t.Fatalf("expected kbsync to be cached on LicenseRequired")
	}
	if entry, ok := decodeKbsyncEntry(saved); !ok || entry.data != wantB64 {
		t.Fatalf("cached entry = %+v (ok=%v), want %q", entry, ok, wantB64)
	}

	// 2. Subsequent PasswordTokenExpired (2034) on cached kbsync must NOT invalidate cache or re-run generator.
	failCode = "2034"
	_, err = c.SendProductForPlatformWithMode(account, app, version, PlatformIPhone, true, nil)
	if err == nil || !core.ToError(err).HasKind(core.ErrorKindPasswordTokenExpired) {
		t.Fatalf("expected ErrorKindPasswordTokenExpired, got %v", err)
	}
	if genCalls != 1 {
		t.Fatalf("genCalls after account error on cached kbsync = %d, want 1", genCalls)
	}
	if _, ok, err := creds.Get(KbsyncCacheKey); err != nil || !ok {
		t.Fatal("account error unexpectedly evicted valid cached kbsync")
	}
}

func TestKbsyncEntDownloadFallbackToVolume(t *testing.T) {
	hw := HardwareID{0x10, 0x20, 0x30, 0x40, 0x50, 0x60}
	account := Account{
		DirectoryServicesID: "111222333",
		StoreFront:          "143441-1,29",
		PasswordToken:       "tok-111",
	}
	app := App{ID: 9999}
	const version = "3003"

	cases := []struct {
		name      string
		gen       KbsyncGenerator
		entStatus string
	}{
		{
			name: "generator_error_falls_back_to_volume",
			gen: func(HardwareID, uint64) ([]byte, error) {
				return nil, errors.New("kbsync unavailable")
			},
		},
		{
			name: "empty_blob_falls_back_to_volume",
			gen: func(HardwareID, uint64) ([]byte, error) {
				return []byte{}, nil
			},
		},
		{
			name: "ent_non_account_failure_falls_back_to_volume",
			gen: func(HardwareID, uint64) ([]byte, error) {
				return []byte("some-blob"), nil
			},
			entStatus: "5000",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			volumeCalled := false
			sender := func(req Request) (Response, error) {
				u := req.URL.String()
				if strings.Contains(u, "init.itunes.apple.com/bag.xml") {
					return Response{Status: 200, Body: kbsyncTestBagXML()}, nil
				}
				if strings.HasPrefix(u, storeEntDownloadURL) {
					return Response{Status: 200, Body: kbsyncTestFailurePlist(tc.entStatus)}, nil
				}
				if strings.Contains(u, storeVolumePath) {
					volumeCalled = true
					return Response{Status: 200, Body: kbsyncTestSongPlist(app.ID, version, "https://example.invalid/volume.ipa")}, nil
				}
				t.Fatalf("unexpected request URL: %s", u)
				return Response{}, nil
			}

			c := NewDownloadProductClientWithSender(hw, sender).WithKbsyncGenerator(tc.gen)
			resp, err := c.SendProductForPlatformWithMode(account, app, version, PlatformIPhone, false, nil)
			if err != nil {
				t.Fatalf("SendProduct fallback to volume failed: %v", err)
			}
			if !volumeCalled {
				t.Fatal("expected fallback to volumeStoreDownloadProduct")
			}
			if len(resp.Data.Items) != 1 || resp.Data.Items[0].URL != "https://example.invalid/volume.ipa" {
				t.Fatalf("unexpected volume fallback response: %+v", resp)
			}
		})
	}
}
