package engine

import (
	"context"
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"iosstore/adi"
	"iosstore/core"
	"iosstore/fairplay"
	"iosstore/store"
)

func errorFieldOf(t *testing.T, err error, name string) string {
	t.Helper()
	env := ErrorEnvelope(err)
	errObj := env.Get("error")
	if errObj == nil {
		t.Fatalf("missing error object in envelope: %s", env.Dump())
	}
	v := errObj.Get(name)
	if v == nil {
		t.Fatalf("missing field %q in error envelope: %s", name, env.Dump())
	}
	s, ok := v.AsString()
	if !ok {
		t.Fatalf("field %q is not a string: %s", name, v.Dump())
	}
	return s
}

func errorKindOf(t *testing.T, err error) string {
	t.Helper()
	return errorFieldOf(t, err, "kind")
}

func parseJSON(t *testing.T, raw string) core.JSON {
	t.Helper()
	j, err := core.ParseJSON(raw)
	if err != nil {
		t.Fatalf("ParseJSON(%s) failed: %v", raw, err)
	}
	return j
}

func requireBoolField(t *testing.T, obj core.JSON, key string, want bool) {
	t.Helper()
	v := obj.Get(key)
	if v == nil {
		t.Fatalf("missing bool field %q in %s", key, obj.Dump())
	}
	got, ok := v.AsBool()
	if !ok || got != want {
		t.Fatalf("field %q = %s, want %v", key, v.Dump(), want)
	}
}

func requireStringField(t *testing.T, obj core.JSON, key, want string) {
	t.Helper()
	v := obj.Get(key)
	if v == nil {
		t.Fatalf("missing string field %q in %s", key, obj.Dump())
	}
	got, ok := v.AsString()
	if !ok || got != want {
		t.Fatalf("field %q = %q, want %q", key, got, want)
	}
}

func TestEnvelopeKindsClassifyFailures(t *testing.T) {
	if got := errorKindOf(t, core.NewErrorKind(core.ErrorKindAuthCodeRequired, "code")); got != "VerificationRequired" {
		t.Fatalf("got %q", got)
	}
	wantCodeMsg := "Enter a fresh code from your trusted Apple device, or verify your Apple ID and password if no code prompt appeared."
	if got := errorFieldOf(t, core.NewErrorKind(core.ErrorKindAuthCodeRequired, "code"), "message"); got != wantCodeMsg {
		t.Fatalf("got %q, want %q", got, wantCodeMsg)
	}
	if got := errorKindOf(t, core.NewError("Apple did not complete sign-in; check your Apple ID/password or try a fresh 2FA code")); got != "AuthenticationRejected" {
		t.Fatalf("got %q", got)
	}
	region := core.NewErrorKind(core.ErrorKindAccountRegionUnavailable, "region").Set("country", "CN")
	if got := errorKindOf(t, region); got != "RegionUnavailable" {
		t.Fatalf("got %q", got)
	}
	if got := errorFieldOf(t, region, "title"); got != "Application unavailable in CN" {
		t.Fatalf("got %q", got)
	}
	if got := errorKindOf(t, core.NewErrorKind(core.ErrorKindPaidAppUnsupported, "paid")); got != "PaidAppRequired" {
		t.Fatalf("got %q", got)
	}
	if got := errorKindOf(t, core.NewErrorKind(core.ErrorKindSubscriptionRequired, "sub")); got != "SubscriptionRequired" {
		t.Fatalf("got %q", got)
	}
	if got := errorKindOf(t, core.IOErrorCode("write", syscall.ENOSPC)); got != "StorageFull" {
		t.Fatalf("got %q", got)
	}
	if got := errorKindOf(t, core.IOErrorCode("open", syscall.EEXIST)); got != "OutputExists" {
		t.Fatalf("got %q", got)
	}
	if got := errorKindOf(t, core.IOErrorCode("open", syscall.EACCES)); got != "PermissionDenied" {
		t.Fatalf("got %q", got)
	}
	if got := errorKindOf(t, core.NewErrorKind(core.ErrorKindLicenseRequired, "license")); got != "LicenseRequired" {
		t.Fatalf("got %q", got)
	}
	if got := errorKindOf(t, core.NewErrorKind(core.ErrorKindAppNotFound, "nf")); got != "NotFound" {
		t.Fatalf("got %q", got)
	}
	if got := errorKindOf(t, core.NewErrorKind(core.ErrorKindPasswordTokenExpired, "x")); got != "AuthenticationRequired" {
		t.Fatalf("got %q", got)
	}
	if got := errorKindOf(t, core.NewErrorKind(core.ErrorKindCancelled, "operation cancelled")); got != "Cancelled" {
		t.Fatalf("got %q", got)
	}
	if got := errorKindOf(t, core.NewErrorKind(core.ErrorKindAuthorizationMissing, "m")); got != "ModelRequired" {
		t.Fatalf("got %q", got)
	}
	if got := errorKindOf(t, core.NewErrorKind(core.ErrorKindNetwork, "n")); got != "NetworkUnavailable" {
		t.Fatalf("got %q", got)
	}
	if got := errorKindOf(t, core.NewError("Apple authentication failed: bad")); got != "AuthenticationRejected" {
		t.Fatalf("got %q", got)
	}
	if got := errorKindOf(t, core.NewError("something else")); got != "Unavailable" {
		t.Fatalf("got %q", got)
	}
	storeErr := core.NewErrorKind(core.ErrorKindStoreDownloadError, "store").Set("customer_message", "This item is temporarily unavailable.")
	if got := errorFieldOf(t, storeErr, "title"); got != "Temporarily unavailable" {
		t.Fatalf("got %q", got)
	}
	wrapped := core.NewError("root").Context("outer")
	if got := errorFieldOf(t, wrapped, "detail"); got != "outer: root" {
		t.Fatalf("got %q", got)
	}
}

func TestDispatcherInitAndBasicMethods(t *testing.T) {
	dir := t.TempDir()
	cfg := core.JSONObjectValue(
		core.JSONMember{Key: "stateDir", Value: core.JSONStringValue(filepath.Join(dir, "state"))},
		core.JSONMember{Key: "cacheDir", Value: core.JSONStringValue(filepath.Join(dir, "cache"))},
		core.JSONMember{Key: "hardwareMac", Value: core.JSONStringValue("02:11:22:33:44:55")},
		core.JSONMember{Key: "passphrase", Value: core.JSONStringValue("0123456789abcdef-test")},
	)
	initRes := parseJSON(t, Init(cfg.Dump()))
	requireBoolField(t, initRes, "ok", true)
	requireStringField(t, *initRes.Get("value"), "hardwareId", "021122334455")

	bad := parseJSON(t, Init(`{"stateDir":"rel","cacheDir":"/tmp","hardwareMac":"","passphrase":""}`))
	requireBoolField(t, bad, "ok", false)
	requireStringField(t, *bad.Get("error"), "detail", "engine directories must be absolute paths")

	reinit := parseJSON(t, Init(cfg.Dump()))
	requireBoolField(t, reinit, "ok", true)

	unknown := parseJSON(t, Call("nope", "", 1, nil))
	requireStringField(t, *unknown.Get("error"), "detail", "unknown engine method nope")

	account := parseJSON(t, Call("account", "{}", 2, nil))
	requireBoolField(t, account, "ok", true)
	if !account.Get("value").IsNull() {
		t.Fatalf("expected null account, got %s", account.Dump())
	}

	status := parseJSON(t, Call("authorizationStatus", "", 3, nil))
	requireBoolField(t, *status.Get("value"), "available", false)

	removed := parseJSON(t, Call("removeAuthorization", "", 4, nil))
	requireBoolField(t, *removed.Get("value"), "removed", false)

	env := parseJSON(t, Call("environmentStatus", "", 5, nil))
	envVal := *env.Get("value")
	if envVal.Get("unicorn") != nil || envVal.Get("assets") != nil || envVal.Get("adiAssets") != nil {
		t.Fatalf("unexpected legacy env fields in %s", envVal.Dump())
	}
	requireBoolField(t, *envVal.Get("runtime"), "ok", true)
	requireBoolField(t, *envVal.Get("runtime"), "pureGo", true)
	requireStringField(t, *envVal.Get("hardware"), "id", "021122334455")
	providers := *envVal.Get("providers")
	requireBoolField(t, *providers.Get("sap"), "ok", true)
	requireBoolField(t, *providers.Get("sap"), "pureGo", true)
	requireBoolField(t, *providers.Get("adi"), "ok", true)
	requireBoolField(t, *providers.Get("adi"), "pureGo", true)
	requireBoolField(t, *providers.Get("adi"), "provisioned", false)
	requireBoolField(t, *providers.Get("kbsync"), "ok", true)
	requireBoolField(t, *providers.Get("kbsync"), "pureGo", true)
	requireBoolField(t, *envVal.Get("authorization"), "ok", false)

	if Cancel(99) {
		t.Fatal("Cancel(99) should return false")
	}
}

func TestDispatcherTreatsUnreadableSavedStateAsSignedOut(t *testing.T) {
	dir := t.TempDir()
	state := filepath.Join(dir, "state")
	if err := os.MkdirAll(state, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(state, "account"), []byte("eyJhbGciOiJQQkVTMi1IUzI1NitBMTI4S1ciLCJlbmMiOiJBMjU2R0NNIn0.a.b.c.d"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(state, "cookies"), []byte(`[{"Name":"a","Value":"b","Domain":"apple.com"}]`), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := core.JSONObjectValue(
		core.JSONMember{Key: "stateDir", Value: core.JSONStringValue(state)},
		core.JSONMember{Key: "cacheDir", Value: core.JSONStringValue(filepath.Join(dir, "cache"))},
		core.JSONMember{Key: "hardwareMac", Value: core.JSONStringValue("02:11:22:33:44:55")},
		core.JSONMember{Key: "passphrase", Value: core.JSONStringValue("0123456789abcdef-test")},
	)
	requireBoolField(t, parseJSON(t, Init(cfg.Dump())), "ok", true)

	account := parseJSON(t, Call("account", "{}", 1, nil))
	requireBoolField(t, account, "ok", true)
	if !account.Get("value").IsNull() {
		t.Fatalf("expected null account, got %s", account.Dump())
	}

	purchases := parseJSON(t, Call("purchases", "{}", 2, nil))
	requireStringField(t, *purchases.Get("error"), "kind", "AuthenticationRequired")

	logout := parseJSON(t, Call("logout", "{}", 3, nil))
	requireBoolField(t, logout, "ok", true)
	if core.FileExists(filepath.Join(state, "account")) {
		t.Fatal("account file should be removed after logout")
	}
	if core.FileExists(filepath.Join(state, "cookies")) {
		t.Fatal("cookies file should be removed after logout")
	}
}

func TestImportAuthorizationPreservesExistingFileWhenNewFileIsInvalid(t *testing.T) {
	dir := t.TempDir()
	state := filepath.Join(dir, "state")
	cfg := core.JSONObjectValue(
		core.JSONMember{Key: "stateDir", Value: core.JSONStringValue(state)},
		core.JSONMember{Key: "cacheDir", Value: core.JSONStringValue(filepath.Join(dir, "cache"))},
		core.JSONMember{Key: "hardwareMac", Value: core.JSONStringValue("02:11:22:33:44:55")},
		core.JSONMember{Key: "passphrase", Value: core.JSONStringValue("0123456789abcdef-test")},
	)
	requireBoolField(t, parseJSON(t, Init(cfg.Dump())), "ok", true)

	saved := fairplay.AuthorizationSavedPath(state)
	if err := os.MkdirAll(filepath.Dir(saved), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(saved, []byte("existing-valid-sentinel"), 0o600); err != nil {
		t.Fatal(err)
	}

	badSource := filepath.Join(dir, "bad.fpauth")
	if err := os.WriteFile(badSource, []byte("not-a-valid-fpauth"), 0o600); err != nil {
		t.Fatal(err)
	}
	args := core.JSONObjectValue(
		core.JSONMember{Key: "path", Value: core.JSONStringValue(badSource)},
		core.JSONMember{Key: "replace", Value: core.JSONBoolValue(true)},
	)
	reply := parseJSON(t, Call("importAuthorization", args.Dump(), 10, nil))
	requireBoolField(t, reply, "ok", false)
	got, err := os.ReadFile(saved)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "existing-valid-sentinel" {
		t.Fatalf("existing file overwritten: %q", string(got))
	}
}

func writeSyntheticIPA(t *testing.T, path string, machoBytes []byte) {
	t.Helper()
	infoXML := `<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
<key>CFBundleIdentifier</key><string>com.test.fat</string>
<key>CFBundleExecutable</key><string>FatApp</string>
</dict></plist>
`
	f, err := os.OpenFile(path, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	w := core.NewZipWriter(f)
	opts := core.DefaultZipFileOptions()
	opts.Method = core.ZipMethodStored
	if err := w.StartFile("Payload/FatApp.app/Info.plist", opts); err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write([]byte(infoXML)); err != nil {
		t.Fatal(err)
	}
	if err := w.StartFile("Payload/FatApp.app/FatApp", opts); err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(machoBytes); err != nil {
		t.Fatal(err)
	}
	if err := w.Finish(""); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestDecryptRefusesAliasedDestinationsWithoutDeletingExistingFiles(t *testing.T) {
	dir := t.TempDir()
	state := filepath.Join(dir, "state")
	cfg := core.JSONObjectValue(
		core.JSONMember{Key: "stateDir", Value: core.JSONStringValue(state)},
		core.JSONMember{Key: "cacheDir", Value: core.JSONStringValue(filepath.Join(dir, "cache"))},
		core.JSONMember{Key: "hardwareMac", Value: core.JSONStringValue("02:11:22:33:44:55")},
		core.JSONMember{Key: "passphrase", Value: core.JSONStringValue("0123456789abcdef-test")},
	)
	requireBoolField(t, parseJSON(t, Init(cfg.Dump())), "ok", true)

	input := filepath.Join(dir, "input.ipa")
	if err := os.WriteFile(input, []byte("INPUT-SENTINEL"), 0o600); err != nil {
		t.Fatal(err)
	}
	saved := fairplay.AuthorizationSavedPath(state)
	if err := os.MkdirAll(filepath.Dir(saved), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(saved, []byte("AUTH-SENTINEL"), 0o600); err != nil {
		t.Fatal(err)
	}
	report := filepath.Join(dir, "prior-report.json")
	if err := os.WriteFile(report, []byte("REPORT-SENTINEL"), 0o600); err != nil {
		t.Fatal(err)
	}

	assertIntact := func(label string) {
		t.Helper()
		for path, want := range map[string]string{
			input:  "INPUT-SENTINEL",
			saved:  "AUTH-SENTINEL",
			report: "REPORT-SENTINEL",
		} {
			got, err := os.ReadFile(path)
			if err != nil {
				t.Fatalf("%s: %s was removed: %v", label, path, err)
			}
			if string(got) != want {
				t.Fatalf("%s: %s content = %q, want %q", label, path, string(got), want)
			}
		}
	}

	// Output aliases the input: must be refused before anything is removed.
	aliasInput := core.JSONObjectValue(
		core.JSONMember{Key: "input", Value: core.JSONStringValue(input)},
		core.JSONMember{Key: "output", Value: core.JSONStringValue(input)},
		core.JSONMember{Key: "report", Value: core.JSONStringValue(report)},
	)
	reply := parseJSON(t, Call("decrypt", aliasInput.Dump(), 20, nil))
	requireBoolField(t, reply, "ok", false)
	requireStringField(t, *reply.Get("error"), "title", "Operation could not complete")
	if detail := reply.Get("error").Get("detail").Str(""); !strings.Contains(detail, "refusing to overwrite FairPlay input") {
		t.Fatalf("expected alias rejection detail, got %q", detail)
	}
	assertIntact("output aliases input")

	// Report aliases the saved authorization: must be refused, not overwrite it.
	output := filepath.Join(dir, "out.ipa")
	aliasReport := core.JSONObjectValue(
		core.JSONMember{Key: "input", Value: core.JSONStringValue(input)},
		core.JSONMember{Key: "output", Value: core.JSONStringValue(output)},
		core.JSONMember{Key: "report", Value: core.JSONStringValue(saved)},
	)
	reply = parseJSON(t, Call("decrypt", aliasReport.Dump(), 21, nil))
	requireBoolField(t, reply, "ok", false)
	assertIntact("report aliases saved authorization")
	if core.FileExists(output) {
		t.Fatal("aliased decrypt must not publish output")
	}
}

func TestPurchasesLimitClampMatchesStoreMax(t *testing.T) {
	dir := t.TempDir()
	state := filepath.Join(dir, "state")
	cfg := core.JSONObjectValue(
		core.JSONMember{Key: "stateDir", Value: core.JSONStringValue(state)},
		core.JSONMember{Key: "cacheDir", Value: core.JSONStringValue(filepath.Join(dir, "cache"))},
		core.JSONMember{Key: "hardwareMac", Value: core.JSONStringValue("02:11:22:33:44:55")},
		core.JSONMember{Key: "passphrase", Value: core.JSONStringValue("0123456789abcdef-test")},
	)
	requireBoolField(t, parseJSON(t, Init(cfg.Dump())), "ok", true)

	for _, limit := range []int64{1, 50, 100, 101, 1000, 100000} {
		args := core.JSONObjectValue(
			core.JSONMember{Key: "page", Value: core.JSONIntValue(1)},
			core.JSONMember{Key: "limit", Value: core.JSONIntValue(limit)},
		)
		reply := parseJSON(t, Call("purchases", args.Dump(), 30+limit, nil))
		requireBoolField(t, reply, "ok", false)
		errObj := *reply.Get("error")
		// With no signed-in account the engine must reach the store layer's auth
		// check, not fail its own limit clamp with "max results must be between".
		detail := errObj.Get("detail").Str("")
		if strings.Contains(detail, "max results must be between") {
			t.Fatalf("limit=%d rejected by clamp mismatch: %s", limit, reply.Dump())
		}
		requireStringField(t, errObj, "kind", "AuthenticationRequired")
	}
}

func TestInspectIPAHandlesFatMachOSliceInsidePrefixAndOverflowOffset(t *testing.T) {
	dir := t.TempDir()

	// Case 1: Fat Mach-O with slice starting at offset 0x200 (< 4096 prefix) containing LC_ENCRYPTION_INFO_64 cryptid=1.
	fatOK := make([]byte, 0x2000)
	binary.BigEndian.PutUint32(fatOK[0:], 0xcafebabe)
	binary.BigEndian.PutUint32(fatOK[4:], 1)
	binary.BigEndian.PutUint32(fatOK[8:], 0x0100000c)
	binary.BigEndian.PutUint32(fatOK[16:], 0x200)
	binary.BigEndian.PutUint32(fatOK[20:], 0x200)
	binary.LittleEndian.PutUint32(fatOK[0x200:], 0xfeedfacf)
	binary.LittleEndian.PutUint32(fatOK[0x200+4:], 0x0100000c)
	binary.LittleEndian.PutUint32(fatOK[0x200+16:], 1)
	binary.LittleEndian.PutUint32(fatOK[0x200+20:], 24)
	binary.LittleEndian.PutUint32(fatOK[0x220:], 0x2c)
	binary.LittleEndian.PutUint32(fatOK[0x224:], 24)
	binary.LittleEndian.PutUint32(fatOK[0x228:], 0x100)
	binary.LittleEndian.PutUint32(fatOK[0x22c:], 0x100)
	binary.LittleEndian.PutUint32(fatOK[0x230:], 1)

	okIPA := filepath.Join(dir, "fat_prefix.ipa")
	writeSyntheticIPA(t, okIPA, fatOK)
	okInfo, err := InspectIPA(okIPA)
	if err != nil {
		t.Fatalf("InspectIPA(fat_prefix) failed: %v", err)
	}
	requireBoolField(t, okInfo, "encrypted", true)
	if arr, ok := okInfo.Get("encryptedImages").AsArray(); !ok || len(arr) != 1 {
		t.Fatalf("expected 1 encrypted image, got %s", okInfo.Dump())
	}

	// Case 2: Fat Mach-O with two overlapping slices in the 64 KiB read window.
	fatOverlap := make([]byte, 0x2000)
	binary.BigEndian.PutUint32(fatOverlap[0:], 0xcafebabe)
	binary.BigEndian.PutUint32(fatOverlap[4:], 2)
	binary.BigEndian.PutUint32(fatOverlap[8:], 0x0100000c)
	binary.BigEndian.PutUint32(fatOverlap[16:], 0x1000)
	binary.BigEndian.PutUint32(fatOverlap[20:], 0x400)
	binary.BigEndian.PutUint32(fatOverlap[28:], 0x0100000c)
	binary.BigEndian.PutUint32(fatOverlap[36:], 0x1400)
	binary.BigEndian.PutUint32(fatOverlap[40:], 0x400)
	// Slice 0: cryptid=0
	binary.LittleEndian.PutUint32(fatOverlap[0x1000:], 0xfeedfacf)
	binary.LittleEndian.PutUint32(fatOverlap[0x1004:], 0x0100000c)
	binary.LittleEndian.PutUint32(fatOverlap[0x1010:], 1)
	binary.LittleEndian.PutUint32(fatOverlap[0x1014:], 24)
	binary.LittleEndian.PutUint32(fatOverlap[0x1020:], 0x2c)
	binary.LittleEndian.PutUint32(fatOverlap[0x1024:], 24)
	binary.LittleEndian.PutUint32(fatOverlap[0x1030:], 0)
	// Slice 1: cryptid=1
	binary.LittleEndian.PutUint32(fatOverlap[0x1400:], 0xfeedfacf)
	binary.LittleEndian.PutUint32(fatOverlap[0x1404:], 0x0100000c)
	binary.LittleEndian.PutUint32(fatOverlap[0x1410:], 1)
	binary.LittleEndian.PutUint32(fatOverlap[0x1414:], 24)
	binary.LittleEndian.PutUint32(fatOverlap[0x1420:], 0x2c)
	binary.LittleEndian.PutUint32(fatOverlap[0x1424:], 24)
	binary.LittleEndian.PutUint32(fatOverlap[0x1430:], 1)

	overlapIPA := filepath.Join(dir, "fat_overlap.ipa")
	writeSyntheticIPA(t, overlapIPA, fatOverlap)
	overlapInfo, err := InspectIPA(overlapIPA)
	if err != nil {
		t.Fatalf("InspectIPA(fat_overlap) failed: %v", err)
	}
	requireBoolField(t, overlapInfo, "encrypted", true)
	if slices, ok := overlapInfo.Get("encryption").Get("slices").AsArray(); !ok || len(slices) != 2 {
		t.Fatalf("expected 2 slices, got %s", overlapInfo.Dump())
	}

	// Case 3: Malformed Fat Mach-O with out-of-range huge slice offset.
	fatBad := make([]byte, 0x2000)
	binary.BigEndian.PutUint32(fatBad[0:], 0xcafebabe)
	binary.BigEndian.PutUint32(fatBad[4:], 1)
	binary.BigEndian.PutUint32(fatBad[8:], 0x0100000c)
	binary.BigEndian.PutUint32(fatBad[16:], 0xffffff00)
	binary.BigEndian.PutUint32(fatBad[20:], 0x200)

	badIPA := filepath.Join(dir, "fat_overflow.ipa")
	writeSyntheticIPA(t, badIPA, fatBad)
	badInfo, err := InspectIPA(badIPA)
	if err != nil {
		t.Fatalf("InspectIPA(fat_overflow) failed: %v", err)
	}
	if !badInfo.Get("encrypted").IsNull() {
		t.Fatalf("expected null encrypted field, got %s", badInfo.Dump())
	}
	if arr, ok := badInfo.Get("encryptedImages").AsArray(); !ok || len(arr) != 0 {
		t.Fatalf("expected empty encryptedImages, got %s", badInfo.Dump())
	}
}

type noopAmdProvider struct{}

func (noopAmdProvider) Headers() (*adi.AmdHeaders, error)                     { return nil, nil }
func (noopAmdProvider) StartProvisioning([]byte) ([]byte, uint32, error)      { return nil, 0, nil }
func (noopAmdProvider) EndProvisioning(uint32, []byte, []byte) error          { return nil }
func (noopAmdProvider) DestroyProvisioning(uint32) error                      { return nil }
func (noopAmdProvider) Synchronize([]byte) ([]byte, []byte, error)            { return nil, nil, nil }
func (noopAmdProvider) EraseProvisioning() error                              { return nil }

func TestPrepareEnvironmentWithInjectedProviders(t *testing.T) {
	dir := t.TempDir()
	cfg := core.JSONObjectValue(
		core.JSONMember{Key: "stateDir", Value: core.JSONStringValue(filepath.Join(dir, "state"))},
		core.JSONMember{Key: "cacheDir", Value: core.JSONStringValue(filepath.Join(dir, "cache"))},
		core.JSONMember{Key: "hardwareMac", Value: core.JSONStringValue("02:11:22:33:44:55")},
		core.JSONMember{Key: "passphrase", Value: core.JSONStringValue("0123456789abcdef-test")},
	)
	requireBoolField(t, parseJSON(t, Init(cfg.Dump())), "ok", true)

	prev := currentProviders()
	defer SetProviders(prev)

	SetProviders(Providers{
		RuntimeProbe: func() (RuntimeInfo, error) {
			return RuntimeInfo{OK: true, Version: "pure-go-test"}, nil
		},
		AssetLoader: func(ctx context.Context) (uint64, error) {
			return 1024 * 1024, nil
		},
		AdiOpener: func(stateDir string) (adi.AmdProvider, error) {
			return noopAmdProvider{}, nil
		},
	})

	var events []string
	var stepDetails = map[string]string{}
	res, err := PrepareEnvironment(context.Background(), func(event core.JSON) {
		if typ := event.Get("type"); typ != nil {
			if s, ok := typ.AsString(); ok && s == "step" {
				id, _ := event.Get("id").AsString()
				st, _ := event.Get("state").AsString()
				detail, _ := event.Get("detail").AsString()
				events = append(events, id+":"+st)
				stepDetails[id+":"+st] = detail
			}
		}
	}, false)
	if err != nil {
		t.Fatalf("PrepareEnvironment failed: %v", err)
	}
	requireStringField(t, res, "runtime", "pure-go-test")
	requireStringField(t, res, "hardwareId", "021122334455")
	if res.Get("unicorn") != nil {
		t.Fatalf("unexpected legacy unicorn field in %s", res.Dump())
	}
	if len(events) == 0 {
		t.Fatal("expected progress step events")
	}
	if detail := stepDetails["assets:done"]; !strings.Contains(detail, "1.0 MB") {
		t.Fatalf("assets:done detail = %q, want injected loader size", detail)
	}
}

func TestPrepareEnvironmentDefaultPureGoReportsNoDownload(t *testing.T) {
	dir := t.TempDir()
	cfg := core.JSONObjectValue(
		core.JSONMember{Key: "stateDir", Value: core.JSONStringValue(filepath.Join(dir, "state"))},
		core.JSONMember{Key: "cacheDir", Value: core.JSONStringValue(filepath.Join(dir, "cache"))},
		core.JSONMember{Key: "hardwareMac", Value: core.JSONStringValue("02:11:22:33:44:55")},
		core.JSONMember{Key: "passphrase", Value: core.JSONStringValue("0123456789abcdef-test")},
	)
	requireBoolField(t, parseJSON(t, Init(cfg.Dump())), "ok", true)

	prev := currentProviders()
	defer SetProviders(prev)
	SetProviders(Providers{})

	details := map[string]string{}
	res, err := PrepareEnvironment(context.Background(), func(event core.JSON) {
		typ, _ := event.Get("type").AsString()
		if typ != "step" {
			return
		}
		id, _ := event.Get("id").AsString()
		st, _ := event.Get("state").AsString()
		d, _ := event.Get("detail").AsString()
		details[id+":"+st] = d
	}, false)
	if err != nil {
		t.Fatalf("PrepareEnvironment failed: %v", err)
	}
	requireBoolField(t, res, "pureGo", true)
	if res.Get("unicorn") != nil || res.Get("assetBytes") != nil {
		t.Fatalf("unexpected legacy fields in %s", res.Dump())
	}
	done := details["providers:done"]
	if !strings.Contains(done, "no external assets required") {
		t.Fatalf("providers:done detail = %q, want pure-Go built-in notice", done)
	}
	for _, d := range details {
		if strings.Contains(d, "Downloading") || strings.Contains(d, "frameworks verified") {
			t.Fatalf("stale framework/download message: %q", d)
		}
	}
}

func TestPrepareEnvironmentNoVerifyReportsSkipAndHonestAssetMessage(t *testing.T) {
	dir := t.TempDir()
	cfg := core.JSONObjectValue(
		core.JSONMember{Key: "stateDir", Value: core.JSONStringValue(filepath.Join(dir, "state"))},
		core.JSONMember{Key: "cacheDir", Value: core.JSONStringValue(filepath.Join(dir, "cache"))},
		core.JSONMember{Key: "hardwareMac", Value: core.JSONStringValue("02:11:22:33:44:55")},
		core.JSONMember{Key: "passphrase", Value: core.JSONStringValue("0123456789abcdef-test")},
	)
	requireBoolField(t, parseJSON(t, Init(cfg.Dump())), "ok", true)
	prev := currentProviders()
	defer SetProviders(prev)
	SetProviders(Providers{})

	details := map[string]string{}
	res, err := PrepareEnvironment(context.Background(), func(event core.JSON) {
		if typ, _ := event.Get("type").AsString(); typ != "step" {
			return
		}
		id, _ := event.Get("id").AsString()
		st, _ := event.Get("state").AsString()
		d, _ := event.Get("detail").AsString()
		details[id+":"+st] = d
	}, false)
	if err != nil {
		t.Fatalf("PrepareEnvironment failed: %v", err)
	}
	if res.Get("signer") == nil || !res.Get("signer").IsNull() {
		t.Fatalf("signer = %s, want null when verification skipped", res.Get("signer").Dump())
	}
	skip, ok := details["signer:skipped"]
	if !ok || !strings.Contains(skip, "--no-verify") {
		t.Fatalf("signer:skipped detail = %q, want explicit skip notice", skip)
	}
	for _, d := range details {
		if strings.Contains(d, "providers verified") || strings.Contains(d, "session ready") {
			t.Fatalf("no-verify run claims verified session: %q", d)
		}
	}
}

func TestPrepareEnvironmentRejectsRuntimeNotOK(t *testing.T) {
	dir := t.TempDir()
	cfg := core.JSONObjectValue(
		core.JSONMember{Key: "stateDir", Value: core.JSONStringValue(filepath.Join(dir, "state"))},
		core.JSONMember{Key: "cacheDir", Value: core.JSONStringValue(filepath.Join(dir, "cache"))},
		core.JSONMember{Key: "hardwareMac", Value: core.JSONStringValue("02:11:22:33:44:55")},
		core.JSONMember{Key: "passphrase", Value: core.JSONStringValue("0123456789abcdef-test")},
	)
	requireBoolField(t, parseJSON(t, Init(cfg.Dump())), "ok", true)
	prev := currentProviders()
	defer SetProviders(prev)
	SetProviders(Providers{
		RuntimeProbe: func() (RuntimeInfo, error) {
			return RuntimeInfo{OK: false, Version: "unavailable"}, nil
		},
	})
	states := map[string]string{}
	_, err := PrepareEnvironment(context.Background(), func(event core.JSON) {
		if typ, _ := event.Get("type").AsString(); typ != "step" {
			return
		}
		id, _ := event.Get("id").AsString()
		st, _ := event.Get("state").AsString()
		states[id] = st
	}, false)
	if err == nil {
		t.Fatal("PrepareEnvironment accepted RuntimeInfo.OK=false")
	}
	if states["runtime"] != "failed" {
		t.Fatalf("runtime step = %q, want failed", states["runtime"])
	}
}

func TestDefaultKbsyncGeneratorWiredAndRespectsDisableEnv(t *testing.T) {
	blob, err := defaultKbsyncGenerator(store.HardwareID{0x02, 0x11, 0x22, 0x33, 0x44, 0x55}, 1234567890)
	if err != nil {
		t.Fatalf("defaultKbsyncGenerator: %v", err)
	}
	if len(blob) != fairplay.KBSyncBlobLen {
		t.Fatalf("kbsync len = %d, want %d", len(blob), fairplay.KBSyncBlobLen)
	}
	if blob[0] != 0x00 || blob[1] != 0x04 || blob[2] != 0x00 || blob[3] != 0x03 {
		t.Fatalf("kbsync header = %x, want 00040003", blob[:4])
	}

	dir := t.TempDir()
	cfg := core.JSONObjectValue(
		core.JSONMember{Key: "stateDir", Value: core.JSONStringValue(filepath.Join(dir, "state"))},
		core.JSONMember{Key: "cacheDir", Value: core.JSONStringValue(filepath.Join(dir, "cache"))},
		core.JSONMember{Key: "hardwareMac", Value: core.JSONStringValue("02:11:22:33:44:55")},
		core.JSONMember{Key: "passphrase", Value: core.JSONStringValue("0123456789abcdef-test")},
	)
	requireBoolField(t, parseJSON(t, Init(cfg.Dump())), "ok", true)

	t.Setenv("IOSSTORE_NO_KBSYNC", "")
	if _, err := store.OpenDownloadProductClient(filepath.Join(dir, "state"), nil); err != nil {
		t.Fatalf("OpenDownloadProductClient (default kbsync enabled): %v", err)
	}
	t.Setenv("IOSSTORE_NO_KBSYNC", "1")
	if _, err := store.OpenDownloadProductClient(filepath.Join(dir, "state"), nil); err != nil {
		t.Fatalf("OpenDownloadProductClient (IOSSTORE_NO_KBSYNC=1): %v", err)
	}
}
