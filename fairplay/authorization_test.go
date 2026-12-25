package fairplay

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"iosstore/core"
)

type authControl struct {
	container []byte
	hardware  [6]byte
	sinf      []byte
	trapSinf  []byte
}

func loadAuthControls(t *testing.T) []authControl {
	t.Helper()
	vectors := loadVectors(t, "fairplay-current-recovery-public-vectors.json")
	items, _ := jsonField(t, vectors, "controls").AsArray()
	out := make([]authControl, 0, len(items))
	for _, item := range items {
		var c authControl
		c.container = jsonBytes(t, jsonField(t, item, "container"))
		copy(c.hardware[:], jsonBytes(t, jsonField(t, item, "hardware")))
		c.sinf = jsonBytes(t, jsonField(t, item, "sinf"))
		c.trapSinf = jsonBytes(t, jsonField(t, item, "trap_sinf"))
		out = append(out, c)
	}
	return out
}

func makePrivateDir(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "private")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatalf("Mkdir: %v", err)
	}
	return dir
}

func makeAuthIPA(t *testing.T, path string, licenses []struct {
	sinf []byte
	key  Key16
}) []struct {
	member    string
	plaintext []byte
} {
	t.Helper()
	var members []zipTestMember
	var plaintexts []struct {
		member    string
		plaintext []byte
	}
	for i, lic := range licenses {
		name := fmt.Sprintf("App%d", i)
		root := fmt.Sprintf("Payload/%s.app", name)
		imgPath := fmt.Sprintf("%s/%s", root, name)
		enc, recs, plain := preEncryptionFixture(t, lic.key, 12, nil)
		members = append(members,
			zipTestMember{name: imgPath, data: enc},
			zipTestMember{name: fmt.Sprintf("%s/SC_Info/%s.sinf", root, name), data: lic.sinf},
			zipTestMember{name: fmt.Sprintf("%s/SC_Info/%s.v5.supf", root, name), data: makeSupfRecords(recs)},
		)
		plaintexts = append(plaintexts, struct {
			member    string
			plaintext []byte
		}{member: imgPath, plaintext: plain})
	}
	writeTestZip(t, path, members)
	return plaintexts
}

func referenceLicenses(t *testing.T, items []authControl) []struct {
	sinf []byte
	key  Key16
} {
	t.Helper()
	ctx := context.Background()
	out := make([]struct {
		sinf []byte
		key  Key16
	}, 0, len(items))
	for _, c := range items {
		rec, err := Recover(ctx, c.container, c.hardware[:], c.sinf)
		if err != nil {
			t.Fatalf("Recover: %v", err)
		}
		model, err := ParseCurrentSinfModel(rec.Model.Bytes())
		if err != nil {
			t.Fatalf("ParseCurrentSinfModel: %v", err)
		}
		k, err := model.LogicalKey(c.sinf)
		if err != nil {
			t.Fatalf("LogicalKey: %v", err)
		}
		out = append(out, struct {
			sinf []byte
			key  Key16
		}{sinf: c.sinf, key: k})
	}
	return out
}

// --- fairplay.go ---

func TestSinfParsesSelectorAndCurrentLayout(t *testing.T) {
	data := makeSinf(0x12345678, 2, make([]byte, 448))
	sel, err := ParseSinfSelector(data)
	if err != nil || sel != (SinfSelector{User: 0x12345678, Key: 2}) {
		t.Fatalf("ParseSinfSelector: %+v, err=%v", sel, err)
	}
	diag, err := InspectSinf(data)
	if err != nil || !diag.CurrentLayout || diag.SelectorID != "12345678:00000002" || diag.PrivateBytes != 448 || diag.LegacyMarkers {
		t.Fatalf("InspectSinf unexpected: %+v, err=%v", diag, err)
	}
}

func TestSinfRejectsTruncatedAndDuplicateAtoms(t *testing.T) {
	data := makeSinf(1, 2, make([]byte, 440))
	if _, err := InspectSinf(data[:len(data)-1]); err == nil {
		t.Fatalf("truncated sinf must fail")
	}
	var fields bytes.Buffer
	fields.Write(makeAtom("user", be32Bytes(1)))
	fields.Write(makeAtom("user", be32Bytes(1)))
	fields.Write(makeAtom("key ", be32Bytes(2)))
	_, err := ParseSinfSelector(makeAtom("sinf", makeAtom("schi", fields.Bytes())))
	expectErrorMsg(t, err, `SINF requires one "user" atom, found multiple`)
}

func TestSinfMatchesGoUnicodeLowercaseExtension(t *testing.T) {
	if !HasSinfExtension("A.S\u0130NF") || HasSinfExtension("A.\u017Finf") ||
		!HasSinfExtension("Payload/A.app/SC_Info/A.sinf") || !HasSinfExtension("A.SINF") ||
		HasSinfExtension("A.Si\u0307nf") || HasSinfExtension("sinf") {
		t.Fatalf("HasSinfExtension mismatch")
	}
}

func TestModelChecksSelectorPermutationsAndPermissions(t *testing.T) {
	dir := makePrivateDir(t)
	path := filepath.Join(dir, "model.bin")
	if err := os.WriteFile(path, makeV2Model(0x12345678, 2), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	diag, err := InspectEnrollmentModel(path)
	if err != nil || diag.Selector == nil || *diag.Selector != (SinfSelector{User: 0x12345678, Key: 2}) || diag.Version != 2 {
		t.Fatalf("InspectEnrollmentModel: %+v, err=%v", diag, err)
	}
	invalid := makeV2Model(0x12345678, 2)
	invalid[89] = invalid[88]
	_ = os.WriteFile(path, invalid, 0o600)
	if _, err := InspectEnrollmentModel(path); err == nil {
		t.Fatalf("non-permutation table must fail")
	}
	_ = os.WriteFile(path, makeV2Model(0x12345678, 2), 0o600)
	_ = os.Chmod(path, 0o644)
	if _, err := InspectEnrollmentModel(path); err == nil {
		t.Fatalf("world-readable model must fail")
	}
}

func TestModelDirectoryDiagnosticsAreSortedByPath(t *testing.T) {
	dir := makePrivateDir(t)
	_ = os.WriteFile(filepath.Join(dir, "z.bin"), makeV2Model(2, 3), 0o600)
	_ = os.WriteFile(filepath.Join(dir, "a.bin"), makeV2Model(1, 3), 0o600)
	diags, err := InspectModelPath(dir, true)
	if err != nil || len(diags) != 2 || filepath.Base(diags[0].Path) != "a.bin" || filepath.Base(diags[1].Path) != "z.bin" {
		t.Fatalf("InspectModelPath: %+v, err=%v", diags, err)
	}
}

func TestModelRegistryRejectsSymlinksAndMoreThan256Models(t *testing.T) {
	dir := makePrivateDir(t)
	modelPath := filepath.Join(dir, "model.bin")
	_ = os.WriteFile(modelPath, makeV2Model(1, 2), 0o600)
	linkPath := filepath.Join(dir, "linked.bin")
	if err := os.Symlink(modelPath, linkPath); err != nil {
		t.Fatalf("Symlink: %v", err)
	}
	if diags, err := InspectModelPath(dir, false); err != nil || len(diags) != 2 {
		t.Fatalf("non-registry mode should follow symlink: len=%d err=%v", len(diags), err)
	}
	if _, err := InspectModelPath(dir, true); err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Fatalf("registry must reject symlink, got: %v", err)
	}
	_ = os.Remove(linkPath)
	m := makeV2Model(1, 2)
	for i := 0; i < 256; i++ {
		_ = os.WriteFile(filepath.Join(dir, fmt.Sprintf("%d.bin", i)), m, 0o600)
	}
	if _, err := InspectModelPath(dir, true); err == nil || !strings.Contains(err.Error(), "more than 256 models") {
		t.Fatalf("registry must reject >256 models, got: %v", err)
	}
}

// --- recovery_output.go ---

func TestRecoveryOutputReadsOnlyPrivateBoundedInputs(t *testing.T) {
	dir := makePrivateDir(t)
	path := filepath.Join(dir, "block.bin")
	block := bytes.Repeat([]byte{0x5a}, 432)
	_ = os.WriteFile(path, block, 0o600)
	ctx := context.Background()
	got, err := ReadPrivateBytes(ctx, path, 432)
	if err != nil || !bytes.Equal(got.Bytes(), block) {
		t.Fatalf("ReadPrivateBytes failed: %v", err)
	}
	_, err = ReadPrivateBytes(ctx, path, 431)
	expectErrorMsg(t, err, "private recovery input has an invalid file type or size")
	_ = os.Chmod(path, 0o644)
	_, err = ReadPrivateBytes(ctx, path, 432)
	expectErrorMsg(t, err, "private recovery input must be mode 0600 or stricter")
	_ = os.Chmod(path, 0o600)
	link := filepath.Join(dir, "link.bin")
	_ = os.Symlink(path, link)
	_, err = ReadPrivateBytes(ctx, link, 432)
	expectErrorMsg(t, err, fmt.Sprintf("open private recovery input %s", link))
	sz := uint64(431)
	_, err = OpenPrivateFile(path, &sz, 432)
	expectErrorMsg(t, err, "private recovery input has an invalid file type or size")
	sz = 432
	f, err := OpenPrivateFile(path, &sz, 432)
	if err != nil {
		t.Fatalf("OpenPrivateFile: %v", err)
	}
	_ = f.Close()
	_, err = ReadPrivateBytes(ctx, dir, 432)
	expectErrorMsg(t, err, "private recovery input has an invalid file type or size")
}

// --- authorization.go ---

func TestAuthorizationOfflinePreparesAndDecryptsIndependentLicenses(t *testing.T) {
	items := loadAuthControls(t)
	if items[0].hardware != items[1].hardware {
		t.Fatalf("expected matching hardware")
	}
	dir := makePrivateDir(t)
	source := filepath.Join(dir, "exported.fpauth")
	ctx := context.Background()
	if err := ExportContainers(ctx, source, items[0].hardware, [][]byte{items[0].container, items[1].container}); err != nil {
		t.Fatalf("ExportContainers: %v", err)
	}
	fi, _ := os.Stat(source)
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("source mode=%o, want 0600", fi.Mode().Perm())
	}

	state := filepath.Join(t.TempDir(), "state")
	_ = os.Mkdir(state, 0o700)
	if avail, err := HasSavedAuthorization(ctx, state); err != nil || avail {
		t.Fatalf("expected unavailable, got %v, %v", avail, err)
	}
	saved, err := AuthorizationImportSaved(ctx, state, source, false)
	if err != nil {
		t.Fatalf("AuthorizationImportSaved: %v", err)
	}
	if saved != filepath.Join(state, "fairplay", "authorization.fpauth") || AuthorizationSavedPath(state) != saved {
		t.Fatalf("unexpected saved path: %s", saved)
	}
	if avail, err := HasSavedAuthorization(ctx, state); err != nil || !avail {
		t.Fatalf("expected available, got %v, %v", avail, err)
	}

	input := filepath.Join(dir, "sample.ipa")
	expected := makeAuthIPA(t, input, referenceLicenses(t, items))
	origInput, _ := os.ReadFile(input)
	output := filepath.Join(dir, "sample.decrypted.ipa")
	report := filepath.Join(dir, "sample.decrypted.json")
	res, err := DecryptIpaWithAuthorization(ctx, input, output, saved, report, false)
	if err != nil {
		t.Fatalf("DecryptIpaWithAuthorization: %v", err)
	}
	if res.EncryptedImages != 2 || !res.PlaintextVerified {
		t.Fatalf("unexpected result: %+v", res)
	}
	for _, exp := range expected {
		img := readTestZipMember(t, output, exp.member)
		if binary.LittleEndian.Uint32(img[48:]) != 0 || !bytes.Equal(exp.plaintext, img[PageBytes:PageBytes+len(exp.plaintext)]) {
			t.Fatalf("decrypted image mismatch for %s", exp.member)
		}
	}
	rawReport, _ := os.ReadFile(report)
	data, err := core.ParseJSON(string(rawReport))
	if err != nil {
		t.Fatalf("ParseJSON report: %v", err)
	}
	if !jsonBool(t, jsonField(t, data, "plaintext_verified")) || jsonU64(t, jsonField(t, data, "encrypted_image_count")) != 2 {
		t.Fatalf("unexpected report fields")
	}
	lics, _ := jsonField(t, data, "licenses").AsArray()
	for _, lic := range lics {
		oracle := jsonField(t, lic, "oracle")
		if jsonString(t, jsonField(t, oracle, "state_origin")) != "offline-authorization" || !jsonBool(t, jsonField(t, oracle, "device_state_imported")) {
			t.Fatalf("unexpected license oracle")
		}
	}
	oracleObj, _ := jsonField(t, data, "oracle").AsObject()
	if len(oracleObj) != 1 {
		t.Fatalf("expected collapsed oracle for 2 licenses, got len=%d", len(oracleObj))
	}
	afterInput, _ := os.ReadFile(input)
	if !bytes.Equal(afterInput, origInput) {
		t.Fatalf("input IPA modified")
	}
}

func TestAuthorizationRejectsBadExportsAndMismatchedIPAWithoutWrites(t *testing.T) {
	dir := makePrivateDir(t)
	authPath := filepath.Join(dir, "authorization.fpauth")
	c := loadAuthControls(t)[0]
	ctx := context.Background()
	if err := ExportContainers(ctx, authPath, c.hardware, [][]byte{c.container, c.container}); err != nil {
		t.Fatalf("ExportContainers: %v", err)
	}
	orig, _ := os.ReadFile(authPath)
	if orig[14] != 1 {
		t.Fatalf("duplicate containers should deduplicate to 1, got %d", orig[14])
	}
	err := ExportContainers(ctx, authPath, c.hardware, [][]byte{c.container, c.container})
	if !core.HasErrorKind(err, core.ErrorKindAuthorizationExists) {
		t.Fatalf("expected AuthorizationExists, got: %v", err)
	}
	tampered := append([]byte(nil), orig...)
	tampered[len(tampered)-1] ^= 1
	if _, err := ParseAuthorization(ctx, tampered); err == nil {
		t.Fatalf("tampered export must fail")
	}
	if _, err := ParseAuthorization(ctx, orig[:len(orig)-1]); err == nil {
		t.Fatalf("truncated export must fail")
	}
	alias := filepath.Join(dir, "alias.fpauth")
	_ = os.Symlink(authPath, alias)
	if _, err := LoadAuthorization(ctx, alias); err == nil {
		t.Fatalf("symlink export must fail")
	}
	_ = os.Chmod(authPath, 0o644)
	if _, err := LoadAuthorization(ctx, authPath); err == nil {
		t.Fatalf("0644 export must fail")
	}
	_ = os.Chmod(authPath, 0o600)
	if _, err := LoadAuthorization(ctx, authPath); err != nil {
		t.Fatalf("LoadAuthorization: %v", err)
	}

	input := filepath.Join(dir, "mismatch.ipa")
	output := filepath.Join(dir, "decrypted.ipa")
	report := filepath.Join(dir, "decrypted.json")
	makeAuthIPA(t, input, []struct {
		sinf []byte
		key  Key16
	}{{sinf: c.trapSinf}})
	_, err = DecryptIpaWithAuthorization(ctx, input, output, authPath, report, false)
	if !core.HasErrorKind(err, core.ErrorKindAuthorizationNoMatch) {
		t.Fatalf("expected AuthorizationNoMatch, got: %v", err)
	}
	if _, statErr := os.Stat(output); !os.IsNotExist(statErr) {
		t.Fatalf("output should not exist")
	}
	if _, statErr := os.Stat(report); !os.IsNotExist(statErr) {
		t.Fatalf("report should not exist")
	}
}

func TestAuthorizationProblemTextsAndKindsMatchRust(t *testing.T) {
	state := makePrivateDir(t)
	ctx := context.Background()
	if avail, err := AuthorizationSavedAvailable(ctx, state); err != nil || avail {
		t.Fatalf("expected missing, got %v, %v", avail, err)
	}
	_, err := LoadAuthorization(ctx, AuthorizationSavedPath(state))
	if !core.HasErrorKind(err, core.ErrorKindAuthorizationMissing) {
		t.Fatalf("expected AuthorizationMissing, got: %v", err)
	}
	expectErrorMsg(t, err, "No saved FairPlay authorization. Export it on the Mac signed in to the App Store.")

	dir := makePrivateDir(t)
	garbage := filepath.Join(dir, "garbage.fpauth")
	_ = os.WriteFile(garbage, []byte("IPATFPA0 not an export"), 0o600)
	_, err = AuthorizationImportSaved(ctx, state, garbage, false)
	if !core.HasErrorKind(err, core.ErrorKindAuthorizationInvalid) {
		t.Fatalf("expected AuthorizationInvalid, got: %v", err)
	}
	expectErrorMsg(t, err, "FairPlay authorization could not be read or authenticated.")

	openDir := filepath.Join(t.TempDir(), "open")
	_ = os.Mkdir(openDir, 0o755)
	_ = os.Chmod(openDir, 0o755)
	items := loadAuthControls(t)
	good := filepath.Join(dir, "good.fpauth")
	_ = ExportContainers(ctx, good, items[0].hardware, [][]byte{items[0].container})
	goodBytes, _ := os.ReadFile(good)
	exposed := filepath.Join(openDir, "authorization.fpauth")
	_ = os.WriteFile(exposed, goodBytes, 0o600)
	_, err = LoadAuthorization(ctx, exposed)
	if !core.HasErrorKind(err, core.ErrorKindAuthorizationInvalid) {
		t.Fatalf("expected AuthorizationInvalid for open dir, got: %v", err)
	}

	saved, err := AuthorizationImportSaved(ctx, state, good, false)
	if err != nil {
		t.Fatalf("AuthorizationImportSaved: %v", err)
	}
	_, err = AuthorizationImportSaved(ctx, state, good, false)
	if !core.HasErrorKind(err, core.ErrorKindAuthorizationExists) {
		t.Fatalf("expected AuthorizationExists, got: %v", err)
	}
	_ = os.WriteFile(saved, []byte("corrupt"), 0o600)
	if _, err := AuthorizationSavedAvailable(ctx, state); err == nil {
		t.Fatalf("corrupt saved file must return error")
	}

	_, err = ParseAuthorization(ctx, []byte("IPATFPA1"))
	expectErrorMsg(t, err, "Missing hardware binding.")
	_, err = ParseAuthorization(ctx, []byte("IPATFPA1abcdef"))
	expectErrorMsg(t, err, "Missing database count.")
	_, err = ParseAuthorization(ctx, append([]byte("IPATFPA1abcdef"), 3))
	expectErrorMsg(t, err, "Invalid authorization database count.")
	one := append([]byte("IPATFPA1abcdef"), 1)
	_, err = ParseAuthorization(ctx, one)
	expectErrorMsg(t, err, "Missing database length.")
	var lenBuf [4]byte
	binary.LittleEndian.PutUint32(lenBuf[:], MaxStateBytes+1)
	_, err = ParseAuthorization(ctx, append(append([]byte(nil), one...), lenBuf[:]...))
	expectErrorMsg(t, err, "Authorization database exceeds its size limit.")
	binary.LittleEndian.PutUint32(lenBuf[:], 10)
	_, err = ParseAuthorization(ctx, append(append([]byte(nil), one...), lenBuf[:]...))
	expectErrorMsg(t, err, "Truncated authorization database.")
}

func TestAuthorizationLicenseObservesCancellation(t *testing.T) {
	items := loadAuthControls(t)
	dir := makePrivateDir(t)
	path := filepath.Join(dir, "authorization.fpauth")
	ctx := context.Background()
	_ = ExportContainers(ctx, path, items[0].hardware, [][]byte{items[0].container, items[1].container})
	auth, err := LoadAuthorization(ctx, path)
	if err != nil {
		t.Fatalf("LoadAuthorization: %v", err)
	}
	if _, err := auth.License(ctx, items[0].sinf); err != nil {
		t.Fatalf("License: %v", err)
	}
	expectCancelled(t, func(cctx context.Context) error {
		_, err := auth.License(cctx, items[0].sinf)
		return err
	})
	_, err = auth.License(ctx, items[0].trapSinf)
	if !core.HasErrorKind(err, core.ErrorKindAuthorizationNoMatch) {
		t.Fatalf("expected AuthorizationNoMatch, got: %v", err)
	}
}
