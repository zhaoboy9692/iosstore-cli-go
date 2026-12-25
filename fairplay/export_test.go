package fairplay

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"iosstore/core"
)

func TestExportEncodeVerifyWireFormatAndTampering(t *testing.T) {
	ctx := context.Background()
	controls := loadAuthControls(t)
	if len(controls) != 2 {
		t.Fatalf("expected 2 public controls, got %d", len(controls))
	}
	first := controls[0]
	second := controls[1]
	if first.hardware != second.hardware {
		t.Fatalf("fixture hardware mismatch")
	}

	// Encode both databases and verify exact IPATFPA1 wire format (byte-for-byte Rust parity).
	encoded, err := EncodeAndVerifyAuthorization(ctx, first.hardware, [][]byte{first.container, second.container})
	if err != nil {
		t.Fatalf("EncodeAndVerifyAuthorization: %v", err)
	}
	var want bytes.Buffer
	want.WriteString("IPATFPA1")
	want.Write(first.hardware[:])
	want.WriteByte(2)
	for _, c := range [][]byte{first.container, second.container} {
		var le [4]byte
		binary.LittleEndian.PutUint32(le[:], uint32(len(c)))
		want.Write(le[:])
		want.Write(c)
	}
	if !bytes.Equal(encoded, want.Bytes()) {
		t.Fatalf("wire format mismatch: len=%d want=%d", len(encoded), want.Len())
	}

	// Verify via VerifyAuthorizationBytes and existing ParseAuthorization.
	verified, err := VerifyAuthorizationBytes(ctx, encoded)
	if err != nil {
		t.Fatalf("VerifyAuthorizationBytes: %v", err)
	}
	if verified.DatabaseCount != 2 || verified.Hardware != first.hardware || len(verified.StateHashes) != 2 {
		t.Fatalf("unexpected verified summary: %+v", verified)
	}
	parsed, err := ParseAuthorization(ctx, encoded)
	if err != nil {
		t.Fatalf("ParseAuthorization: %v", err)
	}
	defer parsed.Wipe()

	// Deduplicates identical databases.
	dedup, err := EncodeAndVerifyAuthorization(ctx, first.hardware, [][]byte{first.container, first.container})
	if err != nil {
		t.Fatalf("EncodeAndVerifyAuthorization(dup): %v", err)
	}
	if dedup[14] != 1 {
		t.Fatalf("expected deduplicated count=1, got %d", dedup[14])
	}

	// Tampered or truncated buffer must fail authentication.
	tampered := append([]byte(nil), encoded...)
	tampered[len(tampered)-1] ^= 0x01
	if _, err := VerifyAuthorizationBytes(ctx, tampered); err == nil {
		t.Fatal("VerifyAuthorizationBytes accepted tampered payload")
	}
	if _, err := VerifyAuthorizationBytes(ctx, encoded[:len(encoded)-1]); err == nil {
		t.Fatal("VerifyAuthorizationBytes accepted truncated payload")
	}
	// Wrong hardware binding must fail authentication.
	wrongHW := first.hardware
	wrongHW[5] ^= 0xFF
	if _, err := EncodeAndVerifyAuthorization(ctx, wrongHW, [][]byte{first.container}); err == nil {
		t.Fatal("EncodeAndVerifyAuthorization accepted mismatched hardware MAC")
	}
}

func TestExportAuthorizationFileRoundtripAndImport(t *testing.T) {
	ctx := context.Background()
	controls := loadAuthControls(t)
	c := controls[0]

	dir := makePrivateDir(t)
	sidbPath := filepath.Join(dir, "SC Info.sidb")
	if err := os.WriteFile(sidbPath, c.container, 0o600); err != nil {
		t.Fatalf("write sidb: %v", err)
	}
	outPath := filepath.Join(dir, "authorization.fpauth")

	hw := c.hardware
	summary, err := ExportAuthorization(ctx, ExportOptions{
		OutputPath:  outPath,
		Force:       false,
		SIDBPath:    sidbPath,
		HardwareMAC: &hw,
	})
	if err != nil {
		t.Fatalf("ExportAuthorization: %v", err)
	}
	if summary.DatabaseCount != 1 || summary.HardwareMAC != c.hardware || summary.Bytes != 15+4+len(c.container) {
		t.Fatalf("unexpected summary: %+v", summary)
	}
	info, err := os.Stat(outPath)
	if err != nil {
		t.Fatalf("stat output: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("output permissions = %o, want 0600", perm)
	}

	// Without Force, overwriting must fail.
	if _, err := ExportAuthorization(ctx, ExportOptions{
		OutputPath:  outPath,
		Force:       false,
		SIDBPath:    sidbPath,
		HardwareMAC: &hw,
	}); err == nil {
		t.Fatal("expected Force=false to reject existing file")
	}

	// With Force=true, overwriting succeeds.
	if _, err := ExportAuthorization(ctx, ExportOptions{
		OutputPath:  outPath,
		Force:       true,
		SIDBPath:    sidbPath,
		HardwareMAC: &hw,
	}); err != nil {
		t.Fatalf("ExportAuthorization(Force=true): %v", err)
	}

	// VerifyAuthorizationFile + AuthorizationImportSaved roundtrip.
	verified, err := VerifyAuthorizationFile(ctx, outPath)
	if err != nil {
		t.Fatalf("VerifyAuthorizationFile: %v", err)
	}
	if verified.DatabaseCount != 1 || verified.Hardware != c.hardware {
		t.Fatalf("VerifyAuthorizationFile mismatch: %+v", verified)
	}
	stateDir := makePrivateDir(t)
	if _, err := AuthorizationImportSaved(ctx, stateDir, outPath, false); err != nil {
		t.Fatalf("AuthorizationImportSaved: %v", err)
	}
	avail, err := AuthorizationSavedAvailable(ctx, stateDir)
	if err != nil || !avail {
		t.Fatalf("AuthorizationSavedAvailable = (%v, %v), want (true, nil)", avail, err)
	}
}

func TestReadFixedSIDBMetadataGuards(t *testing.T) {
	root := t.TempDir()
	scDir := filepath.Join(root, "SC Info")
	if err := os.Mkdir(scDir, 0o700); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(scDir, "SC Info.sidb")
	if err := os.WriteFile(file, []byte{0, 7, 0, 11}, 0o600); err != nil {
		t.Fatal(err)
	}
	uid := uint32(os.Geteuid())

	// Valid file
	data, found, err := readFixedSIDB(root, []string{"SC Info", "SC Info.sidb"}, &uid)
	if err != nil || !found || !bytes.Equal(data, []byte{0, 7, 0, 11}) {
		t.Fatalf("readFixedSIDB valid = (%x, %v, %v)", data, found, err)
	}

	// Symlink directory component rejected
	if err := os.Symlink("SC Info", filepath.Join(root, "alias")); err != nil {
		t.Fatal(err)
	}
	if _, _, err := readFixedSIDB(root, []string{"alias", "SC Info.sidb"}, &uid); !errors.Is(err, &ExportProblemError{Problem: ExportProblemUnsafeStateMetadata}) {
		t.Fatalf("symlink component err = %v, want UnsafeStateMetadata", err)
	}

	// Hard link rejected
	linkPath := filepath.Join(root, "linked")
	if err := os.Link(file, linkPath); err != nil {
		t.Fatal(err)
	}
	if _, _, err := readFixedSIDB(root, []string{"SC Info", "SC Info.sidb"}, &uid); !errors.Is(err, &ExportProblemError{Problem: ExportProblemStateLinks}) {
		t.Fatalf("hardlink err = %v, want StateLinks", err)
	}
	_ = os.Remove(linkPath)

	// Foreign owner rejected (only when current uid > 500)
	if uid > 500 {
		other := uid + 1
		if _, _, err := readFixedSIDB(root, []string{"SC Info", "SC Info.sidb"}, &other); !errors.Is(err, &ExportProblemError{Problem: ExportProblemStateOwner}) {
			t.Fatalf("foreign owner err = %v, want StateOwner", err)
		}
	}

	// Unsafe components rejected
	for _, bad := range []string{"", ".", "..", "../SC Info.sidb", "/etc/passwd"} {
		if _, _, err := readFixedSIDB(root, []string{bad}, &uid); err == nil {
			t.Errorf("readFixedSIDB accepted unsafe component %q", bad)
		}
	}

	// Missing returns (nil, false, nil)
	if _, found, err := readFixedSIDB(root, []string{"missing"}, &uid); err != nil || found {
		t.Fatalf("missing file = (found=%v, err=%v), want (false, nil)", found, err)
	}

	// Snapshot checks header/empty/duplicate
	if _, err := NewCheckedSIDBSnapshot(nil); !errors.Is(err, &ExportProblemError{Problem: ExportProblemMissingState}) {
		t.Fatalf("empty snapshot err = %v", err)
	}
	if _, err := NewCheckedSIDBSnapshot([]SIDBStateFile{{Source: SIDBSourceShared, Bytes: []byte{0, 7, 0, 12}}}); !errors.Is(err, &ExportProblemError{Problem: ExportProblemUnsupportedStateFormat}) {
		t.Fatalf("bad magic snapshot err = %v", err)
	}
}

func TestHardwareMACParsingAndIORegPlist(t *testing.T) {
	for _, s := range []string{"01:02:03:04:05:06", "01-02-03-04-05-06", "010203040506", "  01:02:03:04:05:06  "} {
		mac, err := ParseHardwareMAC(s)
		if err != nil {
			t.Fatalf("ParseHardwareMAC(%q): %v", s, err)
		}
		if mac != [6]byte{1, 2, 3, 4, 5, 6} {
			t.Fatalf("ParseHardwareMAC(%q) = %x", s, mac)
		}
		if got := FormatHardwareMAC(mac); got != "01:02:03:04:05:06" {
			t.Fatalf("FormatHardwareMAC = %q", got)
		}
	}
	if _, err := ParseHardwareMAC("not-a-mac"); err == nil {
		t.Fatal("ParseHardwareMAC accepted invalid MAC")
	}

	// Pure-Go IORegistry plist parser parity with hardware.rs
	tree := core.PlistDictValue(
		core.PlistMember{Key: "IOMACAddress", Value: core.PlistDataValue([]byte{1, 2, 3, 4, 5, 6})},
		core.PlistMember{
			Key: "IORegistryEntryChildren",
			Value: core.PlistArrayValue(
				core.PlistDictValue(
					core.PlistMember{Key: "BSD Name", Value: core.PlistStringValue("en0")},
					core.PlistMember{Key: "IOBuiltin", Value: core.PlistBoolValue(true)},
				),
			),
		},
	)
	xmlBytes, err := tree.ToXML()
	if err != nil {
		t.Fatalf("ToXML: %v", err)
	}
	mac, err := ParseIORegHardwareMAC(xmlBytes, "en0")
	if err != nil || mac != [6]byte{1, 2, 3, 4, 5, 6} {
		t.Fatalf("ParseIORegHardwareMAC(en0) = (%x, %v)", mac, err)
	}
	// Array-rooted plist (as emitted by `ioreg -r -c IOEthernetController -a -l`)
	arrTree := core.PlistArrayValue(tree)
	arrXML, err := arrTree.ToXML()
	if err != nil {
		t.Fatalf("arrTree.ToXML: %v", err)
	}
	mac2, err := ParseIORegHardwareMAC(arrXML, "en0")
	if err != nil || mac2 != [6]byte{1, 2, 3, 4, 5, 6} {
		t.Fatalf("ParseIORegHardwareMAC(array root, en0) = (%x, %v)", mac2, err)
	}
	if _, err := ParseIORegHardwareMAC(xmlBytes, "en9"); err == nil {
		t.Fatal("ParseIORegHardwareMAC accepted nonexistent interface en9")
	}
}
