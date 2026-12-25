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

func zipExtras(t *testing.T, path, name string) ([]byte, []byte) {
	t.Helper()
	a, err := core.OpenZipFile(path)
	if err != nil {
		t.Fatalf("OpenZipFile: %v", err)
	}
	defer a.Close()
	idx, ok := a.Find(name)
	if !ok {
		t.Fatalf("missing %s in %s", name, path)
	}
	local, err := a.LocalExtra(idx)
	if err != nil {
		t.Fatalf("LocalExtra: %v", err)
	}
	return local, a.Entry(idx).CentralExtra
}

func writeTestModel(t *testing.T, dir string, data []byte, name string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, data, 0o600); err != nil {
		t.Fatalf("WriteFile model: %v", err)
	}
	return p
}

func decryptWithModelTrusted(input, output, model, report string, force bool, trust *Trust) (IpaDecryptResult, error) {
	if trust == nil {
		trust = PinnedTrust()
	}
	return DecryptIpaTrusted(context.Background(), input, output, LicenseSource{
		Kind: LicenseSourceModel,
		Path: model,
	}, report, force, trust)
}

func extraOptions(fields []struct {
	id      uint16
	data    []byte
	central bool
}) core.ZipFileOptions {
	opts := core.DefaultZipFileOptions()
	for _, f := range fields {
		var hdr [4]byte
		binary.LittleEndian.PutUint16(hdr[0:], f.id)
		binary.LittleEndian.PutUint16(hdr[2:], uint16(len(f.data)))
		if f.central {
			opts.CentralExtra = append(opts.CentralExtra, hdr[:]...)
			opts.CentralExtra = append(opts.CentralExtra, f.data...)
		} else {
			opts.LocalExtra = append(opts.LocalExtra, hdr[:]...)
			opts.LocalExtra = append(opts.LocalExtra, f.data...)
		}
	}
	return opts
}

func TestIpaDecryptsWithPrivateModelAndPreservesOtherMembers(t *testing.T) {
	dir := t.TempDir()
	input := filepath.Join(dir, "source.ipa")
	output := filepath.Join(dir, "decrypted.ipa")
	report := filepath.Join(dir, "decrypted.json")
	logical := filled16(0x31)
	model, sinfBytes := modelAndSinf(t, logical)
	modelPath := writeTestModel(t, dir, model, "enrollment.bin")
	encrypted, rec, plain := encryptedFixture(t, logical)
	extra := extraOptions([]struct {
		id      uint16
		data    []byte
		central bool
	}{
		{0xcafe, []byte{1, 2, 3}, false},
		{0xbeef, []byte{4, 5, 6}, true},
	})
	writeTestZip(t, input, []zipTestMember{
		{name: "Payload/A.app/SC_Info/A.sinf", data: sinfBytes},
		{name: "Payload/A.app/SC_Info/A.v5.supf", data: makeSupfRecords([]PageRecord{rec})},
		{name: "Payload/A.app/A", data: encrypted, opts: extra},
		{name: "Payload/A.app/Info.plist", data: []byte("unchanged"), opts: extra},
		{name: "Payload/A.app/Resources/ignored.SINF", data: []byte("other")},
	})
	origLocal, origCentral := zipExtras(t, input, "Payload/A.app/A")
	if bytes.Equal(origLocal, origCentral) {
		t.Fatalf("expected distinct local/central extras")
	}
	inputBefore, _ := os.ReadFile(input)
	res, err := decryptWithModelTrusted(input, output, modelPath, report, false, nil)
	if err != nil {
		t.Fatalf("decrypt: %v", err)
	}
	if res.EncryptedImages != 1 || res.DecryptedPages != 1 || res.PlaintextVerified {
		t.Fatalf("unexpected result: %+v", res)
	}
	rawReport, _ := os.ReadFile(report)
	data, err := core.ParseJSON(string(rawReport))
	if err != nil {
		t.Fatalf("ParseJSON: %v", err)
	}
	if jsonString(t, jsonField(t, jsonField(t, data, "output"), "sha256")) != res.OutputSHA256 {
		t.Fatalf("output sha256 mismatch")
	}
	if jsonString(t, jsonField(t, jsonField(t, data, "output"), "mode")) != "0600" {
		t.Fatalf("output mode mismatch")
	}
	outObj := jsonField(t, data, "output")
	if outObj.Get("bytes") != nil {
		t.Fatalf("unexpected output.bytes")
	}
	if jsonU64(t, jsonField(t, data, "encrypted_image_count")) != 1 || jsonU64(t, jsonField(t, data, "decrypted_page_count")) != 1 {
		t.Fatalf("counts mismatch")
	}
	if jsonString(t, jsonField(t, data, "provider")) != "current-sinf-whitebox-direct-v1" {
		t.Fatalf("provider mismatch")
	}
	oracle := jsonField(t, data, "oracle")
	if jsonString(t, jsonField(t, oracle, "request_selector")) != "00000007:00000009" ||
		jsonU64(t, jsonField(t, oracle, "model_version")) != 1 ||
		jsonString(t, jsonField(t, oracle, "state_origin")) != "external-enrollment-model" {
		t.Fatalf("oracle mismatch")
	}
	if jsonBool(t, jsonField(t, data, "plaintext_verified")) || jsonBool(t, jsonField(t, data, "signature_verified")) {
		t.Fatalf("verified flags mismatch")
	}
	if jsonString(t, jsonField(t, data, "schema")) != "ipatool-fairplay-decryption-v2" {
		t.Fatalf("schema mismatch")
	}
	images, _ := jsonField(t, data, "images").AsArray()
	if len(images) != 1 {
		t.Fatalf("expected 1 image")
	}
	img := images[0]
	if jsonString(t, jsonField(t, img, "architecture")) != "arm64e" ||
		jsonU64(t, jsonField(t, img, "cryptoff")) != 4096 ||
		jsonU64(t, jsonField(t, img, "cryptsize")) != 4096 ||
		jsonString(t, jsonField(t, img, "plaintext_validation")) != "unavailable-no-pre-encryption-hashes" ||
		!jsonBool(t, jsonField(t, img, "exact_mutation_scope")) ||
		jsonString(t, jsonField(t, img, "ordered_page_keys_sha256")) != "faae625eb5ec65fddbefe83887fe0535163b7b4653a7fdf5843d39d832182f80" ||
		jsonString(t, jsonField(t, img, "app_mask_sha256")) != "c6f10e37c99d2243bf590f0f0e2beed406b0391e056d255d3c12e194135fdb01" {
		t.Fatalf("image report mismatch: %s", img.Dump())
	}
	if _, err := decryptWithModelTrusted(input, output, modelPath, report, false, nil); err == nil {
		t.Fatalf("must refuse overwrite without force")
	}
	if _, err := decryptWithModelTrusted(input, output, modelPath, report, true, nil); err != nil {
		t.Fatalf("force overwrite failed: %v", err)
	}
	inputAfter, _ := os.ReadFile(input)
	if !bytes.Equal(inputBefore, inputAfter) {
		t.Fatalf("input modified")
	}
	outLocal, outCentral := zipExtras(t, output, "Payload/A.app/A")
	if !bytes.Equal(outLocal, origLocal) || !bytes.Equal(outCentral, origCentral) {
		t.Fatalf("extras not preserved")
	}
	decrypted := readTestZipMember(t, output, "Payload/A.app/A")
	if !bytes.Equal(decrypted[PageBytes:2*PageBytes], plain) {
		t.Fatalf("decrypted page mismatch")
	}
	if !bytes.Equal(readTestZipMember(t, output, "Payload/A.app/Info.plist"), []byte("unchanged")) ||
		!bytes.Equal(readTestZipMember(t, output, "Payload/A.app/Resources/ignored.SINF"), []byte("other")) {
		t.Fatalf("other members not preserved")
	}
	fi, _ := os.Stat(output)
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("output mode=%o, want 0600", fi.Mode().Perm())
	}
}

func TestIpaPublishesPlaintextCoverageAndRejectsWrongLastPageWithoutReplacingOutputs(t *testing.T) {
	dir := t.TempDir()
	input := filepath.Join(dir, "synthetic.ipa")
	output := filepath.Join(dir, "decrypted.ipa")
	report := filepath.Join(dir, "report.json")
	logical := filled16(0x31)
	model, sinfBytes := modelAndSinf(t, logical)
	modelPath := writeTestModel(t, dir, model, "model.bin")
	image, records, plain := preEncryptionFixture(t, logical, 12, nil)
	makeIPA := func(tbl []PageRecord) {
		writeTestZip(t, input, []zipTestMember{
			{name: "Payload/A.app/A", data: image},
			{name: "Payload/A.app/SC_Info/A.sinf", data: sinfBytes},
			{name: "Payload/A.app/SC_Info/A.v5.supf", data: makeSupfRecords(tbl)},
		})
	}
	makeIPA(records)
	res, err := decryptWithModelTrusted(input, output, modelPath, report, false, nil)
	if err != nil || !res.PlaintextVerified || res.DecryptedPages != 2 {
		t.Fatalf("unexpected result: %+v, err=%v", res, err)
	}
	if !bytes.Equal(readTestZipMember(t, output, "Payload/A.app/A")[PageBytes:3*PageBytes], plain) {
		t.Fatalf("plaintext mismatch")
	}
	validOut, _ := os.ReadFile(output)
	validRep, _ := os.ReadFile(report)
	records[1][0] ^= 1
	makeIPA(records)
	if _, err := decryptWithModelTrusted(input, output, modelPath, report, true, nil); err == nil {
		t.Fatalf("wrong last page must fail")
	}
	afterOut, _ := os.ReadFile(output)
	afterRep, _ := os.ReadFile(report)
	if !bytes.Equal(afterOut, validOut) || !bytes.Equal(afterRep, validRep) {
		t.Fatalf("previous outputs altered on failure")
	}
	_ = os.Remove(output)
	_ = os.Remove(report)
	if _, err := decryptWithModelTrusted(input, output, modelPath, report, false, nil); err == nil {
		t.Fatalf("expected failure")
	}
	if pathExists(output) || pathExists(report) {
		t.Fatalf("outputs should not exist")
	}
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".tmp") {
			t.Fatalf("leftover staging file: %s", e.Name())
		}
	}
}

func TestIpaSignedSuppUsesFileOriginPagesAndPreservesOutputsOnAuthFailure(t *testing.T) {
	vectors := loadVectors(t, "fairplay-key-table-public-vectors.json")
	trust := syntheticTrust(t, vectors)
	controls, _ := jsonField(t, vectors, "controls").AsArray()
	var table []byte
	for _, c := range controls {
		if jsonString(t, jsonField(t, c, "name")) == "p too many records" {
			table = jsonBytes(t, jsonField(t, jsonField(t, c, "files"), "Payload/A.app/SC_Info/A.v4.supp"))
		}
	}
	if len(table) == 0 {
		t.Fatalf("missing test SUPP")
	}
	parsed, err := ParseSupp(table, trust)
	if err != nil {
		t.Fatalf("ParseSupp: %v", err)
	}
	chosen := parsed.Records[1:]
	source, _, plain := preEncryptionFixture(t, filled16(0x31), 12, chosen)
	dir := t.TempDir()
	input := filepath.Join(dir, "synthetic.ipa")
	output := filepath.Join(dir, "decrypted.ipa")
	report := filepath.Join(dir, "report.json")
	model, sinfBytes := modelAndSinf(t, filled16(0x31))
	modelPath := writeTestModel(t, dir, model, "model.bin")
	makeIPA := func(kf []byte) {
		writeTestZip(t, input, []zipTestMember{
			{name: "Payload/A.app/A", data: source},
			{name: "Payload/A.app/SC_Info/A.sinf", data: sinfBytes},
			{name: "Payload/A.app/SC_Info/A.v4.supp", data: kf},
		})
	}
	makeIPA(table)
	if _, err := decryptWithModelTrusted(input, output, modelPath, report, false, nil); err == nil {
		t.Fatalf("PinnedTrust must reject synthetic authority")
	}
	res, err := decryptWithModelTrusted(input, output, modelPath, report, false, trust)
	if err != nil || res.EncryptedImages != 1 || res.DecryptedPages != 2 || !res.PlaintextVerified {
		t.Fatalf("unexpected result: %+v, err=%v", res, err)
	}
	actual := readTestZipMember(t, output, "Payload/A.app/A")
	if !bytes.Equal(actual[PageBytes:3*PageBytes], plain) || binary.LittleEndian.Uint32(actual[48:]) != 0 {
		t.Fatalf("decrypted image mismatch")
	}
	prevOut, _ := os.ReadFile(output)
	prevRep, _ := os.ReadFile(report)
	tampered := append([]byte(nil), table...)
	tampered[len(tampered)-1] ^= 1
	makeIPA(tampered)
	if _, err := decryptWithModelTrusted(input, output, modelPath, report, true, trust); err == nil {
		t.Fatalf("tampered SUPP must fail")
	}
	afterOut, _ := os.ReadFile(output)
	afterRep, _ := os.ReadFile(report)
	if !bytes.Equal(afterOut, prevOut) || !bytes.Equal(afterRep, prevRep) {
		t.Fatalf("outputs modified after auth failure")
	}
}

func TestIpaDecryptsValidNonprefixAndLocalOnlyZipExtras(t *testing.T) {
	for _, centralPayload := range []int{8, 0} {
		dir := t.TempDir()
		input := filepath.Join(dir, "source.ipa")
		output := filepath.Join(dir, "decrypted.ipa")
		logical := filled16(0x31)
		model, sinfBytes := modelAndSinf(t, logical)
		modelPath := writeTestModel(t, dir, model, "model.bin")
		enc, rec, plain := encryptedFixture(t, logical)
		opts := extraOptions([]struct {
			id      uint16
			data    []byte
			central bool
		}{
			{0x5855, make([]byte, 12), false},
			{0x5855, make([]byte, 12), true},
		})
		writeTestZip(t, input, []zipTestMember{
			{name: "Payload/A.app/", opts: opts, dir: true},
			{name: "Payload/A.app/SC_Info/A.sinf", data: sinfBytes, opts: opts},
			{name: "Payload/A.app/SC_Info/A.v5.supf", data: makeSupfRecords([]PageRecord{rec}), opts: opts},
			{name: "Payload/A.app/A", data: enc, opts: opts},
			{name: "Payload/A.app/Info.plist", data: []byte("unchanged"), opts: opts},
			{name: "Payload/A.app/tiny", data: []byte("x"), opts: opts},
		})
		a, err := core.OpenZipFile(input)
		if err != nil {
			t.Fatalf("OpenZipFile: %v", err)
		}
		type pos struct {
			start   int
			nameLen int
		}
		var positions []pos
		for _, e := range a.Entries() {
			positions = append(positions, pos{int(e.CentralHeaderStart), len(e.Name)})
		}
		_ = a.Close()
		data, _ := os.ReadFile(input)
		removed := 4
		if centralPayload == 0 {
			removed = 16
		}
		for i := len(positions) - 1; i >= 0; i-- {
			p := positions[i]
			extraOff := p.start + 46 + p.nameLen
			var size uint16 = 12
			if centralPayload == 0 {
				size = 0
			}
			binary.LittleEndian.PutUint16(data[p.start+30:], size)
			if centralPayload != 0 {
				binary.LittleEndian.PutUint16(data[extraOff+2:], 8)
			}
			delStart := extraOff + 16 - removed
			delEnd := extraOff + 16
			data = append(data[:delStart], data[delEnd:]...)
		}
		end := len(data) - 22
		oldCDSize := binary.LittleEndian.Uint32(data[end+12:])
		binary.LittleEndian.PutUint32(data[end+12:], oldCDSize-uint32(removed*len(positions)))
		_ = os.WriteFile(input, data, 0o600)
		origLocal, origCentral := zipExtras(t, input, "Payload/A.app/A")
		res, err := decryptWithModelTrusted(input, output, modelPath, "", false, nil)
		if err != nil || res.DecryptedPages != 1 {
			t.Fatalf("centralPayload=%d: err=%v res=%+v", centralPayload, err, res)
		}
		outLocal, outCentral := zipExtras(t, output, "Payload/A.app/A")
		if !bytes.Equal(outLocal, origLocal) || !bytes.Equal(outCentral, origCentral) {
			t.Fatalf("centralPayload=%d: extras mismatch", centralPayload)
		}
		if !bytes.Equal(readTestZipMember(t, output, "Payload/A.app/A")[PageBytes:2*PageBytes], plain) {
			t.Fatalf("plaintext mismatch")
		}
	}
}

func TestIpaDecryptsTwoEncryptedSlicesInOneUniversalMachO(t *testing.T) {
	dir := t.TempDir()
	input := filepath.Join(dir, "source.ipa")
	output := filepath.Join(dir, "decrypted.ipa")
	report := filepath.Join(dir, "decrypted.json")
	logical := filled16(0x31)
	model, sinfBytes := modelAndSinf(t, logical)
	modelPath := writeTestModel(t, dir, model, "model.bin")
	templ, rec, plain := encryptedFixture(t, logical)
	fat := make([]byte, PageBytes*7)
	be32At(fat, 0, 0xcafebabe)
	be32At(fat, 4, 2)
	offsets := [2]int{PageBytes, PageBytes * 4}
	for i, off := range offsets {
		thin := append([]byte(nil), templ...)
		copy(thin[PageBytes:], plain)
		encryptPage(t, thin, PageBytes, logical, rec, uint64(off+PageBytes))
		slot := PageBytes*2 + 20 + 44 + 32
		h := sha256Sum(thin[PageBytes : 2*PageBytes])
		copy(thin[slot:], h[:])
		entry := 8 + i*20
		be32At(fat, entry, 0x0100000c)
		be32At(fat, entry+4, 2)
		be32At(fat, entry+8, uint32(off))
		be32At(fat, entry+12, uint32(len(thin)))
		be32At(fat, entry+16, 12)
		copy(fat[off:], thin)
	}
	writeTestZip(t, input, []zipTestMember{
		{name: "Payload/A.app/SC_Info/A.sinf", data: sinfBytes},
		{name: "Payload/A.app/SC_Info/A.v5.supf", data: makeSupfRecords([]PageRecord{rec})},
		{name: "Payload/A.app/A", data: fat},
	})
	res, err := decryptWithModelTrusted(input, output, modelPath, report, false, nil)
	if err != nil || res.EncryptedImages != 2 || res.DecryptedPages != 2 {
		t.Fatalf("unexpected result: %+v, err=%v", res, err)
	}
	decrypted := readTestZipMember(t, output, "Payload/A.app/A")
	for _, off := range offsets {
		if binary.LittleEndian.Uint32(decrypted[off+48:]) != 0 || !bytes.Equal(decrypted[off+PageBytes:off+2*PageBytes], plain) {
			t.Fatalf("slice at %#x mismatch", off)
		}
	}
}

func TestIpaPublicationRollsBackOutputWhenReportCannotBeWritten(t *testing.T) {
	dir := t.TempDir()
	first, _ := core.CreateTempFileIn(dir, ".tmp")
	defer first.Close()
	second, _ := core.CreateTempFileIn(dir, ".tmp")
	defer second.Close()
	output := filepath.Join(dir, "output.ipa")
	report := filepath.Join(dir, "report.json")
	_ = os.Mkdir(report, 0o700)
	err := PublishStaged([]StagedFile{
		{Staged: first.Path(), Destination: output},
		{Staged: second.Path(), Destination: report},
	}, false)
	if err == nil {
		t.Fatalf("expected failure")
	}
	if pathExists(output) || !isDirectory(report) {
		t.Fatalf("rollback failed")
	}
}

func TestIpaForcedPublicationRestoresPreviousOutputOnFailure(t *testing.T) {
	dir := t.TempDir()
	output := filepath.Join(dir, "output.ipa")
	report := filepath.Join(dir, "missing", "report.json")
	_ = os.WriteFile(output, []byte("previous"), 0o600)
	first, _ := core.CreateTempFileIn(dir, ".tmp")
	defer first.Close()
	_, _ = first.File().WriteString("replacement")
	second, _ := core.CreateTempFileIn(dir, ".tmp")
	defer second.Close()
	err := PublishStaged([]StagedFile{
		{Staged: first.Path(), Destination: output},
		{Staged: second.Path(), Destination: report},
	}, true)
	if err == nil {
		t.Fatalf("expected failure")
	}
	got, _ := os.ReadFile(output)
	if string(got) != "previous" || pathExists(report) {
		t.Fatalf("previous output not restored")
	}
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".fairplay-backup-") {
			t.Fatalf("leftover backup dir: %s", e.Name())
		}
	}
}

func TestIpaForcedPublicationReplacesBothOutputs(t *testing.T) {
	dir := t.TempDir()
	output := filepath.Join(dir, "output.ipa")
	report := filepath.Join(dir, "report.json")
	_ = os.WriteFile(output, []byte("old output"), 0o600)
	_ = os.WriteFile(report, []byte("old report"), 0o600)
	first, _ := core.CreateTempFileIn(dir, ".tmp")
	defer first.Close()
	_, _ = first.File().WriteString("new output")
	second, _ := core.CreateTempFileIn(dir, ".tmp")
	defer second.Close()
	_, _ = second.File().WriteString("new report")
	if err := PublishStaged([]StagedFile{
		{Staged: first.Path(), Destination: output},
		{Staged: second.Path(), Destination: report},
	}, true); err != nil {
		t.Fatalf("PublishStaged: %v", err)
	}
	first.Keep()
	second.Keep()
	outBytes, _ := os.ReadFile(output)
	repBytes, _ := os.ReadFile(report)
	if string(outBytes) != "new output" || string(repBytes) != "new report" {
		t.Fatalf("outputs not replaced")
	}
}

func TestIpaRepeatedEmptyDirectoryMarkersDoNotHideDuplicates(t *testing.T) {
	dir := t.TempDir()
	input := filepath.Join(dir, "source.ipa")
	output := filepath.Join(dir, "decrypted.ipa")
	model, sinfBytes := modelAndSinf(t, filled16(0x31))
	image, records, plain := preEncryptionFixture(t, filled16(0x31), 12, nil)
	modelPath := writeTestModel(t, dir, model, "model.bin")
	writeTestZip(t, input, []zipTestMember{
		{name: "Payload/A.app/", dir: true},
		{name: "Payload/B.app/", dir: true},
		{name: "Payload/A.app/A", data: image},
		{name: "Payload/A.app/SC_Info/A.sinf", data: sinfBytes},
		{name: "Payload/A.app/SC_Info/A.v5.supf", data: makeSupfRecords(records)},
	})
	orig, _ := os.ReadFile(input)
	orig = bytes.ReplaceAll(orig, []byte("Payload/B.app/"), []byte("Payload/A.app/"))
	_ = os.WriteFile(input, orig, 0o600)
	res, err := decryptWithModelTrusted(input, output, modelPath, "", false, nil)
	if err != nil || !res.PlaintextVerified {
		t.Fatalf("expected success for repeated empty dir markers: %v", err)
	}
	if !bytes.Equal(readTestZipMember(t, output, "Payload/A.app/A")[PageBytes:3*PageBytes], plain) {
		t.Fatalf("plaintext mismatch")
	}
	var markers []int
	newName := []byte("Payload/A.app/")
	for off := 0; off+46+len(newName) <= len(orig); off++ {
		if bytes.Equal(orig[off:off+4], []byte("PK\x01\x02")) &&
			int(core.LE16(orig[off+28:])) == len(newName) &&
			bytes.Equal(orig[off+46:off+46+len(newName)], newName) {
			markers = append(markers, off)
		}
	}
	if len(markers) != 2 {
		t.Fatalf("expected 2 central markers, got %d", len(markers))
	}
	for _, m := range markers {
		changed := append([]byte(nil), orig...)
		le32At(changed, m+24, 1)
		_ = os.WriteFile(input, changed, 0o600)
		_, err := decryptWithModelTrusted(input, output, modelPath, "", true, nil)
		expectErrorMsg(t, err, `duplicate IPA member "Payload/A.app/"`)
	}
}

func TestIpaDirectoryZip64EmptySizeIsExplicitAndUnambiguous(t *testing.T) {
	var header [42]byte
	binary.LittleEndian.PutUint32(header[20:], 0xffffffff)
	extra := append([]byte{1, 0, 8, 0}, make([]byte, 8)...)
	name := []byte("Payload/A.app/")
	empty, err := EmptyDirectoryMarker(name, header, extra)
	if err != nil || !empty {
		t.Fatalf("expected empty=true, got %v, %v", empty, err)
	}
	nonEmpty := append([]byte(nil), extra...)
	nonEmpty[4] = 1
	empty, err = EmptyDirectoryMarker(name, header, nonEmpty)
	if err != nil || empty {
		t.Fatalf("expected empty=false, got %v, %v", empty, err)
	}
	if _, err := EmptyDirectoryMarker(name, header, nil); err == nil {
		t.Fatalf("missing ZIP64 size must fail")
	}
	if _, err := EmptyDirectoryMarker(name, header, extra[:7]); err == nil {
		t.Fatalf("truncated ZIP64 size must fail")
	}
	if _, err := EmptyDirectoryMarker(name, header, append(append([]byte(nil), extra...), extra...)); err == nil {
		t.Fatalf("duplicate ZIP64 size must fail")
	}
	empty, err = EmptyDirectoryMarker([]byte("Payload/A.app/A"), header, extra)
	if err != nil || empty {
		t.Fatalf("non-directory must return false")
	}
}

func TestIpaRejectsDuplicateRawZipMembersBeforeModelRequirement(t *testing.T) {
	dir := t.TempDir()
	input := filepath.Join(dir, "source.ipa")
	output := filepath.Join(dir, "decrypted.ipa")
	writeTestZip(t, input, []zipTestMember{
		{name: "Payload/A.app/A", data: []byte("data")},
		{name: "Payload/A.app/B", data: []byte("data")},
	})
	data, _ := os.ReadFile(input)
	data = bytes.ReplaceAll(data, []byte("Payload/A.app/B"), []byte("Payload/A.app/A"))
	_ = os.WriteFile(input, data, 0o600)
	_, err := decryptWithModelTrusted(input, output, dir, "", false, nil)
	expectErrorMsg(t, err, `duplicate IPA member "Payload/A.app/A"`)
	if pathExists(output) {
		t.Fatalf("output must not exist")
	}
}

func TestIpaReportsMissingSupfAndUnencryptedIPAs(t *testing.T) {
	dir := t.TempDir()
	input := filepath.Join(dir, "source.ipa")
	output := filepath.Join(dir, "decrypted.ipa")
	model, _ := modelAndSinf(t, filled16(0x12))
	modelPath := writeTestModel(t, dir, model, "model.bin")
	enc, _, _ := encryptedFixture(t, filled16(0x12))
	writeTestZip(t, input, []zipTestMember{{name: "Payload/A.app/A", data: enc}})
	_, err := decryptWithModelTrusted(input, output, modelPath, "", false, nil)
	expectErrorChainLayer(t, err, "encrypted image has no adjacent SUPF or SUPP")
	writeTestZip(t, input, []zipTestMember{{name: "Payload/A.app/Info.plist", data: []byte("plain")}})
	_, err = decryptWithModelTrusted(input, output, modelPath, "", false, nil)
	expectErrorMsg(t, err, "IPA contains no supported encrypted Mach-O images")
	if pathExists(output) {
		t.Fatalf("output must not exist")
	}
}

func TestIpaDestinationRulesMatchRust(t *testing.T) {
	dir := t.TempDir()
	input := filepath.Join(dir, "source.ipa")
	logical := filled16(0x31)
	model, sinfBytes := modelAndSinf(t, logical)
	modelPath := writeTestModel(t, dir, model, "model.bin")
	enc, rec, _ := encryptedFixture(t, logical)
	writeTestZip(t, input, []zipTestMember{
		{name: "Payload/A.app/SC_Info/A.sinf", data: sinfBytes},
		{name: "Payload/A.app/SC_Info/A.v5.supf", data: makeSupfRecords([]PageRecord{rec})},
		{name: "Payload/A.app/A", data: enc},
	})
	_, err := decryptWithModelTrusted(input, input, modelPath, "", true, nil)
	expectErrorMsg(t, err, "refusing to overwrite FairPlay input or private authorization or model")
	_, err = decryptWithModelTrusted(input, modelPath, modelPath, "", true, nil)
	expectErrorMsg(t, err, "refusing to overwrite FairPlay input or private authorization or model")
	same := filepath.Join(dir, "same")
	_, err = decryptWithModelTrusted(input, same, modelPath, same, false, nil)
	expectErrorMsg(t, err, "FairPlay output and report paths must be distinct")
	folder := filepath.Join(dir, "folder")
	_ = os.Mkdir(folder, 0o700)
	_, err = decryptWithModelTrusted(input, folder, modelPath, "", true, nil)
	expectErrorMsg(t, err, fmt.Sprintf("FairPlay destination is not a regular file: %s", folder))
	_, err = decryptWithModelTrusted(filepath.Join(dir, "absent.ipa"), filepath.Join(dir, "x.ipa"), modelPath, "", false, nil)
	expectErrorMsg(t, err, "resolve FairPlay input IPA")
	nested := filepath.Join(dir, "a", "b", "out.ipa")
	if _, err := decryptWithModelTrusted(input, nested, modelPath, "", false, nil); err != nil {
		t.Fatalf("nested destination failed: %v", err)
	}
	if !pathExists(nested) {
		t.Fatalf("nested output missing")
	}
}

func TestIpaObservesCancellationWithoutOutputs(t *testing.T) {
	dir := t.TempDir()
	input := filepath.Join(dir, "source.ipa")
	output := filepath.Join(dir, "decrypted.ipa")
	logical := filled16(0x31)
	model, sinfBytes := modelAndSinf(t, logical)
	modelPath := writeTestModel(t, dir, model, "model.bin")
	enc, rec, _ := encryptedFixture(t, logical)
	writeTestZip(t, input, []zipTestMember{
		{name: "Payload/A.app/SC_Info/A.sinf", data: sinfBytes},
		{name: "Payload/A.app/SC_Info/A.v5.supf", data: makeSupfRecords([]PageRecord{rec})},
		{name: "Payload/A.app/A", data: enc},
	})
	expectCancelled(t, func(cctx context.Context) error {
		_, err := DecryptIpaTrusted(cctx, input, output, LicenseSource{Kind: LicenseSourceModel, Path: modelPath}, "", false, PinnedTrust())
		return err
	})
	if pathExists(output) {
		t.Fatalf("output must not exist after cancellation")
	}
}
