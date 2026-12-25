package fairplay

import (
	"bytes"
	"context"
	"encoding/binary"
	"testing"

	"iosstore/core"
)

func singleArchitecture(records []PageRecord) Supf {
	return Supf{
		Variant: 5,
		Architectures: []SupfArchitecture{{
			CPUType:    0x0100000c,
			CPUSubtype: 2,
			Records:    records,
		}},
	}
}

func supfArchitecture(variant uint8, cpu, subtype uint32, records []PageRecord) []byte {
	var payload bytes.Buffer
	payload.Write(be32Bytes(cpu))
	payload.Write(be32Bytes(subtype))
	if variant == 3 {
		payload.Write(make([]byte, 20))
	}
	payload.Write(be32Bytes(uint32(len(records))))
	for _, r := range records {
		payload.Write(r[:])
	}
	entry := be32Bytes(uint32(payload.Len()))
	entry = append(entry, payload.Bytes()...)
	return entry
}

func supfBytes(variant uint8, entries [][]byte) []byte {
	out := []byte{variant, 0, 0, 0}
	outer := 4
	for _, e := range entries {
		outer += len(e)
	}
	out = append(out, be32Bytes(uint32(outer))...)
	out = append(out, be32Bytes(uint32(len(entries)))...)
	for _, e := range entries {
		out = append(out, e...)
	}
	return out
}

func thinMachO() []byte {
	b := make([]byte, PageBytes*3)
	le32At(b, 0, 0xfeedfacf)
	le32At(b, 4, 0x0100000c)
	le32At(b, 8, 2)
	le32At(b, 16, 2)
	le32At(b, 20, 40)
	le32At(b, 32, 0x2c)
	le32At(b, 36, 24)
	le32At(b, 40, PageBytes)
	le32At(b, 44, PageBytes)
	le32At(b, 48, 1)
	le32At(b, 56, 0x1d)
	le32At(b, 60, 16)
	le32At(b, 64, PageBytes*2)
	le32At(b, 68, PageBytes)
	return b
}

func codesignFixture(t *testing.T, shift, hashType uint8) ([]byte, MachOLayout) {
	t.Helper()
	cryptOffset, cryptSize := 4096, 8192
	codeLimit := cryptOffset + cryptSize
	pageSize := codeLimit
	if shift != 0 {
		pageSize = 1 << shift
	}
	slots := (codeLimit + pageSize - 1) / pageSize
	hashSize := 20
	if hashType == 2 {
		hashSize = 32
	} else if hashType == 4 {
		hashSize = 48
	}
	dir := make([]byte, 44+slots*hashSize)
	be32At(dir, 0, 0xfade0c02)
	be32At(dir, 4, uint32(len(dir)))
	be32At(dir, 8, 0x20000)
	be32At(dir, 16, 44)
	be32At(dir, 28, uint32(slots))
	be32At(dir, 32, uint32(codeLimit))
	dir[36] = byte(hashSize)
	dir[37] = hashType
	dir[39] = shift
	blob := make([]byte, codeLimit)
	for i := range blob {
		blob[i] = byte(i % 251)
	}
	for slot := 0; slot < slots; slot++ {
		end := (slot + 1) * pageSize
		if end > codeLimit {
			end = codeLimit
		}
		d, err := HashCodePage(hashType, blob[slot*pageSize:end])
		if err != nil {
			t.Fatalf("HashCodePage: %v", err)
		}
		copy(dir[44+slot*hashSize:], d)
	}
	sig := make([]byte, 20)
	be32At(sig, 0, 0xfade0cc0)
	be32At(sig, 4, uint32(20+len(dir)))
	be32At(sig, 8, 1)
	be32At(sig, 16, 20)
	sig = append(sig, dir...)
	layout := MachOLayout{
		CPUType:         0x0100000c,
		CPUSubtype:      2,
		CryptOffset:     cryptOffset,
		CryptSize:       cryptSize,
		CryptID:         1,
		CryptIDOffset:   48,
		SignatureOffset: codeLimit,
		SignatureSize:   len(sig),
	}
	return append(blob, sig...), layout
}

func codesignPreEncryptionFixture(t *testing.T, shift, hashType uint8) ([]byte, MachOLayout) {
	t.Helper()
	blob, layout := codesignFixture(t, shift, hashType)
	old := blob[layout.SignatureOffset+20:]
	dir := make([]byte, 96)
	copy(dir, old[:44])
	be32At(dir, 8, 0x20500)
	be32At(dir, 16, 96)
	preOffset := 96 + len(old) - 44
	be32At(dir, 92, uint32(preOffset))
	dir = append(dir, old[44:]...)
	dir = append(dir, old[44:]...)
	be32At(dir, 4, uint32(len(dir)))
	blob = append(blob[:layout.SignatureOffset+20], dir...)
	layout.SignatureSize = 20 + len(dir)
	be32At(blob, layout.SignatureOffset+4, uint32(layout.SignatureSize))
	return blob, layout
}

// --- fairplay_key ---

func TestKeyDerivesLegacyLogicalKeyAndRejectsCorruptModel(t *testing.T) {
	aesKey := filled16(0x42)
	modelBytes := makeV1Model(aesKey)
	sinfBytes := makeLegacySinf(t, aesKey, 7, 9)
	model, err := ParseCurrentSinfModel(modelBytes)
	if err != nil {
		t.Fatalf("ParseCurrentSinfModel: %v", err)
	}
	got, err := model.LogicalKey(sinfBytes)
	if err != nil {
		t.Fatalf("LogicalKey: %v", err)
	}
	if got != LogicalFromInner(testInnerKey()) {
		t.Fatalf("logical key mismatch")
	}
	corrupt := append([]byte(nil), modelBytes...)
	corrupt[81] = corrupt[80]
	if _, err := ParseCurrentSinfModel(corrupt); err == nil {
		t.Fatalf("corrupt model must fail")
	}
	corruptSinf := append([]byte(nil), sinfBytes...)
	corruptSinf[len(corruptSinf)-1] = 0xff
	if _, err := model.LogicalKey(corruptSinf); err == nil {
		t.Fatalf("corrupt sinf must fail")
	}
}

func TestKeyDerivesVersionThreeKeyWithBoundSelector(t *testing.T) {
	aesKey := filled16(0x24)
	cipher, err := core.NewAESCipher(aesKey[:])
	if err != nil {
		t.Fatalf("NewAESCipher: %v", err)
	}
	plain := make([]byte, KeyModelV3SourceBytes)
	copy(plain[0:4], "itun")
	be32At(plain, 4, 12)
	copy(plain[8:12], "vers")
	be32At(plain, 12, 1)
	atoms := []struct {
		off  int
		size uint32
		typ  string
	}{
		{16, 24, "key "}, {40, 24, "iviv"}, {64, 24, "tmpr"}, {88, 88, "righ"}, {176, 264, "name"},
	}
	for _, a := range atoms {
		be32At(plain, a.off, a.size)
		copy(plain[a.off+4:a.off+8], a.typ)
	}
	inner := testInnerKey()
	copy(plain[24:], inner[:])
	var priv []byte
	for off := 0; off < len(plain); off += 16 {
		var blk [16]byte
		cipher.Encrypt(blk[:], plain[off:off+16])
		priv = append(priv, blk[:]...)
	}
	priv = append(priv, make([]byte, 8)...)
	sinfBytes := makeSinf(11, 13, priv)
	_, span, err := sinfPrivate(sinfBytes)
	if err != nil {
		t.Fatalf("sinfPrivate: %v", err)
	}
	model := make([]byte, kV3BytesKey)
	copy(model[0:8], "FPSENR3\x00")
	le32At(model, 8, 3)
	le32At(model, 12, uint32(kV3BytesKey))
	le32At(model, 48, 11)
	le32At(model, 52, 13)
	le32At(model, 56, uint32(span.Start))
	le32At(model, 60, uint32(KeyModelV3SourceBytes))
	copy(model[68:84], aesKey[:])
	fillIdentityTables(model[84 : 84+KeyModelTableBytes])
	fillIdentityTables(model[84+KeyModelTableBytes+KeyModelV3SourceBytes:])
	parsed, err := ParseCurrentSinfModel(model)
	if err != nil {
		t.Fatalf("ParseCurrentSinfModel: %v", err)
	}
	got, err := parsed.LogicalKey(sinfBytes)
	if err != nil || got != LogicalFromInner(inner) {
		t.Fatalf("v3 logical key mismatch: err=%v", err)
	}
	model[48] ^= 1
	rebound, err := ParseCurrentSinfModel(model)
	if err != nil {
		t.Fatalf("ParseCurrentSinfModel(rebound): %v", err)
	}
	if _, err := rebound.LogicalKey(sinfBytes); err == nil {
		t.Fatalf("rebound selector must fail")
	}
}

// --- fairplay_supf ---

func TestSupfParsesBothVariantsAndRejectsBadGeometry(t *testing.T) {
	rec := filled32(0x42)
	for _, variant := range []uint8{3, 5} {
		data := supfBytes(variant, [][]byte{supfArchitecture(variant, 0x0100000c, 2, []PageRecord{rec})})
		parsed, err := ParseSupf(data)
		if err != nil {
			t.Fatalf("variant %d: ParseSupf: %v", variant, err)
		}
		records, err := parsed.RecordsFor(0x0100000c, 2)
		if err != nil || len(records) != 1 || records[0] != rec {
			t.Fatalf("variant %d: RecordsFor mismatch", variant)
		}
		if _, err := parsed.RecordsFor(0x0100000c, 3); err == nil {
			t.Fatalf("variant %d: missing subtype must fail", variant)
		}
		corrupt := append([]byte(nil), data...)
		be32At(corrupt, len(corrupt)-36, 2)
		if _, err := ParseSupf(corrupt); err == nil {
			t.Fatalf("variant %d: corrupt page count must fail", variant)
		}
		dup := supfBytes(variant, [][]byte{
			supfArchitecture(variant, 1, 2, nil),
			supfArchitecture(variant, 1, 2, nil),
		})
		if _, err := ParseSupf(dup); err == nil {
			t.Fatalf("variant %d: duplicate arch must fail", variant)
		}
	}
}

func TestSupfDecryptsPagesAndRejectsMismatchedTableWithoutMutation(t *testing.T) {
	var logical Key16
	var rec PageRecord
	for i := range logical {
		logical[i] = byte(i + 1)
	}
	for i := range rec {
		rec[i] = byte(i + 0x40)
	}
	deriver, err := PageKeyDeriverFromLogicalKey(logical)
	if err != nil {
		t.Fatalf("PageKeyDeriverFromLogicalKey: %v", err)
	}
	image := make([]byte, PageBytes*2)
	for i := range image {
		image[i] = 0x7b
	}
	plain := append([]byte(nil), image[PageBytes:]...)
	encryptPage(t, image, PageBytes, logical, rec, 0x5000)
	enc := append([]byte(nil), image...)
	if err := DecryptPagesInPlace(image, PageBytes, PageBytes, 0x4000, nil, deriver, nil); err == nil {
		t.Fatalf("expected error for mismatched records")
	}
	if !bytes.Equal(image, enc) {
		t.Fatalf("image mutated on error")
	}
	if err := DecryptPagesInPlace(image, PageBytes, PageBytes, 0x4000, []PageRecord{rec}, deriver, nil); err != nil {
		t.Fatalf("DecryptPagesInPlace: %v", err)
	}
	if !bytes.Equal(image[:PageBytes], enc[:PageBytes]) || !bytes.Equal(image[PageBytes:], plain) {
		t.Fatalf("decrypted page mismatch")
	}
}

// --- fairplay_macho ---

func TestMachOParsesEncryptedThinAndFatImages(t *testing.T) {
	img := thinMachO()
	parsed, err := ParseMachOSlices(img)
	if err != nil {
		t.Fatalf("ParseMachOSlices(thin): %v", err)
	}
	if parsed[0].Layout.CryptIDOffset != 48 || parsed[0].Layout.CryptSize != PageBytes {
		t.Fatalf("unexpected layout: %+v", parsed[0].Layout)
	}
	fat := make([]byte, PageBytes+len(img))
	be32At(fat, 0, 0xcafebabe)
	be32At(fat, 4, 1)
	be32At(fat, 8, 0x0100000c)
	be32At(fat, 12, 2)
	be32At(fat, 16, PageBytes)
	be32At(fat, 20, uint32(len(img)))
	be32At(fat, 24, 12)
	copy(fat[PageBytes:], img)
	fatSlices, err := ParseMachOSlices(fat)
	if err != nil || fatSlices[0].Offset != PageBytes {
		t.Fatalf("ParseMachOSlices(fat): err=%v", err)
	}
	be32At(fat, 12, 3)
	if _, err := ParseMachOSlices(fat); err == nil {
		t.Fatalf("mismatched subtype must fail")
	}
}

func TestMachOThinProbeChecksRangesAgainstMemberSize(t *testing.T) {
	img := thinMachO()
	probe := img[:72]
	slices, err := ParseMachOSlicesProbe(probe, len(img))
	if err != nil || slices[0].Size != len(img) || slices[0].Layout.CryptSize != PageBytes {
		t.Fatalf("ParseMachOSlicesProbe failed: %v", err)
	}
	if _, err := ParseMachOSlicesProbe(probe, PageBytes); err == nil {
		t.Fatalf("undersized totalSize must fail")
	}
	if _, err := ParseMachOSlicesProbe(probe[:64], len(img)); err == nil {
		t.Fatalf("truncated probe must fail")
	}
}

func TestMachORejectsEncryptedRangeOverlappingSignature(t *testing.T) {
	b := thinMachO()
	le32At(b, 64, PageBytes)
	if _, err := ParseMachOSlices(b); err == nil {
		t.Fatalf("overlapping range must fail")
	}
}

// --- fairplay_decrypt ---

func TestDecryptValidatesPlaintextAndRejectsWrongFinalPage(t *testing.T) {
	logical := filled16(0x31)
	source, records, plain := preEncryptionFixture(t, logical, 12, nil)
	supf := singleArchitecture(records)
	ctx := context.Background()
	out, reports, err := DecryptMachO(ctx, source, supf, logical)
	if err != nil {
		t.Fatalf("DecryptMachO: %v", err)
	}
	if !bytes.Equal(out[PageBytes:PageBytes+len(plain)], plain) {
		t.Fatalf("plaintext mismatch")
	}
	if !reports[0].PlaintextVerified || reports[0].PreEncryptionCodeDirectories[0].SlotCount != 2 {
		t.Fatalf("unexpected report: %+v", reports[0])
	}
	if _, _, err := DecryptMachO(ctx, source, supf, filled16(0x32)); err == nil {
		t.Fatalf("wrong key must fail")
	}
	supf.Architectures[0].Records[1][0] ^= 1
	if _, _, err := DecryptMachO(ctx, source, supf, logical); err == nil {
		t.Fatalf("wrong final page must fail")
	}
}

func TestDecryptRestoresCryptIDBeforeAuditingOverlappingHeader(t *testing.T) {
	for _, shift := range []uint8{0, 13, 14} {
		logical := filled16(0x31)
		source, records, plain := preEncryptionFixture(t, logical, shift, nil)
		out, reports, err := DecryptMachO(context.Background(), source, singleArchitecture(records), logical)
		if err != nil {
			t.Fatalf("shift %d: DecryptMachO: %v", shift, err)
		}
		if !bytes.Equal(out[PageBytes:PageBytes+len(plain)], plain) || !reports[0].PlaintextVerified || binary.LittleEndian.Uint32(out[48:]) != 0 {
			t.Fatalf("shift %d: verification failed", shift)
		}
	}
}

func TestDecryptSignedEncryptedImageAndRejectsTamperedSource(t *testing.T) {
	logical := filled16(0x31)
	source, rec, plain := encryptedFixture(t, logical)
	supf := singleArchitecture([]PageRecord{rec})
	ctx := context.Background()
	out, reports, err := DecryptMachO(ctx, source, supf, logical)
	if err != nil {
		t.Fatalf("DecryptMachO: %v", err)
	}
	if !bytes.Equal(out[PageBytes:PageBytes+len(plain)], plain) || binary.LittleEndian.Uint32(out[48:]) != 0 ||
		reports[0].Pages != 1 || reports[0].PlaintextVerified || len(reports[0].PreEncryptionCodeDirectories) != 0 {
		t.Fatalf("unexpected report: %+v", reports[0])
	}
	_, wrongReports, err := DecryptMachO(ctx, source, supf, filled16(0x32))
	if err != nil || wrongReports[0].PlaintextVerified {
		t.Fatalf("legacy without pre-encryption hashes must not mark plaintext verified")
	}
	tampered := append([]byte(nil), source...)
	tampered[PageBytes+99] ^= 1
	if _, _, err := DecryptMachO(ctx, tampered, supf, logical); err == nil {
		t.Fatalf("tampered source must fail")
	}
}

func TestDecryptInPlaceMatchesCopyingDecrypt(t *testing.T) {
	logical := filled16(0x31)
	source, records, _ := preEncryptionFixture(t, logical, 12, nil)
	supf := singleArchitecture(records)
	ctx := context.Background()
	out, reports, err := DecryptMachO(ctx, source, supf, logical)
	if err != nil {
		t.Fatalf("DecryptMachO: %v", err)
	}
	inPlace := append([]byte(nil), source...)
	inPlaceReports, err := DecryptMachOInPlaceWithKey(ctx, inPlace, supf, logical)
	if err != nil {
		t.Fatalf("DecryptMachOInPlaceWithKey: %v", err)
	}
	if !bytes.Equal(inPlace, out) ||
		inPlaceReports[0].DecryptedSHA256 != reports[0].DecryptedSHA256 ||
		inPlaceReports[0].EncryptedSHA256 != reports[0].EncryptedSHA256 {
		t.Fatalf("in-place decrypt disagrees with copying decrypt")
	}
}

// --- fairplay_codesign ---

func TestCodesignVerifiesIntersectingCodeSlotsAndDetectsMutation(t *testing.T) {
	for _, shift := range []uint8{0, 12, 13, 14} {
		for _, hashType := range []uint8{1, 2, 3, 4} {
			blob, layout := codesignFixture(t, shift, hashType)
			audits, err := AuditCodeDirectories(blob, layout)
			if err != nil || audits[0].MatchedSlots != audits[0].SlotCount {
				t.Fatalf("shift=%d hash=%d: audit failed: %v", shift, hashType, err)
			}
			blob[layout.CryptOffset+layout.CryptSize-1] ^= 1
			audits, err = AuditCodeDirectories(blob, layout)
			if err != nil || audits[0].MatchedSlots+1 != audits[0].SlotCount {
				t.Fatalf("shift=%d hash=%d: mutation not detected", shift, hashType)
			}
		}
	}
}

func TestCodesignRejectsInvalidHashGeometryAndMissingCoverage(t *testing.T) {
	blob, layout := codesignFixture(t, 12, 2)
	blob[layout.SignatureOffset+20+36] = 31
	if _, err := AuditCodeDirectories(blob, layout); err == nil {
		t.Fatalf("invalid hashSize must fail")
	}
	blob, layout = codesignFixture(t, 12, 2)
	be32At(blob, layout.SignatureOffset+20+32, 4096)
	if _, err := AuditCodeDirectories(blob, layout); err == nil {
		t.Fatalf("short codeLimit must fail")
	}
}

func TestCodesignPreEncryptionAuditCoversLastPageAndAllHashGeometries(t *testing.T) {
	for _, shift := range []uint8{0, 12, 13, 14} {
		for _, hashType := range []uint8{1, 2, 3, 4} {
			blob, layout := codesignPreEncryptionFixture(t, shift, hashType)
			checks, err := AuditPreEncryptionCodeDirectories(blob, layout)
			if err != nil || len(checks) != 1 || checks[0].MatchedSlots != checks[0].SlotCount {
				t.Fatalf("shift=%d hash=%d: pre-audit failed: %v", shift, hashType, err)
			}
			blob[layout.CryptOffset+layout.CryptSize-1] ^= 1
			checks, err = AuditPreEncryptionCodeDirectories(blob, layout)
			if err != nil || checks[0].MatchedSlots+1 != checks[0].SlotCount {
				t.Fatalf("shift=%d hash=%d: mutation not detected", shift, hashType)
			}
		}
	}
}

func TestCodesignMissingPreTableIsUnavailableButMalformedIsError(t *testing.T) {
	blob, layout := codesignFixture(t, 12, 2)
	checks, err := AuditPreEncryptionCodeDirectories(blob, layout)
	if err != nil || len(checks) != 0 {
		t.Fatalf("expected empty pre-audit, got len=%d err=%v", len(checks), err)
	}
	for _, offset := range []uint32{0, 44, 0xffffffff} {
		blob, layout := codesignPreEncryptionFixture(t, 12, 2)
		be32At(blob, layout.SignatureOffset+20+92, offset)
		checks, err := AuditPreEncryptionCodeDirectories(blob, layout)
		if offset == 0 {
			if err != nil || len(checks) != 0 {
				t.Fatalf("offset 0 should be unavailable")
			}
		} else if err == nil {
			t.Fatalf("offset %d should fail", offset)
		}
	}
	blob, layout = codesignPreEncryptionFixture(t, 12, 2)
	start := layout.SignatureOffset + 20
	be32At(blob, start+8, 0x20600)
	be32At(blob, start+4, 96)
	if _, err := AuditPreEncryptionCodeDirectories(blob, layout); err == nil {
		t.Fatalf("truncated 0x20600 CodeDirectory must fail")
	}
}

func TestCodesignSHA384MatchesKnownAnswer(t *testing.T) {
	d := SHA384([]byte("abc"))
	want := "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7"
	if got := Hex(d[:]); got != want {
		t.Fatalf("SHA384(abc)=%s, want %s", got, want)
	}
}
