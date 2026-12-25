package fairplay

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"iosstore/core"
)

func loadVectors(t *testing.T, name string) core.JSON {
	t.Helper()
	path := filepath.Join("testdata", name)
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read vector file %s: %v", path, err)
	}
	parsed, err := core.ParseJSON(string(data))
	if err != nil {
		t.Fatalf("parse vector file %s: %v", path, err)
	}
	return parsed
}

func jsonBytes(t *testing.T, v core.JSON) []byte {
	t.Helper()
	arr, ok := v.AsArray()
	if !ok {
		t.Fatalf("expected JSON byte array, got type %v", v.Type())
	}
	out := make([]byte, len(arr))
	for i, item := range arr {
		n, ok := item.AsU64()
		if !ok {
			t.Fatalf("expected byte number at index %d", i)
		}
		out[i] = byte(n)
	}
	return out
}

func jsonU64(t *testing.T, v core.JSON) uint64 {
	t.Helper()
	n, ok := v.AsU64()
	if !ok {
		t.Fatalf("expected uint64, got type %v", v.Type())
	}
	return n
}

func jsonString(t *testing.T, v core.JSON) string {
	t.Helper()
	s, ok := v.AsString()
	if !ok {
		t.Fatalf("expected string, got type %v", v.Type())
	}
	return s
}

func jsonBool(t *testing.T, v core.JSON) bool {
	t.Helper()
	b, ok := v.AsBool()
	if !ok {
		t.Fatalf("expected bool, got type %v", v.Type())
	}
	return b
}

func jsonField(t *testing.T, obj core.JSON, key string) core.JSON {
	t.Helper()
	v := obj.Get(key)
	if v == nil {
		t.Fatalf("missing JSON key %q", key)
	}
	return *v
}

func hex16(t *testing.T, s string) Key16 {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != 16 {
		t.Fatalf("invalid 16-byte hex %q: %v", s, err)
	}
	var out Key16
	copy(out[:], b)
	return out
}

func expectCancelled(t *testing.T, work func(ctx context.Context) error) {
	t.Helper()
	op := core.NewOperation(nil)
	ctx := core.WithOperation(context.Background(), op)
	op.Cancel()
	err := op.Run(ctx, work)
	if !core.IsCancellation(err) {
		t.Fatalf("expected cancellation error, got: %v", err)
	}
}

func expectErrorMsg(t *testing.T, err error, want string) {
	t.Helper()
	if err == nil {
		t.Fatalf("expected error %q, got nil", want)
	}
	var e *core.Error
	if !errors.As(err, &e) {
		t.Fatalf("expected *core.Error %q, got %T: %v", want, err, err)
	}
	if e.Message() != want {
		t.Fatalf("unexpected error: %s\n  expected: %s", e.Full(), want)
	}
}

func expectErrorChainLayer(t *testing.T, err error, want string) {
	t.Helper()
	if err == nil {
		t.Fatalf("expected error chain containing %q, got nil", want)
	}
	var e *core.Error
	if !errors.As(err, &e) {
		t.Fatalf("expected *core.Error containing %q, got %T: %v", want, err, err)
	}
	for _, layer := range e.Chain() {
		if layer == want {
			return
		}
	}
	t.Fatalf("unexpected error chain: %v\n  expected layer: %s", e.Chain(), want)
}

func le32At(out []byte, offset int, val uint32) {
	binary.LittleEndian.PutUint32(out[offset:], val)
}

func be32At(out []byte, offset int, val uint32) {
	binary.BigEndian.PutUint32(out[offset:], val)
}

func filled16(v byte) Key16 {
	var k Key16
	for i := range k {
		k[i] = v
	}
	return k
}

func filled32(v byte) PageRecord {
	var r PageRecord
	for i := range r {
		r[i] = v
	}
	return r
}

func sha256Sum(b []byte) [32]byte {
	return sha256.Sum256(b)
}

func encryptPage(t *testing.T, image []byte, offset int, logical Key16, record PageRecord, cryptOffset uint64) {
	t.Helper()
	deriver, err := PageKeyDeriverFromLogicalKey(logical)
	if err != nil {
		t.Fatalf("PageKeyDeriverFromLogicalKey: %v", err)
	}
	key := deriver.PageKey(record[:16], cryptOffset)
	cipher, err := core.NewAESCipher(key[:])
	if err != nil {
		t.Fatalf("NewAESCipher: %v", err)
	}
	var prev [16]byte
	copy(prev[:], record[16:32])
	for chunk := offset; chunk < offset+PageBytes; chunk += 16 {
		for i := 0; i < 16; i++ {
			image[chunk+i] ^= prev[i]
		}
		cipher.Encrypt(image[chunk:chunk+16], image[chunk:chunk+16])
		copy(prev[:], image[chunk:chunk+16])
	}
}

func encryptedFixture(t *testing.T, logical Key16) ([]byte, PageRecord, []byte) {
	t.Helper()
	var record PageRecord
	for i := range record {
		record[i] = byte(i + 1)
	}
	source := make([]byte, PageBytes*3)
	le32At(source, 0, 0xfeedfacf)
	le32At(source, 4, 0x0100000c)
	le32At(source, 8, 2)
	le32At(source, 16, 2)
	le32At(source, 20, 40)
	le32At(source, 32, 0x2c)
	le32At(source, 36, 24)
	le32At(source, 40, PageBytes)
	le32At(source, 44, PageBytes)
	le32At(source, 48, 1)
	le32At(source, 56, 0x1d)
	le32At(source, 60, 16)
	le32At(source, 64, PageBytes*2)
	le32At(source, 68, 20+44+2*32)
	plaintext := make([]byte, PageBytes)
	for i := 0; i < PageBytes; i += 4 {
		le32At(plaintext, i, 0xd503201f)
	}
	copy(source[PageBytes:], plaintext)
	encryptPage(t, source, PageBytes, logical, record, PageBytes)
	dir := make([]byte, 44+2*32)
	be32At(dir, 0, 0xfade0c02)
	be32At(dir, 4, uint32(len(dir)))
	be32At(dir, 8, 0x20000)
	be32At(dir, 16, 44)
	be32At(dir, 28, 2)
	be32At(dir, 32, PageBytes*2)
	dir[36] = 32
	dir[37] = 2
	dir[39] = 12
	for slot := 0; slot < 2; slot++ {
		d := sha256Sum(source[slot*PageBytes : (slot+1)*PageBytes])
		copy(dir[44+slot*32:], d[:])
	}
	sig := make([]byte, 20)
	be32At(sig, 0, 0xfade0cc0)
	be32At(sig, 4, uint32(20+len(dir)))
	be32At(sig, 8, 1)
	be32At(sig, 16, 20)
	sig = append(sig, dir...)
	le32At(source, 68, uint32(len(sig)))
	copy(source[PageBytes*2:], sig)
	return source, record, plaintext
}

func preEncryptionFixture(t *testing.T, logical Key16, shift uint8, chosen []PageRecord) ([]byte, []PageRecord, []byte) {
	t.Helper()
	original, record, _ := encryptedFixture(t, logical)
	records := chosen
	if records == nil {
		records = []PageRecord{record, filled32(0x47)}
	}
	source := make([]byte, PageBytes*4)
	copy(source, original[:PageBytes])
	le32At(source, 44, 2*PageBytes)
	le32At(source, 64, 3*PageBytes)
	pageSize := 3 * PageBytes
	if shift != 0 {
		pageSize = 1 << shift
	}
	slots := (3*PageBytes + pageSize - 1) / pageSize
	preOffset := 96 + slots*32
	sigSize := 20 + 96 + 2*slots*32
	le32At(source, 68, uint32(sigSize))
	plaintext := make([]byte, 2*PageBytes)
	for i := range plaintext {
		plaintext[i] = byte(i*37 + 7)
	}
	copy(source[PageBytes:], plaintext)
	dir := make([]byte, sigSize-20)
	be32At(dir, 0, 0xfade0c02)
	be32At(dir, 4, uint32(len(dir)))
	be32At(dir, 8, 0x20500)
	be32At(dir, 16, 96)
	be32At(dir, 28, uint32(slots))
	be32At(dir, 32, 3*PageBytes)
	dir[36] = 32
	dir[37] = 2
	dir[39] = shift
	be32At(dir, 92, uint32(preOffset))
	le32At(source, 48, 0)
	slotDigest := func(slot int) [32]byte {
		end := (slot + 1) * pageSize
		if end > 3*PageBytes {
			end = 3 * PageBytes
		}
		return sha256Sum(source[slot*pageSize : end])
	}
	for slot := 0; slot < slots; slot++ {
		d := slotDigest(slot)
		copy(dir[preOffset+slot*32:], d[:])
	}
	le32At(source, 48, 1)
	for i, rec := range records {
		offset := (i + 1) * PageBytes
		encryptPage(t, source, offset, logical, rec, uint64(offset))
	}
	for slot := 0; slot < slots; slot++ {
		d := slotDigest(slot)
		copy(dir[96+slot*32:], d[:])
	}
	start := 3 * PageBytes
	be32At(source, start, 0xfade0cc0)
	be32At(source, start+4, uint32(sigSize))
	be32At(source, start+8, 1)
	be32At(source, start+16, 20)
	copy(source[start+20:], dir)
	return source, records, plaintext
}

func makeAtom(typ string, payload []byte) []byte {
	out := make([]byte, 8+len(payload))
	binary.BigEndian.PutUint32(out[0:], uint32(len(payload)+8))
	copy(out[4:8], typ)
	copy(out[8:], payload)
	return out
}

func be32Bytes(v uint32) []byte {
	out := make([]byte, 4)
	binary.BigEndian.PutUint32(out, v)
	return out
}

func makeSinf(user, key uint32, priv []byte) []byte {
	var fields bytes.Buffer
	fields.Write(makeAtom("user", be32Bytes(user)))
	fields.Write(makeAtom("key ", be32Bytes(key)))
	fields.Write(makeAtom("priv", priv))
	return makeAtom("sinf", makeAtom("schi", fields.Bytes()))
}

func fillIdentityTables(b []byte) {
	for off := 0; off+256 <= len(b); off += 256 {
		for i := 0; i < 256; i++ {
			b[off+i] = byte(i)
		}
	}
}

func makeV1Model(key Key16) []byte {
	model := make([]byte, kModelV1Bytes)
	copy(model[0:8], "FPSENR1\x00")
	le32At(model, 8, 1)
	le32At(model, 12, uint32(kModelV1Bytes))
	copy(model[48:64], key[:])
	fillIdentityTables(model[80:])
	return model
}

func makeV2Model(user, key uint32) []byte {
	model := make([]byte, kModelV2Bytes)
	copy(model[0:8], "FPSENR2\x00")
	le32At(model, 8, 2)
	le32At(model, 12, uint32(kModelV2Bytes))
	le32At(model, 48, user)
	le32At(model, 52, key)
	fillIdentityTables(model[88:])
	return model
}

func testInnerKey() Key16 {
	return Key16{0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0xf0, 0xde, 0xbc, 0x9a, 0x78, 0x56, 0x34, 0x12}
}

func makeLegacySinf(t *testing.T, aesKey Key16, user, key uint32) []byte {
	t.Helper()
	cipher, err := core.NewAESCipher(aesKey[:])
	if err != nil {
		t.Fatalf("NewAESCipher: %v", err)
	}
	spec := []struct {
		typ  string
		size int
	}{{"key ", 24}, {"iviv", 24}, {"tmpr", 24}, {"righ", 88}, {"name", 264}}
	var plain []byte
	inner := testInnerKey()
	for i, s := range spec {
		body := make([]byte, s.size-8)
		if i == 0 {
			copy(body, inner[:])
		}
		plain = append(plain, makeAtom(s.typ, body)...)
	}
	var prev [16]byte
	for i := range prev {
		prev[i] = 0x11
	}
	priv := append([]byte(nil), prev[:]...)
	for off := 0; off < 416; off += 16 {
		var blk [16]byte
		for i := 0; i < 16; i++ {
			blk[i] = plain[off+i] ^ prev[i]
		}
		cipher.Encrypt(blk[:], blk[:])
		priv = append(priv, blk[:]...)
		prev = blk
	}
	priv = append(priv, plain[416:]...)
	return makeSinf(user, key, priv)
}

func modelAndSinf(t *testing.T, logical Key16) ([]byte, []byte) {
	t.Helper()
	aesKey := filled16(0x42)
	model := makeV1Model(aesKey)
	var inner Key16
	for w := uint32(0); w < 4; w++ {
		val := core.LE32(logical[w*4:]) - (13+w)*0xa6b13d89
		binary.BigEndian.PutUint32(inner[w*4:], val)
	}
	cipher, err := core.NewAESCipher(aesKey[:])
	if err != nil {
		t.Fatalf("NewAESCipher: %v", err)
	}
	spec := []struct {
		typ  string
		size int
	}{{"key ", 24}, {"iviv", 24}, {"tmpr", 24}, {"righ", 88}, {"name", 264}}
	var plain []byte
	for i, s := range spec {
		body := make([]byte, s.size-8)
		if i == 0 {
			copy(body, inner[:])
		}
		plain = append(plain, makeAtom(s.typ, body)...)
	}
	var prev [16]byte
	for i := range prev {
		prev[i] = 0x11
	}
	priv := append([]byte(nil), prev[:]...)
	for off := 0; off < 416; off += 16 {
		var blk [16]byte
		for i := 0; i < 16; i++ {
			blk[i] = plain[off+i] ^ prev[i]
		}
		cipher.Encrypt(blk[:], blk[:])
		priv = append(priv, blk[:]...)
		prev = blk
	}
	priv = append(priv, make([]byte, 8)...)
	return model, makeSinf(7, 9, priv)
}

func makeSupfRecords(records []PageRecord) []byte {
	var arch bytes.Buffer
	arch.Write(be32Bytes(0x0100000c))
	arch.Write(be32Bytes(2))
	arch.Write(be32Bytes(uint32(len(records))))
	for _, r := range records {
		arch.Write(r[:])
	}
	var out bytes.Buffer
	out.Write([]byte{5, 0, 0, 0})
	out.Write(be32Bytes(uint32(4 + 4 + arch.Len())))
	out.Write(be32Bytes(1))
	out.Write(be32Bytes(uint32(arch.Len())))
	out.Write(arch.Bytes())
	return out.Bytes()
}

type zipTestMember struct {
	name string
	data []byte
	opts core.ZipFileOptions
	dir  bool
}

func writeTestZip(t *testing.T, path string, members []zipTestMember) {
	t.Helper()
	f, err := os.Create(path)
	if err != nil {
		t.Fatalf("create zip %s: %v", path, err)
	}
	defer f.Close()
	w := core.NewZipWriter(f)
	for _, m := range members {
		if m.dir {
			if err := w.AddDirectory(m.name, m.opts); err != nil {
				t.Fatalf("AddDirectory %s: %v", m.name, err)
			}
		} else {
			if err := w.StartFile(m.name, m.opts); err != nil {
				t.Fatalf("StartFile %s: %v", m.name, err)
			}
			if _, err := w.Write(m.data); err != nil {
				t.Fatalf("Write %s: %v", m.name, err)
			}
		}
	}
	if err := w.Finish(""); err != nil {
		t.Fatalf("Finish %s: %v", path, err)
	}
}

func readTestZipMember(t *testing.T, path, name string) []byte {
	t.Helper()
	a, err := core.OpenZipFile(path)
	if err != nil {
		t.Fatalf("OpenZipFile %s: %v", path, err)
	}
	defer a.Close()
	data, err := a.ReadByName(name, 64*1024*1024)
	if err != nil {
		t.Fatalf("ReadByName %s in %s: %v", name, path, err)
	}
	return data
}
