package adi

import (
	"bytes"
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
)

// ---------------------------------------------------------------------------
// Synthetic vectors (generated in-test; no real capture bytes are embedded)
// ---------------------------------------------------------------------------

// wireFill returns n deterministic, non-trivial bytes.
func wireFill(n int, mul, add int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(i*mul + add)
	}
	return b
}

// wireSyntheticSPIM builds a structurally complete 347-byte-shaped SPIM packet
// from purely synthetic material.
func wireSyntheticSPIM() *SPIMPacket {
	return &SPIMPacket{
		Header:     SPIMHeaderMagic,
		Opaque:     wireFill(240, 7, 3),
		KeyBlock:   [SPIMKeyBlockLen]byte(wireFixedKeyBlock()),
		SubKind:    4,
		SubPayload: wireFill(52, 13, 5),
		Tail:       []byte{0x00, 0x00, 0x00},
	}
}

func wireFixedKeyBlock() [SPIMKeyBlockLen]byte {
	var k [SPIMKeyBlockLen]byte
	for i := range k {
		k[i] = byte(0xA0 + i)
	}
	return k
}

// wireSyntheticCPIM builds a 260-byte-shaped CPIM packet whose sub-record is
// the verbatim sub-record of the given SPIM packet.
func wireSyntheticCPIM(sp *SPIMPacket) *CPIMPacket {
	return &CPIMPacket{
		Header:     CPIMHeaderMagic,
		Nonce:      [CPIMNonceLen]byte(wireFixedNonce()),
		P0:         wireFill(CPIMP0Len, 5, 1),
		P1:         wireFill(CPIMP1Len, 11, 2),
		P2:         wireFill(CPIMP2Len, 17, 3),
		MAC:        [CPIMMACLen]byte(wireFixedMAC()),
		SubLen:     sp.SubLen,
		SubKind:    sp.SubKind,
		SubPayload: append([]byte(nil), sp.SubPayload...),
	}
}

func wireFixedNonce() [CPIMNonceLen]byte {
	var n [CPIMNonceLen]byte
	for i := range n {
		n[i] = byte(0x10 + i)
	}
	return n
}

func wireFixedMAC() [CPIMMACLen]byte {
	var m [CPIMMACLen]byte
	for i := range m {
		m[i] = byte(0x40 + i)
	}
	return m
}

// ---------------------------------------------------------------------------
// SPIM: build -> parse -> verify
// ---------------------------------------------------------------------------

func TestSPIMCPIMWirePureSPIMRoundTrip(t *testing.T) {
	in := wireSyntheticSPIM()
	raw, err := BuildSPIM(in)
	if err != nil {
		t.Fatalf("BuildSPIM: %v", err)
	}

	// 4 + 4 + 240 + 16 + 4 + 4 + 52 + 20 + 3
	if want := 347; len(raw) != want {
		t.Fatalf("built SPIM length = %d, want %d", len(raw), want)
	}
	if got := binary.BigEndian.Uint32(raw[:4]); got != SPIMHeaderMagic {
		t.Fatalf("header = %#x, want %#x", got, uint32(SPIMHeaderMagic))
	}
	if got := binary.BigEndian.Uint32(raw[4:8]); got != 240 {
		t.Fatalf("seg_len = %d, want 240", got)
	}

	p, err := ParseSPIM(raw)
	if err != nil {
		t.Fatalf("ParseSPIM: %v", err)
	}
	if p.Header != SPIMHeaderMagic {
		t.Fatalf("parsed header = %#x", p.Header)
	}
	if int(p.SegLen) != len(p.Opaque) || len(p.Opaque) != 240 {
		t.Fatalf("seg_len/opaque mismatch: %d / %d", p.SegLen, len(p.Opaque))
	}
	if !bytes.Equal(p.Opaque, in.Opaque) {
		t.Fatal("opaque segment round-trip mismatch")
	}
	if p.KeyBlock != in.KeyBlock {
		t.Fatal("key block round-trip mismatch")
	}
	if int(p.SubLen) != len(p.SubPayload) || len(p.SubPayload) != 52 {
		t.Fatalf("sub_len/sub_payload mismatch: %d / %d", p.SubLen, len(p.SubPayload))
	}
	if p.SubKind != in.SubKind {
		t.Fatalf("sub_kind = %d, want %d", p.SubKind, in.SubKind)
	}
	if !bytes.Equal(p.SubPayload, in.SubPayload) {
		t.Fatal("sub payload round-trip mismatch")
	}
	if len(p.Tail) != SPIMTailBytes || !bytes.Equal(p.Tail, in.Tail) {
		t.Fatalf("tail round-trip mismatch: %x", p.Tail)
	}
	if p.TagOffset != 324 || p.SubOffset != 264 {
		t.Fatalf("offsets: sub=%d tag=%d, want 264 / 324", p.SubOffset, p.TagOffset)
	}
	// sub-record is the verbatim 60-byte block a cpim must repeat.
	if len(p.SubRecord) != 60 {
		t.Fatalf("sub-record length = %d, want 60", len(p.SubRecord))
	}
	if !bytes.Equal(p.SubRecord, raw[p.SubOffset:p.TagOffset]) {
		t.Fatal("sub-record is not the verbatim wire slice")
	}

	if err := VerifySPIMTag(raw); err != nil {
		t.Fatalf("VerifySPIMTag on a freshly built buffer: %v", err)
	}

	// Rebuilding from the parsed packet must reproduce the buffer byte for
	// byte (the tag is recomputed, the tail is preserved).
	again, err := BuildSPIM(p)
	if err != nil {
		t.Fatalf("BuildSPIM(parsed): %v", err)
	}
	if !bytes.Equal(again, raw) {
		t.Fatal("BuildSPIM(ParseSPIM(raw)) is not byte-identical to raw")
	}

	// An unspecified tail defaults to three zero bytes and still verifies.
	noTail := *in
	noTail.Tail = nil
	rawZero, err := BuildSPIM(&noTail)
	if err != nil {
		t.Fatalf("BuildSPIM(no tail): %v", err)
	}
	if !bytes.Equal(rawZero[len(rawZero)-SPIMTailBytes:], []byte{0, 0, 0}) {
		t.Fatalf("default tail = %x, want 000000", rawZero[len(rawZero)-SPIMTailBytes:])
	}
	if err := VerifySPIMTag(rawZero); err != nil {
		t.Fatalf("VerifySPIMTag (default tail): %v", err)
	}
}

// ---------------------------------------------------------------------------
// SPIM: single-byte tampering must fail verification
// ---------------------------------------------------------------------------

func TestSPIMCPIMWirePureSPIMTamper(t *testing.T) {
	in := wireSyntheticSPIM()
	raw, err := BuildSPIM(in)
	if err != nil {
		t.Fatalf("BuildSPIM: %v", err)
	}

	// Every byte inside the hashed region raw[4:len-23] must invalidate the tag.
	hashedEnd := len(raw) - SPIMTailUncoveredLen
	probes := []int{4, 8, 100, 247, 248, 263, 264, 268, 300, 323}
	for _, off := range probes {
		if off >= hashedEnd {
			t.Fatalf("probe offset %d outside the hashed region (end %d)", off, hashedEnd)
		}
		bad := append([]byte(nil), raw...)
		bad[off] ^= 0x01
		if err := VerifySPIMTag(bad); err == nil {
			t.Fatalf("tampered byte at offset %d still verified", off)
		}
	}

	// A flipped tag byte must fail.
	bad := append([]byte(nil), raw...)
	bad[hashedEnd] ^= 0x80
	if err := VerifySPIMTag(bad); err == nil {
		t.Fatal("tampered tag byte still verified")
	}

	// The 3-byte tail is outside the hash domain: mutating it must still
	// verify (it is never hashed and never consumed).
	for i := 0; i < SPIMTailBytes; i++ {
		tail := append([]byte(nil), raw...)
		tail[len(tail)-SPIMTailBytes+i] ^= 0xFF
		if err := VerifySPIMTag(tail); err != nil {
			t.Fatalf("tail byte %d mutation broke verification: %v", i, err)
		}
	}
}

// ---------------------------------------------------------------------------
// SPIM: boundary lengths, bad header and width inconsistencies
// ---------------------------------------------------------------------------

func TestSPIMCPIMWirePureSPIMBoundaries(t *testing.T) {
	in := wireSyntheticSPIM()
	raw, err := BuildSPIM(in)
	if err != nil {
		t.Fatalf("BuildSPIM: %v", err)
	}

	// Length gate: anything below the 27-byte minimum.
	for _, n := range []int{0, 1, 4, 26} {
		if _, err := ParseSPIM(raw[:n]); err == nil {
			t.Fatalf("ParseSPIM accepted a %d-byte buffer", n)
		}
	}
	// Between the length gate and the structural minimum.
	for _, n := range []int{27, SPIMStructMinLen - 1} {
		if _, err := ParseSPIM(raw[:n]); err == nil {
			t.Fatalf("ParseSPIM accepted a %d-byte buffer", n)
		}
	}
	// Truncated / extended buffers break field-width self-consistency.
	for _, n := range []int{len(raw) - 1, len(raw) + 1} {
		bad := make([]byte, n)
		copy(bad, raw)
		if _, err := ParseSPIM(bad); err == nil {
			t.Fatalf("ParseSPIM accepted a %d-byte buffer (want exact %d)", n, len(raw))
		}
	}

	// Header gate: anything but BE32(4).
	for _, h := range []uint32{0, 1, 3, 5, 0x04000000} {
		bad := append([]byte(nil), raw...)
		binary.BigEndian.PutUint32(bad[:4], h)
		if _, err := ParseSPIM(bad); err == nil {
			t.Fatalf("ParseSPIM accepted header %#08x", h)
		}
		if err := VerifySPIMTag(bad); err == nil {
			t.Fatalf("VerifySPIMTag accepted header %#08x", h)
		}
	}

	// seg_len inconsistent with the buffer width.
	for _, segLen := range []uint32{0, 1, 239, 241, 400, 0xFFFFFFFF} {
		bad := append([]byte(nil), raw...)
		binary.BigEndian.PutUint32(bad[4:8], segLen)
		if _, err := ParseSPIM(bad); err == nil {
			t.Fatalf("ParseSPIM accepted seg_len %d", segLen)
		}
	}
	// sub_len inconsistent with the buffer width (a length that still fits
	// must not consume the buffer exactly).
	for _, subLen := range []uint32{0, 51, 53, 0xFFFFFFFF} {
		bad := append([]byte(nil), raw...)
		binary.BigEndian.PutUint32(bad[264:268], subLen)
		if _, err := ParseSPIM(bad); err == nil {
			t.Fatalf("ParseSPIM accepted sub_len %d", subLen)
		}
	}

	// VerifySPIMTag must reject malformed buffers before doing tag work.
	if err := VerifySPIMTag(raw[:10]); err == nil {
		t.Fatal("VerifySPIMTag accepted a truncated buffer")
	}
}

func TestSPIMCPIMWirePureSPIMBuildRejects(t *testing.T) {
	base := wireSyntheticSPIM()

	if _, err := BuildSPIM(nil); err == nil {
		t.Fatal("BuildSPIM accepted a nil packet")
	}

	badHeader := *base
	badHeader.Header = 5
	if _, err := BuildSPIM(&badHeader); err == nil {
		t.Fatal("BuildSPIM accepted a bad header")
	}

	badSeg := *base
	badSeg.SegLen = 239
	if _, err := BuildSPIM(&badSeg); err == nil {
		t.Fatal("BuildSPIM accepted a seg_len that disagrees with the opaque segment")
	}

	badSub := *base
	badSub.SubLen = 51
	if _, err := BuildSPIM(&badSub); err == nil {
		t.Fatal("BuildSPIM accepted a sub_len that disagrees with the sub payload")
	}

	badTail := *base
	badTail.Tail = []byte{0x01, 0x02}
	if _, err := BuildSPIM(&badTail); err == nil {
		t.Fatal("BuildSPIM accepted a 2-byte tail")
	}
	badTail4 := *base
	badTail4.Tail = []byte{0x01, 0x02, 0x03, 0x04}
	if _, err := BuildSPIM(&badTail4); err == nil {
		t.Fatal("BuildSPIM accepted a 4-byte tail")
	}

	// An explicit SegLen/SubLen that matches the payload is accepted.
	explicit := *base
	explicit.SegLen = uint32(len(explicit.Opaque))
	explicit.SubLen = uint32(len(explicit.SubPayload))
	if _, err := BuildSPIM(&explicit); err != nil {
		t.Fatalf("BuildSPIM rejected consistent explicit lengths: %v", err)
	}
}

// ---------------------------------------------------------------------------
// CPIM: build -> parse, sub-record consistency
// ---------------------------------------------------------------------------

func TestSPIMCPIMWirePureCPIMRoundTrip(t *testing.T) {
	sp := wireSyntheticSPIM()
	spRaw, err := BuildSPIM(sp)
	if err != nil {
		t.Fatalf("BuildSPIM: %v", err)
	}
	spParsed, err := ParseSPIM(spRaw)
	if err != nil {
		t.Fatalf("ParseSPIM: %v", err)
	}

	in := wireSyntheticCPIM(sp)
	raw, err := BuildCPIM(in)
	if err != nil {
		t.Fatalf("BuildCPIM: %v", err)
	}
	if want := CPIMReferenceLen; len(raw) != want {
		t.Fatalf("built CPIM length = %d, want %d", len(raw), want)
	}

	p, err := ParseCPIM(raw)
	if err != nil {
		t.Fatalf("ParseCPIM: %v", err)
	}
	if p.Header != CPIMHeaderMagic {
		t.Fatalf("parsed header = %#x", p.Header)
	}
	if p.Nonce != in.Nonce {
		t.Fatal("nonce round-trip mismatch")
	}
	if p.BlobLen != CPIMBlobLen {
		t.Fatalf("blob_len = %d, want %d", p.BlobLen, CPIMBlobLen)
	}
	if len(p.Blob) != CPIMBlobLen {
		t.Fatalf("blob length = %d, want %d", len(p.Blob), CPIMBlobLen)
	}
	if !bytes.Equal(p.P0, in.P0) || !bytes.Equal(p.P1, in.P1) || !bytes.Equal(p.P2, in.P2) {
		t.Fatal("P0/P1/P2 round-trip mismatch")
	}
	if !bytes.Equal(p.Blob, append(append(append([]byte(nil), in.P0...), in.P1...), in.P2...)) {
		t.Fatal("blob is not P0 || P1 || P2")
	}
	if p.MAC != in.MAC {
		t.Fatal("MAC round-trip mismatch")
	}
	if p.SubLen != spParsed.SubLen || p.SubKind != spParsed.SubKind {
		t.Fatalf("sub header %d/%d, want %d/%d",
			p.SubLen, p.SubKind, spParsed.SubLen, spParsed.SubKind)
	}
	if !bytes.Equal(p.SubPayload, spParsed.SubPayload) {
		t.Fatal("sub payload differs from the spim sub payload")
	}
	// Cross-file invariant: the cpim sub-record is a verbatim copy of the
	// spim sub-record.
	if !bytes.Equal(p.SubRecord, spParsed.SubRecord) {
		t.Fatal("cpim sub-record differs from the spim sub-record")
	}
	if p.BlobOffset != 24 || p.SubOffset != 200 {
		t.Fatalf("offsets: blob=%d sub=%d, want 24 / 200", p.BlobOffset, p.SubOffset)
	}

	// Rebuilding from the parsed packet must be byte-identical.
	again, err := BuildCPIM(p)
	if err != nil {
		t.Fatalf("BuildCPIM(parsed): %v", err)
	}
	if !bytes.Equal(again, raw) {
		t.Fatal("BuildCPIM(ParseCPIM(raw)) is not byte-identical to raw")
	}

	// A packet assembled from Blob instead of P0/P1/P2 must frame identically.
	blobOnly := *in
	blobOnly.Blob = append(append(append([]byte(nil), in.P0...), in.P1...), in.P2...)
	blobOnly.P0, blobOnly.P1, blobOnly.P2 = nil, nil, nil
	blobRaw, err := BuildCPIM(&blobOnly)
	if err != nil {
		t.Fatalf("BuildCPIM(blob only): %v", err)
	}
	if !bytes.Equal(blobRaw, raw) {
		t.Fatal("blob-only framing differs from segment framing")
	}
}

func TestSPIMCPIMWirePureCPIMRejects(t *testing.T) {
	sp := wireSyntheticSPIM()
	in := wireSyntheticCPIM(sp)
	raw, err := BuildCPIM(in)
	if err != nil {
		t.Fatalf("BuildCPIM: %v", err)
	}

	if _, err := ParseCPIM(nil); err == nil {
		t.Fatal("ParseCPIM accepted a nil buffer")
	}
	for _, n := range []int{0, 4, 23, CPIMFixedPrefixLen - 1, CPIMStructMinLen - 1, len(raw) - 1} {
		if _, err := ParseCPIM(raw[:n]); err == nil {
			t.Fatalf("ParseCPIM accepted a %d-byte buffer", n)
		}
	}
	if _, err := ParseCPIM(append(append([]byte(nil), raw...), 0x00)); err == nil {
		t.Fatal("ParseCPIM accepted an over-long buffer")
	}

	for _, h := range []uint32{0, 1, 3, 5, 0x04000000} {
		bad := append([]byte(nil), raw...)
		binary.BigEndian.PutUint32(bad[:4], h)
		if _, err := ParseCPIM(bad); err == nil {
			t.Fatalf("ParseCPIM accepted header %#08x", h)
		}
	}

	for _, blobLen := range []uint32{0, 143, 145, 0xFFFFFFFF} {
		bad := append([]byte(nil), raw...)
		binary.BigEndian.PutUint32(bad[20:24], blobLen)
		if _, err := ParseCPIM(bad); err == nil {
			t.Fatalf("ParseCPIM accepted blob_len %d", blobLen)
		}
	}

	for _, subLen := range []uint32{0, 51, 53, 0xFFFFFFFF} {
		bad := append([]byte(nil), raw...)
		binary.BigEndian.PutUint32(bad[200:204], subLen)
		if _, err := ParseCPIM(bad); err == nil {
			t.Fatalf("ParseCPIM accepted sub_len %d", subLen)
		}
	}

	// Builder-side rejections.
	if _, err := BuildCPIM(nil); err == nil {
		t.Fatal("BuildCPIM accepted a nil packet")
	}
	badHeader := *in
	badHeader.Header = 3
	if _, err := BuildCPIM(&badHeader); err == nil {
		t.Fatal("BuildCPIM accepted a bad header")
	}
	shortBlob := *in
	shortBlob.Blob = make([]byte, 100)
	shortBlob.P0, shortBlob.P1, shortBlob.P2 = nil, nil, nil
	if _, err := BuildCPIM(&shortBlob); err == nil {
		t.Fatal("BuildCPIM accepted a short blob")
	}
	badSeg := *in
	badSeg.P0 = make([]byte, 63)
	if _, err := BuildCPIM(&badSeg); err == nil {
		t.Fatal("BuildCPIM accepted a 63-byte P0")
	}
	badSub := *in
	badSub.SubLen = 51
	if _, err := BuildCPIM(&badSub); err == nil {
		t.Fatal("BuildCPIM accepted a sub_len that disagrees with the sub payload")
	}
	mismatch := *in
	mismatch.Blob = wireFill(CPIMBlobLen, 3, 9)
	if _, err := BuildCPIM(&mismatch); err == nil {
		t.Fatal("BuildCPIM accepted a blob that disagrees with P0/P1/P2")
	}
}

// ---------------------------------------------------------------------------
// Optional real-dump cross-check (IOSSTORE_REAL_DUMP_DIR)
// ---------------------------------------------------------------------------

func TestSPIMCPIMWirePureRealDump(t *testing.T) {
	dir := os.Getenv("IOSSTORE_REAL_DUMP_DIR")
	if dir == "" {
		t.Skip("IOSSTORE_REAL_DUMP_DIR not set; skipping the real-dump cross-check")
	}
	spimRaw, err := os.ReadFile(filepath.Join(dir, "spim.bin"))
	if err != nil {
		t.Skipf("no spim.bin in %s: %v", dir, err)
	}

	sp, err := ParseSPIM(spimRaw)
	if err != nil {
		t.Fatalf("ParseSPIM(real spim.bin): %v", err)
	}
	if err := VerifySPIMTag(spimRaw); err != nil {
		t.Fatalf("VerifySPIMTag(real spim.bin): %v", err)
	}

	// 0-diff: rebuilding the parsed packet must reproduce the capture exactly.
	rebuilt, err := BuildSPIM(sp)
	if err != nil {
		t.Fatalf("BuildSPIM(real spim.bin): %v", err)
	}
	if !bytes.Equal(rebuilt, spimRaw) {
		t.Fatalf("SPIM rebuild is not 0-diff: %d bytes vs %d bytes", len(rebuilt), len(spimRaw))
	}

	cpimRaw, err := os.ReadFile(filepath.Join(dir, "cpim.bin"))
	if err != nil {
		t.Logf("no cpim.bin in %s: %v; spim-only cross-check passed", dir, err)
		return
	}
	cp, err := ParseCPIM(cpimRaw)
	if err != nil {
		t.Fatalf("ParseCPIM(real cpim.bin): %v", err)
	}
	if !bytes.Equal(cp.SubRecord, sp.SubRecord) {
		t.Fatal("real cpim sub-record differs from the real spim sub-record")
	}
	if cp.SubKind != sp.SubKind {
		t.Fatalf("real cpim sub_kind %d != spim sub_kind %d", cp.SubKind, sp.SubKind)
	}

	cpRebuilt, err := BuildCPIM(cp)
	if err != nil {
		t.Fatalf("BuildCPIM(real cpim.bin): %v", err)
	}
	if !bytes.Equal(cpRebuilt, cpimRaw) {
		t.Fatalf("CPIM rebuild is not 0-diff: %d bytes vs %d bytes", len(cpRebuilt), len(cpimRaw))
	}

	// A single flipped byte inside the hashed region of the real capture must
	// break tag verification.
	bad := append([]byte(nil), spimRaw...)
	bad[sp.TagOffset-1] ^= 0x01
	if err := VerifySPIMTag(bad); err == nil {
		t.Fatal("tampered real spim.bin still verified")
	}
}
