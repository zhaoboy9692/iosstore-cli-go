// Pure-Go, zero-CGO wire codec for the CoreADI provisioning pair:
//
//	spim.bin (347 B reference capture)
//	cpim.bin (260 B reference capture)
//
// Pure-Go codec for ADI SPIM/CPIM wire envelopes (framing, BE32 gates,
// field-width self-consistency, and 20-byte SPIM tag verification). Full CPIM
// payload/MAC generation lives in start_full_pure.go.
//
// SPIM layout (all integers big endian):
//
//	[0:4]                 header              == 4
//	[4:8]                 seg_len             == len(opaque)
//	[8 : 8+seg_len]       opaque segment      (240 B in the reference capture)
//	[+16]                 key block           (16 B, fixed width)
//	[+4]                  sub_len
//	[+4]                  sub_kind
//	[+sub_len]            sub payload
//	[+20]                 tag                 (20 B, not covered by itself)
//	[+3]                  tail                (3 B, never hashed, never consumed)
//
// The tag domain is raw[4 : len(raw)-23], i.e. everything between the BE32
// header and the 20-byte tag; the 3-byte tail is outside the hash domain.
//
// CPIM layout:
//
//	[0:4]                     header    == 4
//	[4:20]                    nonce     (16 B)
//	[20:24]                   blob_len  == len(P0)+len(P1)+len(P2) == 144
//	[24 : 24+blob_len]        P0(64) || P1(64) || P2(16)
//	[+32]                     MAC       (32 B)
//	[+4]                      sub_len
//	[+4]                      sub_kind
//	[+sub_len]                sub payload (verbatim copy of the spim sub-record)
//
// No byte of any real capture is embedded in this file.
package adi

import (
	"crypto/subtle"
	"encoding/binary"
	"fmt"
	"math"
)

// ---------------------------------------------------------------------------
// Wire constants (library-side framing, recovered from libCoreADI.so)
// ---------------------------------------------------------------------------

const (
	// SPIMHeaderMagic is the required BE32 value of spim[0:4].
	SPIMHeaderMagic uint32 = 4
	// SPIMHeaderSize is the fixed 4-byte SPIM header length.
	SPIMHeaderSize = 4
	// SPIMTotalMinLen is the minimum accepted total SPIM length.
	SPIMTotalMinLen = 27
	// SPIMTagLen is the 20-byte tag length.
	SPIMTagLen = 20
	// SPIMTailBytes is the trailing 3-byte footer outside the tag hash domain.
	SPIMTailBytes = 3
	// SPIMKeyBlockLen is the fixed width of the 16-byte key block that feeds
	// the 32-byte cpim MAC.
	SPIMKeyBlockLen = 16
	// SPIMSubHeaderLen is the BE32 sub_len + BE32 sub_kind prefix of the
	// sub-record.
	SPIMSubHeaderLen = 8
	// SPIMStructMinLen is the smallest structurally complete SPIM buffer:
	// header(4) + seg_len(4) + key block(16) + sub header(8) + tag(20) +
	// tail(3).
	SPIMStructMinLen = SPIMHeaderSize + 4 + SPIMKeyBlockLen + SPIMSubHeaderLen +
		SPIMTagLen + SPIMTailBytes
	// SPIMTailUncoveredLen is the number of trailing bytes excluded from the
	// tag hash domain (20-byte tag + 3-byte tail).
	SPIMTailUncoveredLen = SPIMTagLen + SPIMTailBytes
)

const (
	// CPIMHeaderMagic is the required BE32 value of cpim[0:4].
	CPIMHeaderMagic uint32 = 4
	// CPIMHeaderSize is the fixed 4-byte CPIM header length.
	CPIMHeaderSize = 4
	// CPIMNonceLen is the fixed 16-byte nonce width.
	CPIMNonceLen = 16
	// CPIMMACLen is the fixed 32-byte MAC width.
	CPIMMACLen = 32
	// CPIMP0Len / CPIMP1Len / CPIMP2Len are the fixed blob segment widths.
	CPIMP0Len = 64
	CPIMP1Len = 64
	CPIMP2Len = 16
	// CPIMBlobLen is the fixed blob length (P0 || P1 || P2).
	CPIMBlobLen = CPIMP0Len + CPIMP1Len + CPIMP2Len
	// CPIMFixedPrefixLen is header(4) + nonce(16) + blob_len(4).
	CPIMFixedPrefixLen = CPIMHeaderSize + CPIMNonceLen + 4
	// CPIMSubHeaderLen is the BE32 sub_len + BE32 sub_kind prefix.
	CPIMSubHeaderLen = 8
	// CPIMStructMinLen is the smallest structurally complete CPIM buffer:
	// prefix(24) + blob(144) + MAC(32) + sub header(8).
	CPIMStructMinLen = CPIMFixedPrefixLen + CPIMBlobLen + CPIMMACLen + CPIMSubHeaderLen
	// CPIMReferenceLen is the length of the reference 260-byte capture.
	CPIMReferenceLen = CPIMStructMinLen + 52
)

// ---------------------------------------------------------------------------
// SPIM
// ---------------------------------------------------------------------------

// SPIMPacket is the parsed wire representation of a spim buffer.
//
// Header is always SPIMHeaderMagic after a successful parse. SegLen mirrors
// len(Opaque) and SubLen mirrors len(SubPayload); BuildSPIM derives both from
// the slices when they are left at zero and rejects an explicit mismatch.
// Tag is filled by ParseSPIM and ignored by BuildSPIM (the tag is always
// recomputed). Tail is nil/empty when unspecified, in which case BuildSPIM
// emits three zero bytes; it must otherwise be exactly SPIMTailBytes long.
//
// SubOffset and TagOffset are absolute offsets into the parsed buffer and are
// zero for a packet that was not produced by ParseSPIM.
type SPIMPacket struct {
	Header     uint32
	SegLen     uint32
	Opaque     []byte
	KeyBlock   [SPIMKeyBlockLen]byte
	SubLen     uint32
	SubKind    uint32
	SubPayload []byte
	Tag        [SPIMTagLen]byte
	Tail       []byte

	// SubRecord is the verbatim BE32 sub_len || BE32 sub_kind || payload
	// block, i.e. exactly the bytes a cpim sub-record must repeat.
	SubRecord []byte
	// SubOffset is the absolute offset of SubRecord in the source buffer.
	SubOffset int
	// TagOffset is the absolute offset of the 20-byte tag in the source
	// buffer; the hashed region is raw[SPIMHeaderSize:TagOffset].
	TagOffset int
}

// ParseSPIM strictly splits a spim buffer into its fields.
//
// It enforces, in order: the 27-byte minimum length gate, the structural
// minimum (SPIMStructMinLen), the BE32 header == 4 gate and full field-width
// self-consistency (seg_len, 16-byte key block, sub_len/sub_kind, sub payload,
// 20-byte tag and exactly 3 trailing tail bytes must consume the buffer
// exactly). It does not verify the tag; use VerifySPIMTag for that.
func ParseSPIM(raw []byte) (*SPIMPacket, error) {
	if len(raw) < SPIMTotalMinLen {
		return nil, fmt.Errorf("adi.ParseSPIM: buffer shorter than the %d-byte minimum: %d",
			SPIMTotalMinLen, len(raw))
	}
	if len(raw) < SPIMStructMinLen {
		return nil, fmt.Errorf("adi.ParseSPIM: buffer shorter than the %d-byte structural minimum: %d",
			SPIMStructMinLen, len(raw))
	}
	header := binary.BigEndian.Uint32(raw[:SPIMHeaderSize])
	if header != SPIMHeaderMagic {
		return nil, fmt.Errorf("adi.ParseSPIM: bad BE32 header %#08x, want %#08x",
			header, uint32(SPIMHeaderMagic))
	}
	segLen := binary.BigEndian.Uint32(raw[SPIMHeaderSize : SPIMHeaderSize+4])

	// Fixed-width fields that must fit before the variable sub payload.
	fixedAfterSeg := uint64(SPIMKeyBlockLen + SPIMSubHeaderLen + SPIMTailUncoveredLen)
	opaqueOff := uint64(SPIMHeaderSize + 4)
	if opaqueOff+uint64(segLen)+fixedAfterSeg > uint64(len(raw)) {
		return nil, fmt.Errorf("adi.ParseSPIM: seg_len %d overruns the %d-byte buffer",
			segLen, len(raw))
	}

	p := &SPIMPacket{
		Header: header,
		SegLen: segLen,
		Opaque: cloneBytes(raw[opaqueOff : opaqueOff+uint64(segLen)]),
	}

	keyOff := opaqueOff + uint64(segLen)
	copy(p.KeyBlock[:], raw[keyOff:keyOff+SPIMKeyBlockLen])

	subOff := keyOff + SPIMKeyBlockLen
	p.SubLen = binary.BigEndian.Uint32(raw[subOff : subOff+4])
	p.SubKind = binary.BigEndian.Uint32(raw[subOff+4 : subOff+SPIMSubHeaderLen])

	payloadOff := subOff + SPIMSubHeaderLen
	tagOff := payloadOff + uint64(p.SubLen)
	if tagOff+SPIMTailUncoveredLen != uint64(len(raw)) {
		return nil, fmt.Errorf(
			"adi.ParseSPIM: field widths are not self-consistent: tag_off=%d + %d != len=%d",
			tagOff, SPIMTailUncoveredLen, len(raw))
	}

	p.SubPayload = cloneBytes(raw[payloadOff:tagOff])
	p.SubRecord = cloneBytes(raw[subOff:tagOff])
	p.SubOffset = int(subOff)
	p.TagOffset = int(tagOff)
	copy(p.Tag[:], raw[tagOff:tagOff+SPIMTagLen])
	p.Tail = cloneBytes(raw[tagOff+SPIMTagLen:])

	if len(p.Tail) != SPIMTailBytes {
		return nil, fmt.Errorf("adi.ParseSPIM: tail is %d bytes, want %d",
			len(p.Tail), SPIMTailBytes)
	}
	return p, nil
}

// VerifySPIMTag recomputes the 20-byte tag over raw[4:len(raw)-23] with the
// package's pure-Go ComputeSPIMTag and compares it with the stored tag in
// forward order using a constant-time comparison.
//
// ComputeSPIMTag takes the buffer *after* the 4-byte BE32 header and hashes
// body[:len(body)-23], so passing raw[4:] yields exactly the raw[4:len-23]
// hash domain. ParseSPIM is applied first, so a malformed buffer is rejected
// before any tag work happens.
func VerifySPIMTag(raw []byte) error {
	p, err := ParseSPIM(raw)
	if err != nil {
		return err
	}
	want, err := ComputeSPIMTag(raw[SPIMHeaderSize:])
	if err != nil {
		return fmt.Errorf("adi.VerifySPIMTag: %w", err)
	}
	stored := raw[p.TagOffset : p.TagOffset+SPIMTagLen]
	if subtle.ConstantTimeCompare(want[:], stored) != 1 {
		return fmt.Errorf("adi.VerifySPIMTag: tag mismatch at offset %d (computed %x, stored %x)",
			p.TagOffset, want[:], stored)
	}
	return nil
}

// BuildSPIM frames a SPIMPacket back into wire bytes and recomputes the 20-byte
// tag over the hashed region.
//
// Header must be SPIMHeaderMagic. SegLen and SubLen are derived from the
// Opaque / SubPayload slices when zero and must otherwise match them exactly.
// Tail may be nil/empty (three zero bytes are emitted) or exactly
// SPIMTailBytes long. Tag is ignored: the returned buffer always carries a
// freshly computed tag.
func BuildSPIM(p *SPIMPacket) ([]byte, error) {
	if p == nil {
		return nil, fmt.Errorf("adi.BuildSPIM: nil packet")
	}
	if p.Header != SPIMHeaderMagic {
		return nil, fmt.Errorf("adi.BuildSPIM: bad BE32 header %#08x, want %#08x",
			p.Header, uint32(SPIMHeaderMagic))
	}
	if len(p.Opaque) > math.MaxUint32 || len(p.SubPayload) > math.MaxUint32 {
		return nil, fmt.Errorf("adi.BuildSPIM: opaque/sub payload too large")
	}
	segLen, err := resolveFieldLen(p.SegLen, len(p.Opaque), "seg_len", "opaque")
	if err != nil {
		return nil, fmt.Errorf("adi.BuildSPIM: %w", err)
	}
	subLen, err := resolveFieldLen(p.SubLen, len(p.SubPayload), "sub_len", "sub_payload")
	if err != nil {
		return nil, fmt.Errorf("adi.BuildSPIM: %w", err)
	}
	tail, err := resolveTail(p.Tail)
	if err != nil {
		return nil, fmt.Errorf("adi.BuildSPIM: %w", err)
	}

	tagOff := SPIMHeaderSize + 4 + len(p.Opaque) + SPIMKeyBlockLen +
		SPIMSubHeaderLen + len(p.SubPayload)
	total := tagOff + SPIMTailUncoveredLen
	buf := make([]byte, total)

	binary.BigEndian.PutUint32(buf[0:SPIMHeaderSize], p.Header)
	binary.BigEndian.PutUint32(buf[SPIMHeaderSize:SPIMHeaderSize+4], segLen)
	off := SPIMHeaderSize + 4
	copy(buf[off:], p.Opaque)
	off += len(p.Opaque)
	copy(buf[off:], p.KeyBlock[:])
	off += SPIMKeyBlockLen
	binary.BigEndian.PutUint32(buf[off:off+4], subLen)
	binary.BigEndian.PutUint32(buf[off+4:off+SPIMSubHeaderLen], p.SubKind)
	off += SPIMSubHeaderLen
	copy(buf[off:], p.SubPayload)
	off += len(p.SubPayload)
	// buf[off:off+SPIMTagLen] stays zero and is patched below.
	copy(buf[off+SPIMTagLen:], tail)

	tag, err := ComputeSPIMTag(buf[SPIMHeaderSize:])
	if err != nil {
		return nil, fmt.Errorf("adi.BuildSPIM: %w", err)
	}
	copy(buf[off:], tag[:])
	return buf, nil
}

// ---------------------------------------------------------------------------
// CPIM
// ---------------------------------------------------------------------------

// CPIMPacket is the parsed wire representation of a cpim buffer.
//
// Blob is the P0 || P1 || P2 concatenation; P0/P1/P2 are the fixed-width
// slices into it. MAC and Nonce are opaque to this codec: the white-box
// generators for the nonce, the blob segments and the MAC are not recovered
// so BuildCPIM only frames caller bytes.
//
// BlobOffset and SubOffset are absolute offsets into the parsed buffer and are
// zero for a packet that was not produced by ParseCPIM.
type CPIMPacket struct {
	Header  uint32
	Nonce   [CPIMNonceLen]byte
	BlobLen uint32
	Blob    []byte
	P0      []byte
	P1      []byte
	P2      []byte
	MAC     [CPIMMACLen]byte

	SubLen     uint32
	SubKind    uint32
	SubPayload []byte
	// SubRecord is the verbatim BE32 sub_len || BE32 sub_kind || payload
	// block; it must equal the corresponding spim sub-record.
	SubRecord []byte
	// BlobOffset is the absolute offset of Blob in the source buffer.
	BlobOffset int
	// SubOffset is the absolute offset of SubRecord in the source buffer.
	SubOffset int
}

// ParseCPIM strictly splits a cpim buffer into its fields.
//
// It enforces the 24-byte fixed prefix, the BE32 header == 4 gate, the fixed
// 16-byte nonce, blob_len == 144 (P0 64 || P1 64 || P2 16), the fixed 32-byte
// MAC and exact field-width self-consistency for the trailing sub-record
// (sub_off + 8 + sub_len must equal the buffer length).
func ParseCPIM(raw []byte) (*CPIMPacket, error) {
	if len(raw) < CPIMFixedPrefixLen {
		return nil, fmt.Errorf("adi.ParseCPIM: buffer shorter than the %d-byte fixed prefix: %d",
			CPIMFixedPrefixLen, len(raw))
	}
	header := binary.BigEndian.Uint32(raw[:CPIMHeaderSize])
	if header != CPIMHeaderMagic {
		return nil, fmt.Errorf("adi.ParseCPIM: bad BE32 header %#08x, want %#08x",
			header, uint32(CPIMHeaderMagic))
	}
	if len(raw) < CPIMStructMinLen {
		return nil, fmt.Errorf("adi.ParseCPIM: buffer shorter than the %d-byte structural minimum: %d",
			CPIMStructMinLen, len(raw))
	}

	p := &CPIMPacket{Header: header}
	copy(p.Nonce[:], raw[CPIMHeaderSize:CPIMHeaderSize+CPIMNonceLen])

	lenOff := CPIMHeaderSize + CPIMNonceLen
	p.BlobLen = binary.BigEndian.Uint32(raw[lenOff : lenOff+4])
	if p.BlobLen != CPIMBlobLen {
		return nil, fmt.Errorf("adi.ParseCPIM: blob_len %d, want %d", p.BlobLen, CPIMBlobLen)
	}

	blobOff := uint64(CPIMFixedPrefixLen)
	macOff := blobOff + uint64(p.BlobLen)
	subOff := macOff + CPIMMACLen
	if subOff+CPIMSubHeaderLen > uint64(len(raw)) {
		return nil, fmt.Errorf("adi.ParseCPIM: blob/MAC overrun the %d-byte buffer", len(raw))
	}

	p.Blob = cloneBytes(raw[blobOff:macOff])
	p.P0 = p.Blob[:CPIMP0Len]
	p.P1 = p.Blob[CPIMP0Len : CPIMP0Len+CPIMP1Len]
	p.P2 = p.Blob[CPIMP0Len+CPIMP1Len:]
	p.BlobOffset = int(blobOff)
	copy(p.MAC[:], raw[macOff:subOff])

	p.SubLen = binary.BigEndian.Uint32(raw[subOff : subOff+4])
	p.SubKind = binary.BigEndian.Uint32(raw[subOff+4 : subOff+CPIMSubHeaderLen])
	payloadOff := subOff + CPIMSubHeaderLen
	if payloadOff+uint64(p.SubLen) != uint64(len(raw)) {
		return nil, fmt.Errorf(
			"adi.ParseCPIM: field widths are not self-consistent: sub_off=%d + %d + %d != len=%d",
			subOff, CPIMSubHeaderLen, p.SubLen, len(raw))
	}
	p.SubPayload = cloneBytes(raw[payloadOff:])
	p.SubRecord = cloneBytes(raw[subOff:])
	p.SubOffset = int(subOff)
	return p, nil
}

// BuildCPIM frames a CPIMPacket back into the 260-byte standard wire format.
//
// Header must be CPIMHeaderMagic. Either Blob (exactly CPIMBlobLen bytes) or
// the three fixed-width segments P0/P1/P2 must be supplied; when both are
// present they must agree. BlobLen and SubLen are derived when zero and must
// otherwise match the assembled blob / sub payload. Nonce and MAC are copied
// verbatim.
func BuildCPIM(p *CPIMPacket) ([]byte, error) {
	if p == nil {
		return nil, fmt.Errorf("adi.BuildCPIM: nil packet")
	}
	if p.Header != CPIMHeaderMagic {
		return nil, fmt.Errorf("adi.BuildCPIM: bad BE32 header %#08x, want %#08x",
			p.Header, uint32(CPIMHeaderMagic))
	}
	blob, err := resolveBlob(p)
	if err != nil {
		return nil, fmt.Errorf("adi.BuildCPIM: %w", err)
	}
	blobLen, err := resolveFieldLen(p.BlobLen, len(blob), "blob_len", "blob")
	if err != nil {
		return nil, fmt.Errorf("adi.BuildCPIM: %w", err)
	}
	if len(p.SubPayload) > math.MaxUint32 {
		return nil, fmt.Errorf("adi.BuildCPIM: sub payload too large")
	}
	subLen, err := resolveFieldLen(p.SubLen, len(p.SubPayload), "sub_len", "sub_payload")
	if err != nil {
		return nil, fmt.Errorf("adi.BuildCPIM: %w", err)
	}

	total := CPIMFixedPrefixLen + len(blob) + CPIMMACLen + CPIMSubHeaderLen + len(p.SubPayload)
	buf := make([]byte, total)

	binary.BigEndian.PutUint32(buf[0:CPIMHeaderSize], p.Header)
	copy(buf[CPIMHeaderSize:CPIMHeaderSize+CPIMNonceLen], p.Nonce[:])
	lenOff := CPIMHeaderSize + CPIMNonceLen
	binary.BigEndian.PutUint32(buf[lenOff:lenOff+4], blobLen)
	off := CPIMFixedPrefixLen
	copy(buf[off:], blob)
	off += len(blob)
	copy(buf[off:], p.MAC[:])
	off += CPIMMACLen
	binary.BigEndian.PutUint32(buf[off:off+4], subLen)
	binary.BigEndian.PutUint32(buf[off+4:off+CPIMSubHeaderLen], p.SubKind)
	off += CPIMSubHeaderLen
	copy(buf[off:], p.SubPayload)
	return buf, nil
}

// ---------------------------------------------------------------------------
// Shared helpers
// ---------------------------------------------------------------------------

// cloneBytes returns a private copy of b (nil for an empty input) so parsed
// packets never alias the caller's buffer.
func cloneBytes(b []byte) []byte {
	if len(b) == 0 {
		return nil
	}
	out := make([]byte, len(b))
	copy(out, b)
	return out
}

// resolveFieldLen derives a BE32 length field from the payload width when the
// field is zero and rejects an explicit mismatch otherwise.
func resolveFieldLen(field uint32, actual int, fieldName, sliceName string) (uint32, error) {
	if field == 0 {
		if actual > math.MaxUint32 {
			return 0, fmt.Errorf("%s too large: %d", sliceName, actual)
		}
		return uint32(actual), nil
	}
	if uint64(field) != uint64(actual) {
		return 0, fmt.Errorf("%s %d does not match len(%s) %d", fieldName, field, sliceName, actual)
	}
	return field, nil
}

// resolveTail validates an optional 3-byte SPIM tail, defaulting to zeros.
func resolveTail(tail []byte) ([]byte, error) {
	switch len(tail) {
	case 0:
		return make([]byte, SPIMTailBytes), nil
	case SPIMTailBytes:
		out := make([]byte, SPIMTailBytes)
		copy(out, tail)
		return out, nil
	default:
		return nil, fmt.Errorf("tail is %d bytes, want 0 or %d", len(tail), SPIMTailBytes)
	}
}

// resolveBlob assembles the cpim blob from either Blob or P0/P1/P2.
func resolveBlob(p *CPIMPacket) ([]byte, error) {
	hasSegments := len(p.P0) != 0 || len(p.P1) != 0 || len(p.P2) != 0
	if hasSegments {
		if len(p.P0) != CPIMP0Len || len(p.P1) != CPIMP1Len || len(p.P2) != CPIMP2Len {
			return nil, fmt.Errorf("P0/P1/P2 must be %d/%d/%d bytes, got %d/%d/%d",
				CPIMP0Len, CPIMP1Len, CPIMP2Len, len(p.P0), len(p.P1), len(p.P2))
		}
		seg := make([]byte, 0, CPIMBlobLen)
		seg = append(seg, p.P0...)
		seg = append(seg, p.P1...)
		seg = append(seg, p.P2...)
		if len(p.Blob) != 0 {
			if len(p.Blob) != CPIMBlobLen {
				return nil, fmt.Errorf("blob is %d bytes, want %d", len(p.Blob), CPIMBlobLen)
			}
			for i := range seg {
				if seg[i] != p.Blob[i] {
					return nil, fmt.Errorf("blob disagrees with P0/P1/P2 at offset %d", i)
				}
			}
		}
		return seg, nil
	}
	if len(p.Blob) != CPIMBlobLen {
		return nil, fmt.Errorf("blob is %d bytes, want %d (or supply P0/P1/P2)",
			len(p.Blob), CPIMBlobLen)
	}
	out := make([]byte, CPIMBlobLen)
	copy(out, p.Blob)
	return out, nil
}
