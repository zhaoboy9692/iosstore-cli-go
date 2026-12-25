// Pure-Go, zero-CGO SAP version-2 signature envelope construction and parsing.
// Nonce and tag are inputs to this outer encoding; no native code is emulated.
package sap

import (
	"encoding/binary"
	"errors"
	"fmt"
)

const (
	signEnvelopeVersion   = 2
	signEnvelopeHeaderLen = 37
	signEnvelopeBodyFixed = 17 // inner version, field 1, and three uint32 lengths
	signEnvelopeBlob2Len  = 256
	signEnvelopeBlob4Len  = 159
)

// SignEnvelope is the verified outer SAP version-2 action signature format.
// PaddingLen is the number of trailing zero bytes in body. BuildSignEnvelope
// derives it when zero and otherwise requires it to match minimal alignment.
type SignEnvelope struct {
	Version    int
	Nonce      [16]byte
	Tag        [16]byte
	Blob2      []byte
	Blob3      []byte
	Blob4      []byte
	PaddingLen int
}

// BuildSignEnvelope constructs a canonical SAP version-2 envelope. The body is
// padded with (-len(body)) mod 16 zero bytes after its three length-prefixed
// blobs, and all encoded integer fields are unsigned big-endian uint32 values.
func BuildSignEnvelope(env SignEnvelope) ([]byte, error) {
	if env.Version != signEnvelopeVersion {
		return nil, fmt.Errorf("sap: signature envelope version %d, want 2", env.Version)
	}
	if len(env.Blob2) != signEnvelopeBlob2Len {
		return nil, fmt.Errorf("sap: blob2 length %d, want 256", len(env.Blob2))
	}
	if len(env.Blob4) != signEnvelopeBlob4Len {
		return nil, fmt.Errorf("sap: blob4 length %d, want 159", len(env.Blob4))
	}

	unpaddedLen := uint64(signEnvelopeBodyFixed) + uint64(len(env.Blob2)) +
		uint64(len(env.Blob3)) + uint64(len(env.Blob4))
	paddingLen := int((-unpaddedLen) & 15)
	if env.PaddingLen != 0 && env.PaddingLen != paddingLen {
		return nil, fmt.Errorf("sap: padding length %d, want %d", env.PaddingLen, paddingLen)
	}
	bodyLen := unpaddedLen + uint64(paddingLen)
	const maxUint32 = uint64(1<<32 - 1)
	if bodyLen > maxUint32 {
		return nil, errors.New("sap: signature envelope body exceeds uint32 length")
	}
	maxInt := uint64(^uint(0) >> 1)
	if bodyLen > maxInt-signEnvelopeHeaderLen {
		return nil, errors.New("sap: signature envelope is too large for this platform")
	}

	raw := make([]byte, signEnvelopeHeaderLen+int(bodyLen))
	raw[0] = signEnvelopeVersion
	copy(raw[1:17], env.Nonce[:])
	copy(raw[17:33], env.Tag[:])
	binary.BigEndian.PutUint32(raw[33:37], uint32(bodyLen))

	body := raw[signEnvelopeHeaderLen:]
	body[0] = 3
	binary.BigEndian.PutUint32(body[1:5], 1)
	off := 5
	for _, blob := range [][]byte{env.Blob2, env.Blob3, env.Blob4} {
		binary.BigEndian.PutUint32(body[off:off+4], uint32(len(blob)))
		off += 4
		copy(body[off:off+len(blob)], blob)
		off += len(blob)
	}
	// make already zero-filled raw, including the minimal body alignment suffix.
	return raw, nil
}

// ParseSignEnvelope strictly parses a canonical SAP version-2 envelope. It
// rejects truncated fields, incorrect fixed blob sizes, non-zero padding, and
// any padding longer than required for minimal 16-byte body alignment.
func ParseSignEnvelope(raw []byte) (*SignEnvelope, error) {
	if len(raw) < signEnvelopeHeaderLen || raw[0] != signEnvelopeVersion {
		return nil, errors.New("sap: not a version-2 SAP action signature")
	}
	bodyLen := binary.BigEndian.Uint32(raw[33:37])
	if bodyLen%16 != 0 || uint64(bodyLen) != uint64(len(raw)-signEnvelopeHeaderLen) {
		return nil, errors.New("sap: invalid signature envelope outer length or body alignment")
	}
	body := raw[signEnvelopeHeaderLen:]
	if len(body) < signEnvelopeBodyFixed || body[0] != 3 || binary.BigEndian.Uint32(body[1:5]) != 1 {
		return nil, errors.New("sap: invalid signature envelope inner version or field 1")
	}

	blobs := make([][]byte, 3)
	off := 5
	for i := range blobs {
		if len(body)-off < 4 {
			return nil, errors.New("sap: truncated signature envelope blob length")
		}
		n := uint64(binary.BigEndian.Uint32(body[off : off+4]))
		off += 4
		if n > uint64(len(body)-off) {
			return nil, errors.New("sap: truncated signature envelope blob")
		}
		blobLen := int(n)
		if (i == 0 && blobLen != signEnvelopeBlob2Len) ||
			(i == 2 && blobLen != signEnvelopeBlob4Len) {
			return nil, fmt.Errorf("sap: invalid blob%d length %d", i+2, blobLen)
		}
		blobs[i] = append([]byte{}, body[off:off+blobLen]...)
		off += blobLen
	}

	padding := body[off:]
	if len(padding) >= 16 {
		return nil, errors.New("sap: signature envelope padding is not minimal")
	}
	for _, b := range padding {
		if b != 0 {
			return nil, errors.New("sap: signature envelope padding is non-zero")
		}
	}
	if len(padding) != (-off)&15 {
		return nil, errors.New("sap: signature envelope padding has incorrect length")
	}

	env := &SignEnvelope{
		Version:    signEnvelopeVersion,
		Blob2:      blobs[0],
		Blob3:      blobs[1],
		Blob4:      blobs[2],
		PaddingLen: len(padding),
	}
	copy(env.Nonce[:], raw[1:17])
	copy(env.Tag[:], raw[17:33])
	return env, nil
}

// ExtractBlob4FromReply returns an independent copy of the exact 159-byte
// blob4 trailer carried by a SAP setup reply.
func ExtractBlob4FromReply(reply []byte) ([]byte, error) {
	if len(reply) < signEnvelopeBlob4Len {
		return nil, fmt.Errorf("sap: setup reply length %d is shorter than 159-byte blob4", len(reply))
	}
	return append([]byte(nil), reply[len(reply)-signEnvelopeBlob4Len:]...), nil
}
