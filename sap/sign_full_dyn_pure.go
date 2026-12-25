// Pure-Go, zero-CGO, zero-SSA, zero-VM parameterized SAP sign module.
//
// Three-stage pure-cryptographic pipeline:
//  1. ComputeSAPSignFrontendDigest20Dyn(body, msg) -> [20]byte (SHA-1)
//  2. DeriveSAPSessionTablesPure(e30[576])         -> *SAPSessionTables (closed-form K0[16])
//  3. ComputeSAPSignBackendTag16Dyn(digest20, nonce16, tables) -> [16]byte (2-block AES-128-Decrypt CBC-MAC)
//
// High-level end-to-end pure-Go session signer:
//   - NewPureSAPSession(r1, r2, r3, tvSec, tvUsec, setupReply)
//     chains PureSAPHandshake + DeriveSAPSignBridgePure + DeriveSAPSessionTablesPure
//   - (*PureSAPSession).SignMessagePure(msg)
//     advances NextNonce(), computes dynamic tag16, and builds the 501B SAP frame.
package sap

import (
	"crypto/aes"
	"crypto/sha1"
	"encoding/binary"
	"errors"
	"fmt"
)

// SAPSessionTables holds the immutable session-scoped AES-128 signing key
// derived solely from E30[576]. Safe for concurrent reuse across calls.
type SAPSessionTables struct {
	key16    [16]byte
	hasKey16 bool
}

// sapSignTag16AES computes the 16-byte SAP signature tag using standard
// 2-block AES-128-Decrypt CBC-MAC with IV=nonce16 and 12-byte zero padding:
//
//	c0    = AES128Decrypt(key16, digest20[0:16] ^ nonce16)
//	tag16 = AES128Decrypt(key16, c0 ^ (digest20[16:20] || 0x00*12))
func sapSignTag16AES(key16 [16]byte, digest20 [20]byte, nonce16 [16]byte) [16]byte {
	blk, err := aes.NewCipher(key16[:])
	if err != nil {
		panic(fmt.Sprintf("sap: aes.NewCipher: %v", err))
	}
	var x0, c0, x1, tag [16]byte
	for i := 0; i < 16; i++ {
		x0[i] = digest20[i] ^ nonce16[i]
	}
	blk.Decrypt(c0[:], x0[:])
	x1 = c0
	for i := 0; i < 4; i++ {
		x1[i] ^= digest20[16+i]
	}
	blk.Decrypt(tag[:], x1[:])
	return tag
}

// BuildSAPEnvelopeBody builds the 16-byte-aligned version-2 SAP envelope body
// (464 bytes for standard blob lengths) used as the frontend digest prefix.
func BuildSAPEnvelopeBody(blob2, blob3, blob4 []byte) []byte {
	unpaddedLen := 1 + 4 + 4 + len(blob2) + 4 + len(blob3) + 4 + len(blob4)
	padLen := (-unpaddedLen) & 15
	body := make([]byte, unpaddedLen+padLen)
	body[0] = 3
	binary.BigEndian.PutUint32(body[1:5], 1)
	off := 5
	for _, b := range [][]byte{blob2, blob3, blob4} {
		binary.BigEndian.PutUint32(body[off:off+4], uint32(len(b)))
		off += 4
		copy(body[off:off+len(b)], b)
		off += len(b)
	}
	return body
}

// ComputeSAPSignFrontendDigest20Dyn computes the 20-byte SAP sign frontend
// digest over (body || msg) using standard SHA-1. Safe for concurrent use.
func ComputeSAPSignFrontendDigest20Dyn(body, msg []byte) [20]byte {
	h := sha1.New()
	_, _ = h.Write(body)
	_, _ = h.Write(msg)
	var out [20]byte
	copy(out[:], h.Sum(nil))
	return out
}

// DeriveSAPSessionTablesPure derives the session-scoped AES-128 signing key
// K0[16] directly from E30[576] using closed-form arithmetic and GF(2) linear
// algebra. The returned SAPSessionTables is immutable and safe for concurrent
// reuse across multiple signing calls.
func DeriveSAPSessionTablesPure(e30 []byte) (*SAPSessionTables, error) {
	if len(e30) != 576 {
		return nil, fmt.Errorf("sap: e30 must be 576 bytes, got %d", len(e30))
	}
	var e30Arr [576]byte
	copy(e30Arr[:], e30)
	return &SAPSessionTables{
		key16:    deriveSAPKey16(e30Arr),
		hasKey16: true,
	}, nil
}

// ComputeSAPSignBackendTag16Dyn computes the 16-byte SAP signature tag using
// standard 2-block AES-128-Decrypt CBC-MAC with IV=nonce16.
// Safe for concurrent use.
func ComputeSAPSignBackendTag16Dyn(digest20 [20]byte, nonce16 [16]byte, tables *SAPSessionTables) ([16]byte, error) {
	var out [16]byte
	if tables == nil || !tables.hasKey16 {
		return out, errors.New("sap: nil SAPSessionTables")
	}
	return sapSignTag16AES(tables.key16, digest20, nonce16), nil
}

// ComputeSAPSignTag16Dyn computes the dynamic 16-byte SAP signature tag for
// arbitrary (msg, nonce16, body) using pre-derived session tables.
// Safe for concurrent use.
func ComputeSAPSignTag16Dyn(msg []byte, nonce16 [16]byte, body []byte, tables *SAPSessionTables) ([16]byte, error) {
	digest20 := ComputeSAPSignFrontendDigest20Dyn(body, msg)
	return ComputeSAPSignBackendTag16Dyn(digest20, nonce16, tables)
}

// SignSAPFrame501Dyn computes the dynamic 16-byte tag and assembles the
// canonical version-2 SAP signature frame (501 bytes for standard blob sizes).
// Safe for concurrent use.
func SignSAPFrame501Dyn(msg []byte, nonce16 [16]byte, blob2, blob3, blob4 []byte, tables *SAPSessionTables) ([]byte, error) {
	body := BuildSAPEnvelopeBody(blob2, blob3, blob4)
	tag16, err := ComputeSAPSignTag16Dyn(msg, nonce16, body, tables)
	if err != nil {
		return nil, err
	}
	return BuildSignEnvelope(SignEnvelope{
		Version: signEnvelopeVersion,
		Nonce:   nonce16,
		Tag:     tag16,
		Blob2:   blob2,
		Blob3:   blob3,
		Blob4:   blob4,
	})
}

// PureSAPSession is a concurrent-safe, pure-Go, zero-CGO, zero-SSA SAP
// signing session chaining handshake, bridge state, and derived AES-128 key.
type PureSAPSession struct {
	Handshake *PureSAPHandshake
	Bridge    *SAPSignBridgeState
	Tables    *SAPSessionTables
	body      []byte
}

// NewPureSAPSession performs the complete pure-Go SAP session initialization:
// PureSAPHandshake (step1 + step2 reply unpack + post-pass E30[576]) ->
// DeriveSAPSignBridgePure (blob2/blob3/blob4 + nonce stream) ->
// DeriveSAPSessionTablesPure(e30).
func NewPureSAPSession(r1, r2, r3, tvSec, tvUsec uint32, setupReply []byte) (*PureSAPSession, error) {
	hs, err := NewPureSAPHandshake(r1, r2, r3, tvSec, tvUsec)
	if err != nil {
		return nil, err
	}
	if err := hs.AcceptSetupReply(setupReply); err != nil {
		return nil, err
	}
	bridge, err := DeriveSAPSignBridgePure(r1, r2, r3, tvSec, tvUsec, hs.P3, hs.PostKey, hs.Blob4)
	if err != nil {
		return nil, err
	}
	tables, err := DeriveSAPSessionTablesPure(hs.PostPass.E30[:])
	if err != nil {
		return nil, err
	}
	body := BuildSAPEnvelopeBody(bridge.Blob2[:], bridge.Blob3, bridge.Blob4[:])
	return &PureSAPSession{
		Handshake: hs,
		Bridge:    bridge,
		Tables:    tables,
		body:      body,
	}, nil
}

// SignMessagePure advances the session nonce stream, computes the dynamic
// 16-byte SAP tag for msg, and returns the complete canonical version-2 SAP
// signature frame (501 bytes). Safe for concurrent use across goroutines.
func (s *PureSAPSession) SignMessagePure(msg []byte) ([]byte, error) {
	if s == nil || s.Bridge == nil || s.Tables == nil {
		return nil, errors.New("sap: uninitialized PureSAPSession")
	}
	nonce16 := s.Bridge.NextNonce()
	digest20 := ComputeSAPSignFrontendDigest20Dyn(s.body, msg)
	tag16, err := ComputeSAPSignBackendTag16Dyn(digest20, nonce16, s.Tables)
	if err != nil {
		return nil, err
	}
	return BuildSignEnvelope(SignEnvelope{
		Version: signEnvelopeVersion,
		Nonce:   nonce16,
		Tag:     tag16,
		Blob2:   s.Bridge.Blob2[:],
		Blob3:   s.Bridge.Blob3,
		Blob4:   s.Bridge.Blob4[:],
	})
}
