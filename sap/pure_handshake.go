// Pure-Go, zero-CGO, zero-emulation end-to-end SAP step-1 + step-2 handshake
// wrapper.
//
// PureSAPHandshake ties the individually verified pure-Go modules together:
//
//	cert bundle -> ParseSetupCertBundle -> VerifySetupCertChain
//	(r1,r2,r3,tvSec,tvUsec) -> BuildStep1SetupRequestPure
//	    -> req354 (354B), raw16 (16B), postKey (uint32)
//	setupReply (1428B) -> UnpackStep2DynamicPure(raw16, postKey)
//	    -> p2 (1248B), p3 (1248B)
//	trailing 159B blob4 -> DeriveStep2PostPass(p3, blob4, postKey)
//
// Standard library + existing pure-Go sap package modules only. No CGO, no
// runtime/arm64, no guest emulation. Safe for concurrent use across distinct
// PureSAPHandshake instances.
package sap

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"time"
)

// PureSAPHandshake holds the full per-session state of a pure-Go SAP
// step-1 + step-2 handshake.
type PureSAPHandshake struct {
	// Raw16 is the 16B ctx heap[0x4c8:0x4d8] key material derived by step1.
	Raw16 [16]byte
	// PostKey is the 32-bit step2 postKey derived from (r1,r2,r3,tvSec,tvUsec).
	PostKey uint32
	// Req354 is the complete 354B step1 setup-request wire message.
	Req354 [354]byte
	// P2 is the 1248B step2 pass2 output (populated by AcceptSetupReply).
	P2 []byte
	// P3 is the 1248B step2 pass3 output (populated by AcceptSetupReply).
	P3 []byte
	// PostPass holds every heap block materialised after pass3.
	PostPass *Step2PostPassResult
	// Blob4 is the trailing 159B reply signature block (populated by AcceptSetupReply).
	Blob4 [159]byte
}

// NewPureSAPHandshake builds a 354B SAP setup-request plus its 16B raw16 and
// 32-bit postKey purely in Go from the supplied MT19937 seed words and
// timestamp.
func NewPureSAPHandshake(r1, r2, r3, tvSec, tvUsec uint32) (*PureSAPHandshake, error) {
	req354, raw16, postKey, err := BuildStep1SetupRequestPure(r1, r2, r3, tvSec, tvUsec)
	if err != nil {
		return nil, err
	}
	return &PureSAPHandshake{
		Raw16:   raw16,
		PostKey: postKey,
		Req354:  req354,
	}, nil
}

// NewPureSAPHandshakeRandom builds a handshake using crypto/rand seed words
// r1/r2/r3 and the current wall-clock timestamp (seconds since Unix epoch and
// microseconds within the current second).
func NewPureSAPHandshakeRandom() (*PureSAPHandshake, error) {
	var seed [12]byte
	if _, err := rand.Read(seed[:]); err != nil {
		return nil, fmt.Errorf("sap: crypto/rand seed: %w", err)
	}
	r1 := binary.BigEndian.Uint32(seed[0:4])
	r2 := binary.BigEndian.Uint32(seed[4:8])
	r3 := binary.BigEndian.Uint32(seed[8:12])

	now := time.Now()
	tvSec := uint32(now.Unix())
	tvUsec := uint32(now.Nanosecond() / 1000)
	return NewPureSAPHandshake(r1, r2, r3, tvSec, tvUsec)
}

// VerifySetupCert parses the SAP setup certificate bundle and verifies the
// two-link RSA chain (embedded Apple Root CA -> intermediate -> leaf).
func (h *PureSAPHandshake) VerifySetupCert(certBundle []byte) error {
	parsed, err := ParseSetupCertBundle(certBundle)
	if err != nil {
		return err
	}
	return VerifySetupCertChain(parsed)
}

// AcceptSetupReply unpacks a 1428B SAP step2 setup reply using this
// handshake's Raw16 and PostKey, then derives the post-pass session state.
//
// On any error the handshake's P2, P3, Blob4 and PostPass fields are left
// unchanged.
func (h *PureSAPHandshake) AcceptSetupReply(setupReply []byte) error {
	if h == nil {
		return errors.New("sap: nil PureSAPHandshake")
	}
	if len(setupReply) != Step2ReplyTotalLen {
		return fmt.Errorf("sap: step2 reply must be %d bytes, got %d", Step2ReplyTotalLen, len(setupReply))
	}

	p2, p3, err := UnpackStep2DynamicPure(setupReply, h.Raw16, h.PostKey)
	if err != nil {
		return err
	}

	var blob4 [Step2ReplyTrailerLen]byte
	copy(blob4[:], setupReply[Step2ReplyTotalLen-Step2ReplyTrailerLen:])

	postPass, err := DeriveStep2PostPass(p3, blob4[:], h.PostKey)
	if err != nil {
		return err
	}

	h.P2 = p2
	h.P3 = p3
	h.Blob4 = blob4
	h.PostPass = postPass
	return nil
}
