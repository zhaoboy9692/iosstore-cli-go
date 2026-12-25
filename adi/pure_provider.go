// Pure-Go, zero-CGO CoreADI header provider.
//
// PureADIHeadersProvider pre-validates and pre-unpacks a 515-byte CoreADI
// adi.pb once, then serves Base64-encoded X-Apple-AMD and X-Apple-AMD-M
// headers for arbitrary Unix timestamps. It depends only on the standard
// library and the pure-Go routines in this package: no CGO, no emulator and
// stdlib only.
//
// All fields are written once during construction and are immutable
// afterwards, so HeadersAt and Headers are safe for concurrent use.
package adi

import (
	"encoding/base64"
	"fmt"
	"os"
	"time"
)

// PureADIHeadersProvider serves X-Apple-AMD and X-Apple-AMD-M headers from a
// pre-unpacked CoreADI adi.pb. It is immutable after construction and safe
// for concurrent use by multiple goroutines.
type PureADIHeadersProvider struct {
	n1     [pb515N1Len]byte
	n2     [pb515N2Len]byte
	n3     [pb515N3Len]byte
	pre    []uint32
	tables MIDTables
}

func newPureADIHeadersProviderFromUnpacked(n1 [pb515N1Len]byte, n2 [pb515N2Len]byte, n3 [pb515N3Len]byte) (*PureADIHeadersProvider, error) {
	if len(pb515Pre60) != pb515N1Len {
		return nil, fmt.Errorf("pure provider: unexpected pre keystream length %d", len(pb515Pre60))
	}
	pre := append([]uint32(nil), pb515Pre60...)
	tables := MIDTables{
		T19: append([]byte(nil), pb515MIDTables.T19...),
		T20: append([]byte(nil), pb515MIDTables.T20...),
		T21: append([]byte(nil), pb515MIDTables.T21...),
	}
	return &PureADIHeadersProvider{
		n1:     n1,
		n2:     n2,
		n3:     n3,
		pre:    pre,
		tables: tables,
	}, nil
}

// NewPureADIHeadersProvider validates and pre-unpacks a 515-byte CoreADI
// reference adi.pb. The embedded tag is always verified strictly before
// unpacking. For arbitrary valid f2 layouts (492..516 bytes, f2 in [16..40]),
// use NewPureADIHeadersProviderWithDeviceID.
func NewPureADIHeadersProvider(adiPB []byte) (*PureADIHeadersProvider, error) {
	if len(adiPB) < 492 || len(adiPB) > 516 {
		return nil, fmt.Errorf("pure provider: adi.pb length must be in [492, 516] (476+f2), got %d", len(adiPB))
	}
	if len(adiPB) != pb515ADIPBLen {
		f2 := int(uint32(adiPB[4])<<24 | uint32(adiPB[5])<<16 | uint32(adiPB[6])<<8 | uint32(adiPB[7]))
		return nil, fmt.Errorf("pure provider: adi.pb length %d (f2=%d) requires deviceID; use NewPureADIHeadersProviderWithDeviceID", len(adiPB), f2)
	}
	if err := VerifyADIPBTag(adiPB); err != nil {
		return nil, fmt.Errorf("pure provider: %w", err)
	}
	n1, n2, n3, err := UnpackADIPB515Pure(adiPB)
	if err != nil {
		return nil, fmt.Errorf("pure provider: unpack adi.pb: %w", err)
	}
	return newPureADIHeadersProviderFromUnpacked(n1, n2, n3)
}

// NewPureADIHeadersProviderWithDeviceID validates and pre-unpacks any valid
// CoreADI adi.pb (492..516 bytes, f2 in [16..40]) bound to deviceID in pure Go.
// Device-bound tag verification is enforced inside UnpackADIPBPure at the
// native 0x52dc4 tag gate.
func NewPureADIHeadersProviderWithDeviceID(adiPB []byte, deviceID [16]byte) (*PureADIHeadersProvider, error) {
	n1, n2, n3, err := UnpackADIPBPure(adiPB, deviceID)
	if err != nil {
		return nil, fmt.Errorf("pure provider: unpack adi.pb: %w", err)
	}
	return newPureADIHeadersProviderFromUnpacked(n1, n2, n3)
}

// NewPureADIHeadersProviderFromFileWithDeviceID reads adi.pb from path and
// initializes a PureADIHeadersProvider bound to deviceID for any valid f2
// layout (492..516 bytes).
func NewPureADIHeadersProviderFromFileWithDeviceID(path string, deviceID [16]byte) (*PureADIHeadersProvider, error) {
	adiPB, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("pure provider: read %s: %w", path, err)
	}
	return NewPureADIHeadersProviderWithDeviceID(adiPB, deviceID)
}

// NewPureADIHeadersProviderFromN123 initializes a PureADIHeadersProvider
// directly from pre-unpacked plaintext (N1[60], N2[32], N3[272]) secrets
// exported by EndProvisioningWithSessionAndSecretsPure.
func NewPureADIHeadersProviderFromN123(n1 [pb515N1Len]byte, n2 [pb515N2Len]byte, n3 [pb515N3Len]byte) (*PureADIHeadersProvider, error) {
	return newPureADIHeadersProviderFromUnpacked(n1, n2, n3)
}

// NewPureADIHeadersProviderFromFile reads adi.pb from path and initializes a
// PureADIHeadersProvider from it.
func NewPureADIHeadersProviderFromFile(path string) (*PureADIHeadersProvider, error) {
	adiPB, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("pure provider: read %s: %w", path, err)
	}
	return NewPureADIHeadersProvider(adiPB)
}

// HeadersAt computes the Base64-encoded X-Apple-AMD and X-Apple-AMD-M headers
// for the given Unix timestamp in seconds.
func (p *PureADIHeadersProvider) HeadersAt(tsec int64) (amdBase64 string, amdmBase64 string, err error) {
	if p == nil {
		return "", "", fmt.Errorf("pure provider: nil receiver")
	}
	if len(p.pre) < pb515N1Len {
		return "", "", fmt.Errorf("pure provider: incomplete pre keystream (%d bytes)", len(p.pre))
	}
	amdm := ComputeMID(p.n1[:], p.pre, p.tables)
	amd, err := ComputeOTPF2(p.n2[:], p.n3[:], tsec)
	if err != nil {
		return "", "", fmt.Errorf("pure provider: compute amd at tsec=%d: %w", tsec, err)
	}
	return base64.StdEncoding.EncodeToString(amd), base64.StdEncoding.EncodeToString(amdm), nil
}

// Headers computes headers for the current Unix time.
func (p *PureADIHeadersProvider) Headers() (amdBase64 string, amdmBase64 string, err error) {
	return p.HeadersAt(time.Now().Unix())
}
