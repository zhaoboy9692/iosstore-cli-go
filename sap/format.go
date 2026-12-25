// Package sap implements the offline SAP (AppleMediaServices setup/sign)
// container formats and the recovered pure-Go algorithm layers.
//
// The package is deliberately self-contained: it uses only the Go standard
// library and never talks to external frameworks or network services.
package sap

import (
	"encoding/binary"
	"errors"
	"fmt"
)

// Signature is the parsed SAP action-signature envelope
// (X-Apple-ActionSignature, version 2 outer / version 3 inner).
type Signature struct {
	Version      byte
	Nonce        []byte
	Tag          []byte
	InnerLength  uint32
	InnerVersion byte
	Field1       uint32
	Blob2        []byte
	Blob3        []byte
	Blob4        []byte
	Padding      []byte
	Length       int
}

// Request is the parsed SAP setup request.
type Request struct {
	Type    byte
	Serial  []byte
	Payload []byte
	Length  int
}

// Reply is the parsed SAP setup reply.
type Reply struct {
	Header  []byte
	Payload []byte
	Trailer []byte
	Length  int
}

func u32be(data []byte, off int) (uint32, error) {
	if off < 0 || off+4 > len(data) {
		return 0, fmt.Errorf("sap: truncated big-endian uint32 at offset %d", off)
	}
	return binary.BigEndian.Uint32(data[off : off+4]), nil
}

// ParseCertBundle parses the 01 02-prefixed length-delimited certificate chain.
func ParseCertBundle(data []byte) ([][]byte, error) {
	if len(data) < 2 || data[0] != 0x01 || data[1] != 0x02 {
		return nil, errors.New("sap: unexpected certificate bundle prefix")
	}
	certs := make([][]byte, 0, 2)
	off := 2
	for off < len(data) {
		n, err := u32be(data, off)
		if err != nil {
			return nil, fmt.Errorf("sap: certificate length: %w", err)
		}
		off += 4
		end := off + int(n)
		if end < off || end > len(data) {
			return nil, fmt.Errorf("sap: truncated certificate at offset %d (need %d bytes)", off, n)
		}
		certs = append(certs, append([]byte(nil), data[off:end]...))
		off = end
	}
	return certs, nil
}

// ParseRequest parses the SAP setup request framing.
func ParseRequest(data []byte) (Request, error) {
	if len(data) < 10 || data[0] != 1 {
		return Request{}, errors.New("sap: not a SAP setup request")
	}
	n := int(data[1])
	if 2+n > len(data) {
		return Request{}, errors.New("sap: truncated setup request serial")
	}
	return Request{
		Type:    1,
		Serial:  append([]byte(nil), data[2:2+n]...),
		Payload: append([]byte(nil), data[2+n:]...),
		Length:  len(data),
	}, nil
}

// ParseReply parses the SAP setup reply framing.
func ParseReply(data []byte) (Reply, error) {
	if len(data) < 21 || data[0] != 2 {
		return Reply{}, errors.New("sap: not a SAP setup reply")
	}
	n, err := u32be(data, 17)
	if err != nil {
		return Reply{}, err
	}
	if int(n) > len(data)-21 {
		return Reply{}, errors.New("sap: truncated setup reply payload")
	}
	end := 21 + int(n)
	return Reply{
		Header:  append([]byte(nil), data[:17]...),
		Payload: append([]byte(nil), data[21:end]...),
		Trailer: append([]byte(nil), data[end:]...),
		Length:  len(data),
	}, nil
}

// ParseSignature parses the version-2 SAP action-signature envelope and its
// version-3 inner TLV body.
func ParseSignature(data []byte) (Signature, error) {
	if len(data) < 37 || data[0] != 2 {
		return Signature{}, errors.New("sap: not a SAP action signature (version 2)")
	}
	nonce := append([]byte(nil), data[1:17]...)
	tag := append([]byte(nil), data[17:33]...)
	innerLen, err := u32be(data, 33)
	if err != nil {
		return Signature{}, err
	}
	if uint64(len(data)) != 37+uint64(innerLen) {
		return Signature{}, fmt.Errorf("sap: inner length %d does not match size %d", innerLen, len(data))
	}
	off := 37
	if data[off] != 3 {
		return Signature{}, errors.New("sap: unexpected inner version")
	}
	off++
	f1, err := u32be(data, off)
	if err != nil {
		return Signature{}, err
	}
	off += 4

	readBlob := func(name string) ([]byte, error) {
		l, err := u32be(data, off)
		if err != nil {
			return nil, fmt.Errorf("sap: %s length: %w", name, err)
		}
		off += 4
		end := off + int(l)
		if end < off || end > len(data) {
			return nil, fmt.Errorf("sap: truncated %s", name)
		}
		b := append([]byte(nil), data[off:end]...)
		off = end
		return b, nil
	}

	b2, err := readBlob("blob2")
	if err != nil {
		return Signature{}, err
	}
	b3, err := readBlob("blob3")
	if err != nil {
		return Signature{}, err
	}
	b4, err := readBlob("blob4")
	if err != nil {
		return Signature{}, err
	}
	padding := append([]byte(nil), data[off:]...)
	for _, p := range padding {
		if p != 0 {
			return Signature{}, errors.New("sap: non-zero hash-padding")
		}
	}
	return Signature{
		Version:      2,
		Nonce:        nonce,
		Tag:          tag,
		InnerLength:  innerLen,
		InnerVersion: 3,
		Field1:       f1,
		Blob2:        b2,
		Blob3:        b3,
		Blob4:        b4,
		Padding:      padding,
		Length:       len(data),
	}, nil
}

// BuildSignature rebuilds a version-2 SAP action signature around the supplied
// 16-byte nonce and 16-byte tag and the three inner blobs. The inner body is
// zero-padded to a 16-byte boundary.
func BuildSignature(nonce, tag, blob2, blob3, blob4 []byte) ([]byte, error) {
	if len(nonce) != 16 || len(tag) != 16 {
		return nil, errors.New("sap: nonce and tag must be 16 bytes each")
	}
	bodyLen := 1 + 4 + (4 + len(blob2)) + (4 + len(blob3)) + (4 + len(blob4))
	body := make([]byte, 0, bodyLen+15)
	body = append(body, 3)
	body = binary.BigEndian.AppendUint32(body, 1)
	body = binary.BigEndian.AppendUint32(body, uint32(len(blob2)))
	body = append(body, blob2...)
	body = binary.BigEndian.AppendUint32(body, uint32(len(blob3)))
	body = append(body, blob3...)
	body = binary.BigEndian.AppendUint32(body, uint32(len(blob4)))
	body = append(body, blob4...)
	if pad := (16 - len(body)%16) % 16; pad != 0 {
		body = append(body, make([]byte, pad)...)
	}
	out := make([]byte, 0, 37+len(body))
	out = append(out, 2)
	out = append(out, nonce...)
	out = append(out, tag...)
	out = binary.BigEndian.AppendUint32(out, uint32(len(body)))
	out = append(out, body...)
	return out, nil
}
