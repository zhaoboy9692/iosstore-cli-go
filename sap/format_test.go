package sap

import (
	"bytes"
	"encoding/hex"
	"testing"
)

func TestSAPFormatFixtures(t *testing.T) {
	certData := readFixture(t, "setup-cert.bin")
	certs, err := ParseCertBundle(certData)
	if err != nil {
		t.Fatalf("ParseCertBundle: %v", err)
	}
	if len(certs) != 2 {
		t.Fatalf("certs = %d, want 2", len(certs))
	}
	if len(certs[0]) != 1046 || len(certs[1]) != 1329 {
		t.Fatalf("cert lengths = %d,%d, want 1046,1329", len(certs[0]), len(certs[1]))
	}
	if certData[0] != 0x01 || certData[1] != 0x02 {
		t.Fatalf("unexpected cert prefix")
	}

	reqData := readFixture(t, "setup-request.bin")
	req, err := ParseRequest(reqData)
	if err != nil {
		t.Fatalf("ParseRequest: %v", err)
	}
	if req.Type != 1 || req.Length != 354 || len(req.Payload) != 344 {
		t.Fatalf("request framing wrong: type=%d length=%d payload=%d", req.Type, req.Length, len(req.Payload))
	}
	if got := hex.EncodeToString(req.Serial); got != "4a743fd1933b6390" {
		t.Fatalf("serial = %s, want 4a743fd1933b6390", got)
	}

	repData := readFixture(t, "setup-reply.bin")
	rep, err := ParseReply(repData)
	if err != nil {
		t.Fatalf("ParseReply: %v", err)
	}
	if rep.Length != 1428 || len(rep.Header) != 17 || len(rep.Payload) != 1248 || len(rep.Trailer) != 159 {
		t.Fatalf("reply framing wrong: len=%d header=%d payload=%d trailer=%d",
			rep.Length, len(rep.Header), len(rep.Payload), len(rep.Trailer))
	}
	if !bytes.Equal(rep.Header, repData[:17]) || !bytes.Equal(rep.Payload, repData[21:21+1248]) ||
		!bytes.Equal(rep.Trailer, repData[21+1248:]) {
		t.Fatalf("reply fields are not faithful slices")
	}

	sigData := readFixture(t, "signature.bin")
	sig, err := ParseSignature(sigData)
	if err != nil {
		t.Fatalf("ParseSignature: %v", err)
	}
	if sig.Version != 2 || sig.InnerVersion != 3 || sig.Field1 != 1 || sig.Length != 501 {
		t.Fatalf("signature header wrong: version=%d inner=%d field1=%d len=%d",
			sig.Version, sig.InnerVersion, sig.Field1, sig.Length)
	}
	if len(sig.Nonce) != 16 || len(sig.Tag) != 16 {
		t.Fatalf("nonce/tag lengths = %d/%d", len(sig.Nonce), len(sig.Tag))
	}
	if len(sig.Blob2) != 256 || len(sig.Blob3) != 25 || len(sig.Blob4) != 159 || len(sig.Padding) != 7 {
		t.Fatalf("signature blobs = %d/%d/%d padding=%d, want 256/25/159 padding=7",
			len(sig.Blob2), len(sig.Blob3), len(sig.Blob4), len(sig.Padding))
	}
	if !bytes.Equal(sig.Nonce, sigData[1:17]) || !bytes.Equal(sig.Tag, sigData[17:33]) {
		t.Fatalf("signature nonce/tag slices mismatch")
	}
	rebuilt, err := BuildSignature(sig.Nonce, sig.Tag, sig.Blob2, sig.Blob3, sig.Blob4)
	if err != nil {
		t.Fatalf("BuildSignature: %v", err)
	}
	if !bytes.Equal(rebuilt, sigData) {
		t.Fatalf("signature roundtrip mismatch: got %d bytes, want %d", len(rebuilt), len(sigData))
	}
	if len(rebuilt) != 501 {
		t.Fatalf("rebuilt signature length = %d, want 501", len(rebuilt))
	}
	t.Logf("format fixtures PASS: certs=2 (%d,%d), request=354 serial=%s, reply=1428 payload=1248 trailer=159, signature=501 roundtrip ok",
		len(certs[0]), len(certs[1]), hex.EncodeToString(req.Serial))
}

func TestFormatRejectsMalformed(t *testing.T) {
	if _, err := ParseCertBundle([]byte{0x02, 0x02, 0, 0, 0, 0}); err == nil {
		t.Errorf("ParseCertBundle accepted bad prefix")
	}
	if _, err := ParseRequest([]byte{2, 8, 1, 2, 3, 4, 5, 6, 7, 8}); err == nil {
		t.Errorf("ParseRequest accepted bad type")
	}
	if _, err := ParseReply(make([]byte, 21)); err == nil {
		t.Errorf("ParseReply accepted bad type")
	}
	if _, err := ParseSignature(make([]byte, 37)); err == nil {
		t.Errorf("ParseSignature accepted bad version")
	}
	if _, err := BuildSignature(make([]byte, 15), make([]byte, 16), nil, nil, nil); err == nil {
		t.Errorf("BuildSignature accepted 15-byte nonce")
	}
}
