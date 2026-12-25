package sap

import (
	"bytes"
	"encoding/hex"
	"testing"
)

func TestSetupCertPure(t *testing.T) {
	data := readFixture(t, "setup-cert.bin")

	t.Run("ParseBundle", func(t *testing.T) {
		p, err := ParseSetupCertBundle(data)
		if err != nil {
			t.Fatalf("ParseSetupCertBundle: %v", err)
		}
		if p == nil || p.LeafPubKey == nil {
			t.Fatalf("ParseSetupCertBundle returned nil fields")
		}

		// 8-byte leaf serial must match the known Apple System Integration CA.
		if got := hex.EncodeToString(p.Serial); got != "4a743fd1933b6390" {
			t.Fatalf("serial = %s, want 4a743fd1933b6390", got)
		}
		if len(p.Serial) != 8 {
			t.Fatalf("serial length = %d, want 8", len(p.Serial))
		}

		// Leaf modulus is 2048-bit with the known prefix.
		n := p.LeafPubKey.N
		if n.BitLen() != 2048 {
			t.Fatalf("leaf modulus bit length = %d, want 2048", n.BitLen())
		}
		nb := n.Bytes()
		if len(nb) != 256 {
			t.Fatalf("leaf modulus byte length = %d, want 256", len(nb))
		}
		if got := hex.EncodeToString(nb[:8]); got != "be2d91777206a9cc" {
			t.Fatalf("leaf modulus prefix = %s, want be2d91777206a9cc", got)
		}

		if p.LeafPubKey.E != 65537 {
			t.Fatalf("leaf exponent = %d, want 65537", p.LeafPubKey.E)
		}

		if len(p.IntermediateDER) != 1046 || len(p.LeafDER) != 1329 {
			t.Fatalf("DER lengths = %d,%d, want 1046,1329", len(p.IntermediateDER), len(p.LeafDER))
		}

		t.Logf("serial=%s N2 prefix=%s bits=%d e=%d", hex.EncodeToString(p.Serial), hex.EncodeToString(nb[:8]), n.BitLen(), p.LeafPubKey.E)
	})

	t.Run("VerifyChain", func(t *testing.T) {
		p, err := ParseSetupCertBundle(data)
		if err != nil {
			t.Fatalf("ParseSetupCertBundle: %v", err)
		}
		if err := VerifySetupCertChain(p); err != nil {
			t.Fatalf("VerifySetupCertChain: %v", err)
		}
	})

	t.Run("TamperedCertFails", func(t *testing.T) {
		p, err := ParseSetupCertBundle(data)
		if err != nil {
			t.Fatalf("ParseSetupCertBundle: %v", err)
		}

		// Flip one byte of the leaf serial (inside the signed TBS) in a fresh
		// copy of the raw bundle, then re-parse: the bundle must still parse,
		// but the chain signature must now fail.
		tampered := append([]byte(nil), data...)
		leafOff := 6 + len(p.IntermediateDER) + 4
		serialIdx := bytes.Index(tampered[leafOff:], p.Serial)
		if serialIdx < 0 {
			t.Fatalf("leaf serial not located inside leaf DER")
		}
		flip := leafOff + serialIdx + len(p.Serial) - 1
		tampered[flip] ^= 0x01

		p2, err := ParseSetupCertBundle(tampered)
		if err != nil {
			t.Fatalf("ParseSetupCertBundle (tampered): %v", err)
		}
		if err := VerifySetupCertChain(p2); err == nil {
			t.Fatalf("VerifySetupCertChain accepted a tampered certificate")
		}
	})
}
