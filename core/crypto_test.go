package core

import (
	"bufio"
	"bytes"
	"os"
	"strings"
	"testing"
)

func readRecords(t *testing.T, rel string) []map[string]string {
	t.Helper()
	f, err := os.Open(testDataPath(rel))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var records []map[string]string
	cur := make(map[string]string)
	flush := func() {
		if len(cur) > 0 {
			records = append(records, cur)
			cur = make(map[string]string)
		}
	}
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for sc.Scan() {
		line := strings.TrimSuffix(sc.Text(), "\r")
		if line == "" {
			flush()
			continue
		}
		if strings.HasPrefix(line, "#") || strings.HasPrefix(line, "[") {
			continue
		}
		if k, v, ok := strings.Cut(line, " = "); ok {
			cur[k] = v
		} else if k, v, ok := strings.Cut(line, ": "); ok {
			cur[k] = v
		} else if strings.HasSuffix(line, "=") || strings.HasSuffix(line, ":") {
			k := strings.TrimSpace(line[:len(line)-1])
			cur[k] = ""
		}
	}
	flush()
	return records
}

func TestCryptoHashesAndMACs(t *testing.T) {
	if SHA256Hex(nil) != "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" {
		t.Fatal("sha256 empty")
	}
	if SHA256Hex([]byte("abc")) != "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad" {
		t.Fatal("sha256 abc")
	}
	s1 := SHA1Sum([]byte("abc"))
	if HexLower(s1[:]) != "a9993e364706816aba3e25717850c26c9cd0d89d" {
		t.Fatal("sha1 abc")
	}
	m5 := MD5Sum([]byte("abc"))
	if HexLower(m5[:]) != "900150983cd24fb0d6963f7d28e17f72" {
		t.Fatal("md5 abc")
	}
	mac := HMACSHA256([]byte("Jefe"), []byte("what do ya want for nothing?"))
	if HexLower(mac[:]) != "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843" {
		t.Fatal("hmac sha256")
	}
	mac1 := HMACSHA1([]byte("Jefe"), []byte("what do ya want for nothing?"))
	if HexLower(mac1[:]) != "effcdf6ae5eb2fa2d27416d5f184df9c259a7c79" {
		t.Fatal("hmac sha1")
	}
	okm, err := HKDFSHA256(bytes.Repeat([]byte{0x0b}, 22), hxMust(t, "000102030405060708090a0b0c"), hxMust(t, "f0f1f2f3f4f5f6f7f8f9"), 42)
	if err != nil || HexLower(okm) != "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865" {
		t.Fatalf("hkdf mismatch: %x, %v", okm, err)
	}
	if !ConstantTimeEqual([]byte("abc"), []byte("abc")) || ConstantTimeEqual([]byte("abc"), []byte("abd")) {
		t.Fatal("ConstantTimeEqual mismatch")
	}
}

func TestCryptoAESModesAndGCMVectors(t *testing.T) {
	key := hxMust(t, "2b7e151628aed2a6abf7158809cf4f3c")
	iv := hxMust(t, "000102030405060708090a0b0c0d0e0f")
	plain := hxMust(t, "6bc1bee22e409f96e93d7e117393172a ae2d8a571e03ac9c9eb76fac45af8e51")
	buf := bytes.Clone(plain)
	if err := AESCBCEncrypt(key, iv, buf); err != nil {
		t.Fatal(err)
	}
	if err := AESCBCDecrypt(key, iv, buf); err != nil || !bytes.Equal(buf, plain) {
		t.Fatal("CBC roundtrip failed")
	}
	buf = bytes.Clone(plain)
	if err := AESECBEncrypt(key, buf); err != nil {
		t.Fatal(err)
	}
	if err := AESECBDecrypt(key, buf); err != nil || !bytes.Equal(buf, plain) {
		t.Fatal("ECB roundtrip failed")
	}
	buf = bytes.Clone(plain)
	if err := AESCTRApply(key, iv, buf, 0); err != nil {
		t.Fatal(err)
	}
	// 随机偏移 7 字节验证
	part := bytes.Clone(buf[7:])
	if err := AESCTRApply(key, iv, part, 7); err != nil || !bytes.Equal(part, plain[7:]) {
		t.Fatal("CTR offset failed")
	}

	// BoringSSL AES-128/256-GCM 向量对拍
	for _, rel := range []string{"core/crypto_aes_128_gcm_boringssl.txt", "core/crypto_aes_256_gcm_boringssl.txt"} {
		recs := readRecords(t, rel)
		count := 0
		for _, r := range recs {
			kHex, ok := r["KEY"]
			if !ok {
				continue
			}
			k := hxMust(t, kHex)
			nonce := hxMust(t, r["NONCE"])
			in := hxMust(t, r["IN"])
			ad := hxMust(t, r["AD"])
			ct := hxMust(t, r["CT"])
			tag := hxMust(t, r["TAG"])
			if len(tag) != 16 {
				continue
			}
			want := append(bytes.Clone(ct), tag...)
			if r["FAIL"] != "" {
				continue
			}
			got, err := AESGCMEncrypt(k, nonce, in, ad)
			if err != nil || !bytes.Equal(got, want) {
				t.Fatalf("%s encrypt mismatch at %d: err=%v", rel, count, err)
			}
			pt, err := AESGCMDecrypt(k, nonce, want, ad)
			if err != nil || !bytes.Equal(pt, in) {
				t.Fatalf("%s decrypt mismatch at %d: err=%v", rel, count, err)
			}
			count++
		}
		if count == 0 {
			t.Fatalf("no GCM vectors executed from %s", rel)
		}
	}
}

func TestCryptoP256PEMAndHPKE(t *testing.T) {
	privHexBytes, err := os.ReadFile(testDataPath("core/crypto_p256_scalar.hex"))
	if err != nil {
		t.Fatal(err)
	}
	pubHexBytes, err := os.ReadFile(testDataPath("core/crypto_p256_public.hex"))
	if err != nil {
		t.Fatal(err)
	}
	priv := hxMust(t, strings.TrimSpace(string(privHexBytes)))
	wantPub := hxMust(t, strings.TrimSpace(string(pubHexBytes)))
	gotPub, err := P256PublicKey(priv)
	if err != nil || !bytes.Equal(gotPub, wantPub) {
		t.Fatalf("P256PublicKey mismatch: %v", err)
	}
	for _, pemFile := range []struct {
		file  string
		label string
	}{
		{"core/crypto_p256_pkcs8.pem", "PRIVATE KEY"},
		{"core/crypto_p256_sec1.pem", "EC PRIVATE KEY"},
	} {
		raw, err := os.ReadFile(testDataPath(pemFile.file))
		if err != nil {
			t.Fatal(err)
		}
		der, err := PEMDecode(string(raw), pemFile.label)
		if err != nil {
			t.Fatal(err)
		}
		sc, err := P256PrivateScalarFromDER(der)
		if err != nil || !bytes.Equal(sc, priv) {
			t.Fatalf("%s scalar mismatch: %v", pemFile.file, err)
		}
	}
	p384, _ := os.ReadFile(testDataPath("core/crypto_p384_pkcs8.pem"))
	if der, err := PEMDecode(string(p384), "PRIVATE KEY"); err == nil {
		if _, err := P256PrivateScalarFromDER(der); err == nil {
			t.Fatal("expected P-384 rejection")
		}
	}

	// HPKE RFC 9180 + Rust 向量对拍
	for _, rel := range []string{"core/crypto_hpke_rfc9180.txt", "core/crypto_hpke_p256_aes256gcm_rust.txt"} {
		recs := readRecords(t, rel)
		count := 0
		for _, r := range recs {
			skRHex, ok := r["skRm"]
			if !ok {
				skRHex, ok = r["sk"]
			}
			if !ok {
				continue
			}
			skR := hxMust(t, skRHex)
			enc := hxMust(t, r["enc"])
			info := hxMust(t, r["info"])
			var aeadID uint16 = HPKEAEADAES256GCM
			if r["aead_id"] == "1" {
				aeadID = HPKEAEADAES128GCM
			}
			ctx, err := HPKEP256SetupReceiver(aeadID, skR, enc, info)
			if err != nil {
				t.Fatalf("%s setup failed at %d: %v", rel, count, err)
			}
			if _, hasCT0 := r["ct0"]; hasCT0 {
				for seq, suffix := range []string{"0", "1"} {
					ctHex, ok := r["ct"+suffix]
					if !ok {
						continue
					}
					got, err := ctx.Open(uint64(seq), hxMust(t, r["aad"+suffix]), hxMust(t, ctHex))
					if err != nil || !bytes.Equal(got, hxMust(t, r["pt"+suffix])) {
						ctx.Wipe()
						t.Fatalf("%s seq=%d open mismatch at %d: err=%v", rel, seq, count, err)
					}
					count++
				}
			} else {
				got, err := ctx.Open(0, hxMust(t, r["aad"]), hxMust(t, r["ct"]))
				if err != nil || !bytes.Equal(got, hxMust(t, r["pt"])) {
					ctx.Wipe()
					t.Fatalf("%s open mismatch at %d: err=%v", rel, count, err)
				}
				count++
			}
			ctx.Wipe()
		}
		if count == 0 {
			t.Fatalf("no HPKE vectors executed from %s", rel)
		}
	}

	// NIST CAVS P-256 ECDH 对拍
	cavs := readRecords(t, "core/crypto_ecdh_p256_cavs.txt")
	cavsCount := 0
	for _, r := range cavs {
		dHex, ok := r["dIUT"]
		if !ok {
			continue
		}
		qx := hxMust(t, r["QCAVSx"])
		qy := hxMust(t, r["QCAVSy"])
		pub := make([]byte, 65)
		pub[0] = 0x04
		copy(pub[1:33], qx)
		copy(pub[33:65], qy)
		want := hxMust(t, r["ZIUT"])
		got, err := P256ECDH(hxMust(t, dHex), pub)
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("CAVS ECDH mismatch at %d: err=%v", cavsCount, err)
		}
		cavsCount++
	}
	if cavsCount == 0 {
		t.Fatal("no CAVS ECDH vectors executed")
	}
}
