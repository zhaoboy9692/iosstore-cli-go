package store

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"encoding/hex"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"iosstore/adi"
)

func TestGSAPBKDF2SHA256Vector(t *testing.T) {
	got := gsaPBKDF2SHA256([]byte("abc"), []byte("salt"), 10, 32)
	const want = "b6324423cf363e208376834996619c5dd4809919d01d11694cd35157ca176305"
	if hex.EncodeToString(got) != want {
		t.Fatalf("PBKDF2 mismatch:\n got: %x\nwant: %s", got, want)
	}
}

func TestGSADeriveS2KKeyVariants(t *testing.T) {
	salt := []byte("0123456789abcdef")
	k1, err := gsaDeriveS2KKey("SecretPass!", salt, 100, "s2k")
	if err != nil || len(k1) != 32 {
		t.Fatalf("s2k failed: len=%d err=%v", len(k1), err)
	}
	k2, err := gsaDeriveS2KKey("SecretPass!", salt, 100, "s2k_fo")
	if err != nil || len(k2) != 32 {
		t.Fatalf("s2k_fo failed: len=%d err=%v", len(k2), err)
	}
	if bytes.Equal(k1, k2) {
		t.Fatalf("expected s2k and s2k_fo derived keys to differ")
	}
	if _, err := gsaDeriveS2KKey("SecretPass!", salt, 100, "unknown"); err == nil {
		t.Fatalf("expected unsupported protocol error")
	}
}

func TestGSASRPProofAndSPDDecrypt(t *testing.T) {
	N, _ := new(big.Int).SetString(gsaSRP2048NHex, 16)
	g := big.NewInt(2)
	a := big.NewInt(123456789)
	A := new(big.Int).Exp(g, a, N)
	b := big.NewInt(987654321)
	salt := []byte("0123456789abcdef")
	dk, err := gsaDeriveS2KKey("TestPass123", salt, 10, "s2k")
	if err != nil {
		t.Fatal(err)
	}

	// Simulate server B = (k*v + g^b) mod N
	nBytes := gsaPad256(N)
	gPad := gsaPad256(g)
	k := new(big.Int).SetBytes(gsaSHA256(append(append([]byte{}, nBytes...), gPad...)))
	x := new(big.Int).SetBytes(gsaSHA256(append(append([]byte{}, salt...), gsaSHA256(append([]byte(":"), dk...))...)))
	v := new(big.Int).Exp(g, x, N)
	B := new(big.Int).Mod(new(big.Int).Add(new(big.Int).Mul(k, v), new(big.Int).Exp(g, b, N)), N)

	m1, m2, sessionKey, err := gsaComputeSRPProof("user@example.com", dk, salt, a, A, B)
	if err != nil {
		t.Fatalf("gsaComputeSRPProof failed: %v", err)
	}
	if len(m1) != 32 || len(m2) != 32 || len(sessionKey) != 32 {
		t.Fatalf("unexpected proof lengths: m1=%d m2=%d K=%d", len(m1), len(m2), len(sessionKey))
	}

	// Verify server-side S = (A * v^u)^b mod N yields identical K.
	u := new(big.Int).SetBytes(gsaSHA256(append(append([]byte{}, gsaPad256(A)...), gsaPad256(B)...)))
	srvS := new(big.Int).Exp(new(big.Int).Mod(new(big.Int).Mul(A, new(big.Int).Exp(v, u, N)), N), b, N)
	srvK := gsaSHA256(srvS.Bytes())
	if !bytes.Equal(sessionKey, srvK) {
		t.Fatalf("SRP session key mismatch between client and server")
	}

	// Encrypt synthetic SPD plist and verify gsaDecryptSPD round-trip.
	plain := []byte(`<dict><key>adsid</key><string>001122-08-test</string></dict>`)
	padLen := aes.BlockSize - (len(plain) % aes.BlockSize)
	padded := append(append([]byte(nil), plain...), bytes.Repeat([]byte{byte(padLen)}, padLen)...)
	aesKey := gsaHMACSHA256(sessionKey, []byte("extra data key:"))
	iv := gsaHMACSHA256(sessionKey, []byte("extra data iv:"))[:aes.BlockSize]
	blk, _ := aes.NewCipher(aesKey)
	enc := make([]byte, len(padded))
	cipher.NewCBCEncrypter(blk, iv).CryptBlocks(enc, padded)

	gotPlain, err := gsaDecryptSPD(sessionKey, enc)
	if err != nil {
		t.Fatalf("gsaDecryptSPD failed: %v", err)
	}
	if !bytes.Equal(gotPlain, plain) {
		t.Fatalf("spd decrypt mismatch:\n got: %s\nwant: %s", gotPlain, plain)
	}
}

func TestGSASessionPhoneListSendAndVerifyMock(t *testing.T) {
	var sentPhoneID int
	var sentMode string
	var verifiedCode string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Apple-Identity-Token") == "" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if r.Header.Get("X-Apple-I-MD") == "" || r.Header.Get("X-Apple-I-MD-M") == "" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == "GET" && r.URL.Path == "/auth":
			_, _ = w.Write([]byte(`{
				"trustedPhoneNumbers": [
					{"id": 1, "numberWithDialCode": "+86 ••• •••• ••78", "obfuscatedNumber": "••• •••• ••78", "lastTwoDigits": "78", "pushMode": "sms", "nonFTEU": true},
					{"id": 2, "numberWithDialCode": "+86 ••• •••• ••73", "obfuscatedNumber": "••• •••• ••73", "lastTwoDigits": "73", "pushMode": "sms", "nonFTEU": false}
				]
			}`))
		case r.Method == "PUT" && r.URL.Path == "/auth/verify/phone":
			var req struct {
				PhoneNumber struct {
					ID int `json:"id"`
				} `json:"phoneNumber"`
				Mode string `json:"mode"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			sentPhoneID = req.PhoneNumber.ID
			sentMode = req.Mode
			if sentPhoneID == 999 {
				w.WriteHeader(http.StatusPreconditionFailed)
				_, _ = w.Write([]byte(`{"serviceErrors":[{"code":"-21669","message":"invalid phone id"}]}`))
				return
			}
			_, _ = w.Write([]byte(`{
				"trustedPhoneNumber": {"id": 2, "numberWithDialCode": "+86 ••• •••• ••73", "obfuscatedNumber": "••• •••• ••73", "lastTwoDigits": "73", "pushMode": "sms"}
			}`))
		case r.Method == "POST" && r.URL.Path == "/auth/verify/phone/securitycode":
			var req struct {
				SecurityCode struct {
					Code string `json:"code"`
				} `json:"securityCode"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			verifiedCode = req.SecurityCode.Code
			if verifiedCode != "123456" {
				w.WriteHeader(http.StatusBadRequest)
				_, _ = w.Write([]byte(`{"serviceErrors":[{"code":"-21669","message":"验证码不正确"}]}`))
				return
			}
			_, _ = w.Write([]byte(`{"successful": true}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	var n1 [60]byte
	var n2 [32]byte
	var n3 [272]byte
	prov, err := adi.NewPureADIHeadersProviderFromN123(n1, n2, n3)
	if err != nil {
		t.Fatalf("NewPureADIHeadersProviderFromN123: %v", err)
	}

	sess := &GSASession{
		Email:      "user@example.com",
		DeviceUUID: "11111111-2222-3333-4444-555555555555",
		LUHex:      strings.Repeat("A", 64),
		RInfo:      50660608,
		ADSID:      "001122-08-mock",
		IDMSToken:  "mock-idms-token",
		provider:   prov,
		client:     srv.Client(),
		clientInfo: gsaDefaultClientInfo,
		userAgent:  gsaDefaultUserAgent,
		baseURL:    srv.URL,
	}

	phones, err := sess.FetchTrustedPhones(context.Background())
	if err != nil {
		t.Fatalf("FetchTrustedPhones: %v", err)
	}
	if len(phones) != 2 || phones[0].ID != 1 || phones[1].LastTwoDigits != "73" {
		t.Fatalf("unexpected phones: %+v", phones)
	}

	sent, err := sess.SendSMSCode(context.Background(), 2, "sms")
	if err != nil {
		t.Fatalf("SendSMSCode: %v", err)
	}
	if sentPhoneID != 2 || sentMode != "sms" || sent.LastTwoDigits != "73" {
		t.Fatalf("unexpected SendSMSCode result: id=%d mode=%s sent=%+v", sentPhoneID, sentMode, sent)
	}

	if _, err := sess.SendSMSCode(context.Background(), 999, "sms"); err == nil || !strings.Contains(err.Error(), "-21669") {
		t.Fatalf("expected -21669 error for invalid phone id, got %v", err)
	}

	if err := sess.VerifySMSCode(context.Background(), 2, "123456", "sms"); err != nil {
		t.Fatalf("VerifySMSCode valid code failed: %v", err)
	}
	if verifiedCode != "123456" {
		t.Fatalf("expected verified code 123456, got %q", verifiedCode)
	}
	if err := sess.VerifySMSCode(context.Background(), 2, "000000", "sms"); err == nil {
		t.Fatalf("expected error for wrong code")
	}
}
