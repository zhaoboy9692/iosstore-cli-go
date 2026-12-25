package core

import (
	"bytes"
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/elliptic"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/md5"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/binary"
	"encoding/pem"
	"math/big"
	"strings"
)

// --- 哈希 ---

func SHA256Sum(data []byte) [32]byte { return sha256.Sum256(data) }
func SHA1Sum(data []byte) [20]byte   { return sha1.Sum(data) }
func MD5Sum(data []byte) [16]byte    { return md5.Sum(data) }

func SHA256Hex(data []byte) string {
	s := sha256.Sum256(data)
	return HexLower(s[:])
}

// --- MAC / KDF ---

func HMACSHA256(key, data []byte) [32]byte {
	m := hmac.New(sha256.New, key)
	m.Write(data)
	var out [32]byte
	copy(out[:], m.Sum(nil))
	return out
}

func HMACSHA1(key, data []byte) [20]byte {
	m := hmac.New(sha1.New, key)
	m.Write(data)
	var out [20]byte
	copy(out[:], m.Sum(nil))
	return out
}

func HKDFSHA256Extract(salt, ikm []byte) ([]byte, error) {
	prk, err := hkdf.Extract(sha256.New, ikm, salt)
	if err != nil {
		return nil, NewError(err.Error())
	}
	return prk, nil
}

func HKDFSHA256Expand(prk, info []byte, length int) ([]byte, error) {
	if length == 0 {
		return []byte{}, nil
	}
	if length < 0 || length > 255*32 {
		return nil, NewError("HKDF output length exceeds maximum")
	}
	out, err := hkdf.Expand(sha256.New, prk, string(info), length)
	if err != nil {
		return nil, NewError(err.Error())
	}
	return out, nil
}

func HKDFSHA256(ikm, salt, info []byte, length int) ([]byte, error) {
	if length == 0 {
		return []byte{}, nil
	}
	if length < 0 || length > 255*32 {
		return nil, NewError("HKDF output length exceeds maximum")
	}
	out, err := hkdf.Key(sha256.New, ikm, salt, string(info), length)
	if err != nil {
		return nil, NewError(err.Error())
	}
	return out, nil
}

// ConstantTimeEqual 常量时间比较两个字节切片。
func ConstantTimeEqual(a, b []byte) bool {
	return subtle.ConstantTimeCompare(a, b) == 1
}

// --- AES ---

func NewAESCipher(key []byte) (cipher.Block, error) {
	if len(key) != 16 && len(key) != 24 && len(key) != 32 {
		return nil, Errorf("invalid AES key length: %d", len(key))
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, NewError(err.Error())
	}
	return block, nil
}

// AESCTRApply 执行 128 位大端计数器的 CTR 加解密（原地修改 data，支持任意字节偏移 offset）。
func AESCTRApply(key, iv16, data []byte, offset uint64) error {
	if len(iv16) != 16 {
		return Errorf("invalid AES-CTR IV length: %d", len(iv16))
	}
	block, err := NewAESCipher(key)
	if err != nil {
		return err
	}
	counter := new(big.Int).SetBytes(iv16)
	blockOffset := offset / 16
	byteOffset := int(offset % 16)
	if blockOffset > 0 {
		counter.Add(counter, new(big.Int).SetUint64(blockOffset))
	}
	var ctrBuf [16]byte
	var ks [16]byte
	mod := new(big.Int).Lsh(big.NewInt(1), 128)
	fillCtr := func() {
		counter.Mod(counter, mod)
		clear(ctrBuf[:])
		counter.FillBytes(ctrBuf[:])
	}
	one := big.NewInt(1)
	i := 0
	for i < len(data) {
		fillCtr()
		block.Encrypt(ks[:], ctrBuf[:])
		start := 0
		if i == 0 && byteOffset > 0 {
			start = byteOffset
		}
		for j := start; j < 16 && i < len(data); j++ {
			data[i] ^= ks[j]
			i++
		}
		counter.Add(counter, one)
	}
	return nil
}

func AESCBCDecrypt(key, iv16, data []byte) error {
	if len(iv16) != 16 {
		return Errorf("invalid AES-CBC IV length: %d", len(iv16))
	}
	if len(data)%16 != 0 {
		return NewError("AES-CBC data length must be a multiple of 16")
	}
	block, err := NewAESCipher(key)
	if err != nil {
		return err
	}
	if len(data) == 0 {
		return nil
	}
	mode := cipher.NewCBCDecrypter(block, iv16)
	mode.CryptBlocks(data, data)
	return nil
}

func AESCBCEncrypt(key, iv16, data []byte) error {
	if len(iv16) != 16 {
		return Errorf("invalid AES-CBC IV length: %d", len(iv16))
	}
	if len(data)%16 != 0 {
		return NewError("AES-CBC data length must be a multiple of 16")
	}
	block, err := NewAESCipher(key)
	if err != nil {
		return err
	}
	if len(data) == 0 {
		return nil
	}
	mode := cipher.NewCBCEncrypter(block, iv16)
	mode.CryptBlocks(data, data)
	return nil
}

func AESECBDecrypt(key, data []byte) error {
	if len(data)%16 != 0 {
		return NewError("AES-ECB data length must be a multiple of 16")
	}
	block, err := NewAESCipher(key)
	if err != nil {
		return err
	}
	for i := 0; i < len(data); i += 16 {
		block.Decrypt(data[i:i+16], data[i:i+16])
	}
	return nil
}

func AESECBEncrypt(key, data []byte) error {
	if len(data)%16 != 0 {
		return NewError("AES-ECB data length must be a multiple of 16")
	}
	block, err := NewAESCipher(key)
	if err != nil {
		return err
	}
	for i := 0; i < len(data); i += 16 {
		block.Encrypt(data[i:i+16], data[i:i+16])
	}
	return nil
}

// AESGCMEncrypt 返回 ciphertext || tag（16 字节 tag），支持任意非空 nonce 长度。
func AESGCMEncrypt(key, nonce, plaintext, aad []byte) ([]byte, error) {
	block, err := NewAESCipher(key)
	if err != nil {
		return nil, err
	}
	if len(nonce) == 0 {
		return nil, NewError("AES-GCM nonce must not be empty")
	}
	var aead cipher.AEAD
	if len(nonce) == 12 {
		aead, err = cipher.NewGCM(block)
	} else {
		aead, err = cipher.NewGCMWithNonceSize(block, len(nonce))
	}
	if err != nil {
		return nil, NewError(err.Error())
	}
	return aead.Seal(nil, nonce, plaintext, aad), nil
}

// AESGCMDecrypt 输入 ciphertext || tag（16 字节 tag），tag 校验失败返回错误。
func AESGCMDecrypt(key, nonce, ciphertextAndTag, aad []byte) ([]byte, error) {
	block, err := NewAESCipher(key)
	if err != nil {
		return nil, err
	}
	if len(nonce) == 0 {
		return nil, NewError("AES-GCM nonce must not be empty")
	}
	if len(ciphertextAndTag) < 16 {
		return nil, NewError("AES-GCM ciphertext too short for authentication tag")
	}
	var aead cipher.AEAD
	if len(nonce) == 12 {
		aead, err = cipher.NewGCM(block)
	} else {
		aead, err = cipher.NewGCMWithNonceSize(block, len(nonce))
	}
	if err != nil {
		return nil, NewError(err.Error())
	}
	pt, err := aead.Open(nil, nonce, ciphertextAndTag, aad)
	if err != nil {
		return nil, NewError("AES-GCM authentication failed")
	}
	if pt == nil {
		return []byte{}, nil
	}
	return pt, nil
}

// --- 随机数 ---

func RandomBytes(size int) ([]byte, error) {
	out := make([]byte, size)
	if size == 0 {
		return out, nil
	}
	if _, err := rand.Read(out); err != nil {
		return nil, NewError("failed to generate random bytes: " + err.Error())
	}
	return out, nil
}

// --- P-256 / PEM / HPKE (RFC 9180) ---

func decodeP256Point(sec1 []byte) ([]byte, error) {
	if len(sec1) == 65 && sec1[0] == 0x04 {
		if _, err := ecdh.P256().NewPublicKey(sec1); err != nil {
			return nil, NewError("invalid P-256 public point: " + err.Error())
		}
		return append([]byte(nil), sec1...), nil
	}
	if len(sec1) == 33 && (sec1[0] == 0x02 || sec1[0] == 0x03) {
		x, y := elliptic.UnmarshalCompressed(elliptic.P256(), sec1)
		if x == nil || y == nil {
			return nil, NewError("invalid compressed P-256 public point")
		}
		out := make([]byte, 65)
		out[0] = 0x04
		x.FillBytes(out[1:33])
		y.FillBytes(out[33:65])
		return out, nil
	}
	return nil, NewError("invalid P-256 SEC1 public point encoding")
}

func P256ECDH(privateScalar, publicPoint []byte) ([]byte, error) {
	if len(privateScalar) != 32 {
		return nil, NewError("invalid P-256 private scalar length")
	}
	priv, err := ecdh.P256().NewPrivateKey(privateScalar)
	if err != nil {
		return nil, NewError("invalid P-256 private scalar: " + err.Error())
	}
	uncompressed, err := decodeP256Point(publicPoint)
	if err != nil {
		return nil, err
	}
	pub, err := ecdh.P256().NewPublicKey(uncompressed)
	if err != nil {
		return nil, NewError("invalid P-256 public key: " + err.Error())
	}
	shared, err := priv.ECDH(pub)
	if err != nil {
		return nil, NewError("P-256 ECDH failed: " + err.Error())
	}
	return shared, nil
}

func P256PublicKey(privateScalar []byte) ([]byte, error) {
	if len(privateScalar) != 32 {
		return nil, NewError("invalid P-256 private scalar length")
	}
	priv, err := ecdh.P256().NewPrivateKey(privateScalar)
	if err != nil {
		return nil, NewError("invalid P-256 private scalar: " + err.Error())
	}
	return priv.PublicKey().Bytes(), nil
}

func P256PrivateScalarFromDER(der []byte) ([]byte, error) {
	if key, err := x509.ParsePKCS8PrivateKey(der); err == nil {
		ecKey, ok := key.(interface{ ECDH() (*ecdh.PrivateKey, error) })
		if !ok {
			return nil, NewError("PKCS#8 key is not a P-256 EC private key")
		}
		priv, err := ecKey.ECDH()
		if err != nil {
			return nil, NewError("failed to extract P-256 key: " + err.Error())
		}
		if priv.Curve() != ecdh.P256() {
			return nil, NewError("EC private key curve is not P-256")
		}
		return priv.Bytes(), nil
	}
	ecKey, err := x509.ParseECPrivateKey(der)
	if err != nil {
		return nil, NewError("failed to parse P-256 private key DER: " + err.Error())
	}
	priv, err := ecKey.ECDH()
	if err != nil {
		return nil, NewError("failed to extract P-256 key: " + err.Error())
	}
	if priv.Curve() != ecdh.P256() {
		return nil, NewError("EC private key curve is not P-256")
	}
	return priv.Bytes(), nil
}

func PEMDecode(pemText, label string) ([]byte, error) {
	rest := []byte(pemText)
	for {
		block, next := pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type == label {
			return block.Bytes, nil
		}
		rest = next
	}
	return nil, Errorf("PEM block %q not found", label)
}

// --- HPKE (RFC 9180) Base Mode Receiver: DHKEM(P-256, HKDF-SHA256) / HKDF-SHA256 ---

const (
	HPKEAEADAES128GCM uint16 = 0x0001
	HPKEAEADAES256GCM uint16 = 0x0002
	hpkeKEMIDP256     uint16 = 0x0010
	hpkeKDFIDSHA256   uint16 = 0x0001
)

func hpkeLabeledExtract(suiteID, salt []byte, label string, ikm []byte) ([]byte, error) {
	var labeled bytes.Buffer
	labeled.WriteString("HPKE-v1")
	labeled.Write(suiteID)
	labeled.WriteString(label)
	labeled.Write(ikm)
	return HKDFSHA256Extract(salt, labeled.Bytes())
}

func hpkeLabeledExpand(suiteID, prk []byte, label string, info []byte, length int) ([]byte, error) {
	var labeled bytes.Buffer
	var lenBE [2]byte
	binary.BigEndian.PutUint16(lenBE[:], uint16(length))
	labeled.Write(lenBE[:])
	labeled.WriteString("HPKE-v1")
	labeled.Write(suiteID)
	labeled.WriteString(label)
	labeled.Write(info)
	return HKDFSHA256Expand(prk, labeled.Bytes(), length)
}

type HPKEReceiverContext struct {
	AEADID       uint16
	SharedSecret *SecretBytes
	Key          *SecretBytes
	BaseNonce    *SecretBytes
}

func HPKEP256SetupReceiver(aeadID uint16, recipientPrivScalar, enc, info []byte) (*HPKEReceiverContext, error) {
	var nk int
	switch aeadID {
	case HPKEAEADAES128GCM:
		nk = 16
	case HPKEAEADAES256GCM:
		nk = 32
	default:
		return nil, Errorf("unsupported HPKE AEAD ID: 0x%04x", aeadID)
	}
	if len(enc) != 65 || enc[0] != 0x04 {
		return nil, NewError("HPKE encapsulated key must be 65-byte uncompressed P-256 point")
	}
	dh, err := P256ECDH(recipientPrivScalar, enc)
	if err != nil {
		return nil, err
	}
	pkR, err := P256PublicKey(recipientPrivScalar)
	if err != nil {
		return nil, err
	}
	kemContext := make([]byte, 0, len(enc)+len(pkR))
	kemContext = append(kemContext, enc...)
	kemContext = append(kemContext, pkR...)

	kemSuiteID := []byte{'K', 'E', 'M', byte(hpkeKEMIDP256 >> 8), byte(hpkeKEMIDP256)}
	eaePRK, err := hpkeLabeledExtract(kemSuiteID, nil, "eae_prk", dh)
	if err != nil {
		return nil, err
	}
	sharedSecret, err := hpkeLabeledExpand(kemSuiteID, eaePRK, "shared_secret", kemContext, 32)
	if err != nil {
		return nil, err
	}

	var hpkeSuiteID [10]byte
	copy(hpkeSuiteID[0:4], "HPKE")
	binary.BigEndian.PutUint16(hpkeSuiteID[4:6], hpkeKEMIDP256)
	binary.BigEndian.PutUint16(hpkeSuiteID[6:8], hpkeKDFIDSHA256)
	binary.BigEndian.PutUint16(hpkeSuiteID[8:10], aeadID)

	pskIDHash, err := hpkeLabeledExtract(hpkeSuiteID[:], nil, "psk_id_hash", nil)
	if err != nil {
		return nil, err
	}
	infoHash, err := hpkeLabeledExtract(hpkeSuiteID[:], nil, "info_hash", info)
	if err != nil {
		return nil, err
	}
	keyScheduleCtx := make([]byte, 0, 1+len(pskIDHash)+len(infoHash))
	keyScheduleCtx = append(keyScheduleCtx, 0x00) // base mode
	keyScheduleCtx = append(keyScheduleCtx, pskIDHash...)
	keyScheduleCtx = append(keyScheduleCtx, infoHash...)

	secret, err := hpkeLabeledExtract(hpkeSuiteID[:], sharedSecret, "secret", nil)
	if err != nil {
		return nil, err
	}
	key, err := hpkeLabeledExpand(hpkeSuiteID[:], secret, "key", keyScheduleCtx, nk)
	if err != nil {
		return nil, err
	}
	baseNonce, err := hpkeLabeledExpand(hpkeSuiteID[:], secret, "base_nonce", keyScheduleCtx, 12)
	if err != nil {
		return nil, err
	}

	return &HPKEReceiverContext{
		AEADID:       aeadID,
		SharedSecret: NewSecretBytes(sharedSecret),
		Key:          NewSecretBytes(key),
		BaseNonce:    NewSecretBytes(baseNonce),
	}, nil
}

func (c *HPKEReceiverContext) Open(seq uint64, aad, ciphertext []byte) ([]byte, error) {
	if c == nil || c.Key == nil || c.BaseNonce == nil {
		return nil, NewError("HPKE context is closed")
	}
	var nonce [12]byte
	copy(nonce[:], c.BaseNonce.Bytes())
	var seqBE [8]byte
	binary.BigEndian.PutUint64(seqBE[:], seq)
	for i := range 8 {
		nonce[4+i] ^= seqBE[i]
	}
	return AESGCMDecrypt(c.Key.Bytes(), nonce[:], ciphertext, aad)
}

func (c *HPKEReceiverContext) Wipe() {
	if c == nil {
		return
	}
	c.SharedSecret.Wipe()
	c.Key.Wipe()
	c.BaseNonce.Wipe()
}

func HPKEP256AES256GCMOpen(recipientPrivScalar, enc, info, aad, ciphertext []byte) ([]byte, error) {
	ctx, err := HPKEP256SetupReceiver(HPKEAEADAES256GCM, recipientPrivScalar, enc, info)
	if err != nil {
		return nil, err
	}
	defer ctx.Wipe()
	return ctx.Open(0, aad, ciphertext)
}

// --- RSA PKCS#1 v1.5 验签 ---

func RSAPKCS1Verify(modulus, exponent []byte, hashName string, message, signature []byte) bool {
	if len(modulus) == 0 || len(exponent) == 0 {
		return false
	}
	n := new(big.Int).SetBytes(modulus)
	e := new(big.Int).SetBytes(exponent)
	if n.Sign() <= 0 || !e.IsInt64() || e.Int64() <= 1 || e.Int64() > (1<<31-1) {
		return false
	}
	pub := &rsa.PublicKey{N: n, E: int(e.Int64())}
	switch strings.ToLower(hashName) {
	case "sha1":
		h := sha1.Sum(message)
		return rsa.VerifyPKCS1v15(pub, crypto.SHA1, h[:], signature) == nil
	case "sha256":
		h := sha256.Sum256(message)
		return rsa.VerifyPKCS1v15(pub, crypto.SHA256, h[:], signature) == nil
	default:
		return false
	}
}
