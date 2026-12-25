// Pure-Go, zero-CGO CoreADI Synchronize (Store AMD "SM" action) support.
//
// The algorithm and typed parameter tables (sync_params_pure.go) are ported
// from the Apache-2.0 licensed Appleseum project (applekit/internal/adi and
// applekit/internal/cryptoutil). Synchronize answers a 32-byte server Sync
// message (sim) with a machine identifier (the 60-byte N1 value) and a
// 117-byte client Sync message (srm). It does not modify the provisioned
// record; the caller decides whether a "syncState: RP" response should erase
// the local record.
package adi

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha1"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"math/bits"
)

const (
	syncAMDKeyDataLen     = 272
	syncAMDStreamDataLen  = 32
	syncServerMessageLen  = 32
	syncServerMessageKind = 4
	syncAMDHeader         = 4
	syncAMDClientDataLen  = 117
	syncPaddingLen        = 13
)

// syncDigestParams holds the initial state and round constants for the AMD
// custom 32-byte digest.
type syncDigestParams struct {
	Initial [8]uint32
	Rounds  [64]uint32
}

// syncCBCParams holds a 16-byte AES-128-CBC key and IV pair.
type syncCBCParams struct {
	Key [16]byte
	IV  [16]byte
}

// syncAMDKeyParams holds the CBC wrapper and byte-map tables used to derive
// the AES-128 key from N3[272].
type syncAMDKeyParams struct {
	Cipher    syncCBCParams
	Positions [4][8]byte
	Masks     [4][8]byte
	Mappings  [4][8]byte
	Whitening [16]byte
}

// syncInitErr and syncInit are retained as no-ops for callers that previously
// triggered lazy decoding; all parameter tables in sync_params_pure.go are now
// statically initialized at compile time.
var syncInitErr error

func syncInit() {}

func syncNewCBC(key [16]byte) (cipher.Block, error) {
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, fmt.Errorf("sync: aes cipher: %w", err)
	}
	return block, nil
}

// syncApplyByteMap applies a linear XOR byte map given by the images of bits 0..7.
func syncApplyByteMap(value byte, basis [8]byte) byte {
	var result byte
	for bit, image := range basis {
		if value&(1<<uint(bit)) != 0 {
			result ^= image
		}
	}
	return result
}

// syncReverseAES128Key recovers the original AES-128 key from a round key.
func syncReverseAES128Key(key [16]byte, round int) [16]byte {
	if round < 0 || round > 10 {
		panic("sync: invalid AES-128 round")
	}
	for ; round > 0; round-- {
		for i := 15; i >= 4; i-- {
			key[i] ^= key[i-4]
		}
		last := [4]byte{key[13], key[14], key[15], key[12]}
		for i, value := range last {
			key[i] ^= syncAESSbox[value]
		}
		key[0] ^= syncAESRounds[round-1]
	}
	return key
}

// syncAMDKeyFromN3 derives the 16-byte AES key from the provisioned N3[272]
// key data. It does not modify the caller's slice.
func syncAMDKeyFromN3(n3 []byte) ([16]byte, error) {
	var encrypted [syncAMDKeyDataLen]byte
	copy(encrypted[:], n3)
	block, err := syncNewCBC(syncAMDKeyFormat.Cipher.Key)
	if err != nil {
		return [16]byte{}, err
	}
	cipher.NewCBCDecrypter(block, syncAMDKeyFormat.Cipher.IV[:]).CryptBlocks(encrypted[:], encrypted[:])
	defer clear(encrypted[:])

	var masked [16]byte
	subtle.XORBytes(masked[:], encrypted[:16], encrypted[176:192])
	table := encrypted[208:]

	var columns [4][8]byte
	for word := range columns {
		for bit, position := range syncAMDKeyFormat.Positions[word] {
			columns[word][bit] = bits.RotateLeft8(table[position]^syncAMDKeyFormat.Masks[word][bit], bit)
		}
	}
	var key [16]byte
	for i := range key {
		word := 3 - i%4
		decoded := syncApplyByteMap(masked[i]^syncAMDKeyFormat.Whitening[i], columns[word])
		key[i] = syncApplyByteMap(decoded, syncAMDKeyFormat.Mappings[word])
	}
	return key, nil
}

// syncAMDDigest implements the AMD variant of the custom 32-byte digest
// (SHA-256 style padding with a custom schedule, rounds and feed-forward).
func syncAMDDigest(input []byte) [32]byte {
	p := &syncAMDFormat
	bitLength := uint64(len(input)) * 8
	state := p.Initial
	for len(input) >= 64 {
		syncCompressAMD(p, &state, (*[64]byte)(input))
		input = input[64:]
	}
	var tail [128]byte
	tail[copy(tail[:], input)] = 0x80
	size := 64
	if len(input) >= 56 {
		size = 128
	}
	binary.BigEndian.PutUint64(tail[size-8:size], bitLength)
	for i := 0; i < size; i += 64 {
		syncCompressAMD(p, &state, (*[64]byte)(tail[i:]))
	}
	var digest [32]byte
	for i, word := range state {
		binary.BigEndian.PutUint32(digest[4*i:], word)
	}
	return digest
}

func syncCompressAMD(p *syncDigestParams, state *[8]uint32, block *[64]byte) {
	var schedule [64]uint32
	for i := range schedule {
		if i < 16 {
			schedule[i] = binary.BigEndian.Uint32(block[4*i:])
			continue
		}
		x, y := schedule[i-2], schedule[i-15]
		sigma0 := bits.RotateLeft32(y, -7) + bits.RotateLeft32(y, -18) - (y >> 3)
		sigma1 := bits.RotateLeft32(x, -17) - bits.RotateLeft32(x, -19) - (x >> 10)
		schedule[i] = (sigma0 ^ sigma1) + schedule[i-7] - schedule[i-16]
	}

	a, b, c, d := state[0], state[1], state[2], state[3]
	e, f, g, h := state[4], state[5], state[6], state[7]
	for i, word := range schedule {
		sigmaE := (bits.RotateLeft32(e, -6) ^ bits.RotateLeft32(e, -11)) + bits.RotateLeft32(e, -25)
		mixEfg := e + (e ^ f) + 2*g
		temporary := sigmaE + h + mixEfg + p.Rounds[i] + word
		sigmaA := bits.RotateLeft32(a, -2) - bits.RotateLeft32(a, -13) - bits.RotateLeft32(a, -22)
		mixAbc := 2 * (b - (a &^ c))
		a, b, c, d, e, f, g, h = sigmaA+mixAbc+temporary, a, b, c, d+temporary, e, f, g
	}
	*state = [8]uint32{
		a - state[0], b - state[1], c - state[2], d + state[3],
		e - state[4], f + state[5], g ^ state[6], h ^ state[7],
	}
}

// syncAMDStreamFromN2 derives the 16-byte counter stream and 64-byte prefix
// from the provisioned N2[32] stream data.
func syncAMDStreamFromN2(n2 []byte) (stream [16]byte, prefix [64]byte, err error) {
	var data [32]byte
	copy(data[:], n2)
	block, err := syncNewCBC(syncStreamStoreCipher.Key)
	if err != nil {
		return stream, prefix, err
	}
	cipher.NewCBCDecrypter(block, syncStreamStoreCipher.IV[:]).CryptBlocks(data[:], data[:])
	for i := range stream {
		stream[i] = data[2*i+1]
	}
	first := syncAMDDigest(data[:])
	var mixed [64]byte
	for i := range first {
		mixed[i] = first[(5*i+7)%32] ^ (first[(5*i*i+9)%32] + 42)
	}
	copy(mixed[32:], mixed[:32])
	second := syncAMDDigest(mixed[:])
	copy(prefix[:32], first[:])
	copy(prefix[32:], second[:])
	return stream, prefix, nil
}

// syncExpandCounter derives the 55-byte counter block fed into the AMD digest.
func syncExpandCounter(counter uint32, stream [16]byte) (block [55]byte) {
	for i, modulus := range syncCounterModuli {
		binary.BigEndian.PutUint16(block[2*i:], uint16(counter%modulus))
	}
	accumulator := byte(0x93)
	for i := 0; i < 96; i++ {
		position := (7 + i) % len(block)
		block[position] ^= stream[i%len(stream)] + accumulator
		accumulator ^= block[position] * 0x44
	}
	return block
}

// syncChainIV folds the 64-byte stream prefix through CBC and keeps the last block.
func syncChainIV(block cipher.Block, prefix [64]byte) (iv [16]byte) {
	cipher.NewCBCEncrypter(block, iv[:]).CryptBlocks(prefix[:], prefix[:])
	copy(iv[:], prefix[48:])
	return iv
}

// syncEncryptedSHA1 encrypts the first SHA-1 block and leaves the last four bytes clear.
func syncEncryptedSHA1(block cipher.Block, message []byte) [sha1.Size]byte {
	digest := sha1.Sum(message)
	block.Encrypt(digest[:16], digest[:16])
	return digest
}

// syncReadPadding fills dst from entropy, rejecting zero bytes by drawing again.
func syncReadPadding(entropy io.Reader, dst []byte) error {
	if _, err := io.ReadFull(entropy, dst); err != nil {
		return err
	}
	for i := range dst {
		for dst[i] == 0 {
			if _, err := io.ReadFull(entropy, dst[i:i+1]); err != nil {
				return err
			}
		}
	}
	return nil
}

// ComputeAMDSync answers a Store AMD "SM" synchronize challenge.
//
// key32 is the provisioned N2 stream data (32 bytes), n3 is the provisioned N3
// key data (272 bytes), sim is the strict 32-byte server Sync message and tsec
// is the Unix timestamp in seconds. entropy supplies the 13 non-zero padding
// bytes; nil uses crypto/rand.Reader. The returned slice is the 117-byte AMD
// client Sync message (srm). The 60-byte machine identifier is N1 and is
// returned by the caller.
func ComputeAMDSync(key32, n3, sim []byte, tsec int64, entropy io.Reader) ([]byte, error) {
	syncInit()
	if syncInitErr != nil {
		return nil, syncInitErr
	}
	if len(key32) != syncAMDStreamDataLen {
		return nil, fmt.Errorf("sync: key32 must be exactly %d bytes, got %d", syncAMDStreamDataLen, len(key32))
	}
	if len(n3) != syncAMDKeyDataLen {
		return nil, fmt.Errorf("sync: n3 must be exactly %d bytes, got %d", syncAMDKeyDataLen, len(n3))
	}
	if len(sim) != syncServerMessageLen || binary.BigEndian.Uint32(sim[:4]) != syncServerMessageKind {
		return nil, errors.New("sync: invalid Sync server message")
	}
	if tsec < 0 || tsec > math.MaxUint32 {
		return nil, errors.New("sync: invalid Sync time")
	}
	if entropy == nil {
		entropy = rand.Reader
	}

	key, err := syncAMDKeyFromN3(n3)
	if err != nil {
		return nil, err
	}
	block, err := syncNewCBC(key)
	clear(key[:])
	if err != nil {
		return nil, err
	}
	stream, prefix, err := syncAMDStreamFromN2(key32)
	if err != nil {
		clear(stream[:])
		return nil, err
	}
	iv := syncChainIV(block, prefix)
	defer clear(stream[:])

	encryptCounter := func(counter uint32) (result [16]byte) {
		expanded := syncExpandCounter(counter, stream)
		digest := syncAMDDigest(expanded[:])
		cipher.NewCBCEncrypter(block, iv[:]).CryptBlocks(digest[:], digest[:])
		copy(result[:], digest[16:])
		return result
	}
	generate := func(counter uint32) (out [24]byte) {
		binary.BigEndian.PutUint32(out[0:4], syncAMDHeader)
		binary.BigEndian.PutUint32(out[4:8], aes.BlockSize)
		value := encryptCounter(counter)
		copy(out[8:], value[:])
		return out
	}

	second := encryptCounter(binary.BigEndian.Uint32(sim[8:12]))
	window := generate(uint32(tsec / 30))

	out := make([]byte, 0, syncAMDClientDataLen)
	out = append(out, window[:]...)
	out = binary.BigEndian.AppendUint32(out, aes.BlockSize)
	out = append(out, second[:]...)
	out = binary.BigEndian.AppendUint32(out, uint32(len(sim)))
	out = append(out, sim...)
	out = binary.BigEndian.AppendUint32(out, uint32(tsec))

	checksumBlock, err := syncNewCBC(syncChecksumKey)
	if err != nil {
		return nil, err
	}
	checksum := syncEncryptedSHA1(checksumBlock, out[4:])
	out = append(out, checksum[:]...)
	tail := make([]byte, syncPaddingLen)
	if err := syncReadPadding(entropy, tail); err != nil {
		clear(out)
		return nil, fmt.Errorf("sync: fill padding: %w", err)
	}
	out = append(out, tail...)
	if len(out) != syncAMDClientDataLen {
		return nil, fmt.Errorf("sync: internal error: client data length %d, want %d", len(out), syncAMDClientDataLen)
	}
	return out, nil
}

// ComputeAMDSyncCoreADIPure answers a Store AMD "SM" synchronize challenge
// using CoreADI's canonical whitened (N2[32], N3[272]) object-base secrets
// produced by UnpackADIPBPure / EndProvisioningWithSessionAndSecretsPure.
func ComputeAMDSyncCoreADIPure(n2, n3, sim []byte, tsec int64, entropy io.Reader) ([]byte, error) {
	syncInit()
	if syncInitErr != nil {
		return nil, syncInitErr
	}
	if len(n2) != syncAMDStreamDataLen {
		return nil, fmt.Errorf("sync: n2 must be exactly %d bytes, got %d", syncAMDStreamDataLen, len(n2))
	}
	if len(n3) != syncAMDKeyDataLen {
		return nil, fmt.Errorf("sync: n3 must be exactly %d bytes, got %d", syncAMDKeyDataLen, len(n3))
	}
	if len(sim) != syncServerMessageLen || binary.BigEndian.Uint32(sim[:4]) != syncServerMessageKind {
		return nil, errors.New("sync: invalid Sync server message")
	}
	if tsec < 0 || tsec > math.MaxUint32 {
		return nil, errors.New("sync: invalid Sync time")
	}
	if entropy == nil {
		entropy = rand.Reader
	}

	window, err := ComputeOTPF2(n2, n3, tsec)
	if err != nil {
		return nil, fmt.Errorf("sync: compute window OTP: %w", err)
	}
	simCounter := binary.BigEndian.Uint32(sim[8:12])
	secondEnv, err := ComputeOTPF2(n2, n3, int64(simCounter)*otpF2SecondsPerWindow)
	if err != nil {
		return nil, fmt.Errorf("sync: compute challenge OTP: %w", err)
	}

	out := make([]byte, 0, syncAMDClientDataLen)
	out = append(out, window...)
	out = binary.BigEndian.AppendUint32(out, aes.BlockSize)
	out = append(out, secondEnv[8:24]...)
	out = binary.BigEndian.AppendUint32(out, uint32(len(sim)))
	out = append(out, sim...)
	out = binary.BigEndian.AppendUint32(out, uint32(tsec))

	checksumBlock, err := syncNewCBC(syncChecksumKey)
	if err != nil {
		return nil, err
	}
	checksum := syncEncryptedSHA1(checksumBlock, out[4:])
	out = append(out, checksum[:]...)
	tail := make([]byte, syncPaddingLen)
	if err := syncReadPadding(entropy, tail); err != nil {
		clear(out)
		return nil, fmt.Errorf("sync: fill padding: %w", err)
	}
	out = append(out, tail...)
	if len(out) != syncAMDClientDataLen {
		return nil, fmt.Errorf("sync: internal error: client data length %d, want %d", len(out), syncAMDClientDataLen)
	}
	return out, nil
}
