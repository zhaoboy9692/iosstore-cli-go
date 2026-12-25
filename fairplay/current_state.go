package fairplay

import (
	"context"
	"fmt"

	"iosstore/core"
)

var (
	kCurrentStateKey = [16]byte{0x36, 0xc0, 0x11, 0x2f, 0xc8, 0x4c, 0x50, 0x17,
		0x62, 0x7f, 0x53, 0x53, 0x35, 0xe5, 0xe7, 0xc9}
	kCurrentStateIV = [16]byte{0x1c, 0x64, 0x35, 0xdf, 0x5c, 0xe3, 0x16, 0xce,
		0x0f, 0x8f, 0xd0, 0xa4, 0x17, 0x9d, 0x12, 0x56}
	kCurrentProducerKey = [16]byte{0xa3, 0x22, 0xec, 0xaf, 0xa8, 0xc2, 0x68, 0xbf,
		0x49, 0x3c, 0x21, 0xc5, 0xd2, 0x57, 0x65, 0xfc}
	kCurrentInputMask = [16]byte{0x0c, 0xc2, 0xa2, 0xea, 0xe7, 0xb1, 0x7b, 0x94,
		0xb7, 0xd8, 0x82, 0x58, 0x10, 0x4b, 0xc5, 0xad}
	kCurrentOutputMask = [16]byte{0xe4, 0x34, 0x93, 0x3c, 0x0b, 0x85, 0x61, 0x5e,
		0x68, 0x18, 0xfa, 0x61, 0x4f, 0x2f, 0x29, 0x9c}
	kCurrentChainMask = [16]byte{0x31, 0x7a, 0xa2, 0xc1, 0xa5, 0xbf, 0x38, 0xdb,
		0x5d, 0x73, 0x61, 0xbc, 0x2f, 0xb9, 0x7c, 0x7e}
)

// DecodedSidb is an authenticated, decoded current SIDB body.
type DecodedSidb struct {
	Body        *core.SecretBytes
	Layout      OuterLayout
	StateSHA256 string
}

func decodeWirePayload(ctx context.Context, wire []byte, key *SecretKey16) (*core.SecretBytes, error) {
	if len(wire) == 0 || len(wire) > 1<<20 || len(wire)%16 != 0 {
		return nil, core.NewError("invalid current SIDB payload size")
	}
	block, err := core.NewAESCipher(key.Bytes[:])
	if err != nil {
		return nil, err
	}
	output := core.NewSecretBytesSize(len(wire))
	var previous [16]byte
	for index := 0; index < len(wire)/16; index++ {
		if err := core.CheckOp(ctx); err != nil {
			output.Wipe()
			return nil, err
		}
		offset := index * 16
		dst := output.Bytes()[offset : offset+16]
		chunk := wire[offset : offset+16]
		block.Decrypt(dst, chunk)
		for i := 0; i < 16; i++ {
			dst[i] ^= kCurrentOutputMask[i]
			if index != 0 {
				dst[i] ^= previous[i] ^ kCurrentInputMask[i] ^ kCurrentChainMask[i]
			}
		}
		copy(previous[:], chunk)
	}
	core.SecureZero(previous[:])
	return output, nil
}

// SelectedKey derives the selected current SIDB payload key.
func SelectedKey(ctx context.Context, sourceTail []byte, slot int) (SecretKey16, error) {
	if len(sourceTail) == 0 || len(sourceTail)%16 != 0 || len(sourceTail) > 18*16 ||
		slot < 0 || slot >= len(sourceTail)/16 {
		return SecretKey16{}, core.NewError("invalid current SIDB selected state slot")
	}
	cipher, err := core.NewAESCipher(kCurrentStateKey[:])
	if err != nil {
		return SecretKey16{}, err
	}
	var previous SecretKey16
	copy(previous.Bytes[:], kCurrentStateIV[:])
	for index := 0; index <= slot; index++ {
		if err := core.CheckOp(ctx); err != nil {
			previous.Wipe()
			return SecretKey16{}, err
		}
		chunk := sourceTail[index*16 : index*16+16]
		for i := 0; i < 16; i++ {
			previous.Bytes[i] ^= chunk[i] ^ 0x1b
		}
		cipher.Encrypt(previous.Bytes[:], previous.Bytes[:])
	}
	producer, err := core.NewAESCipher(kCurrentProducerKey[:])
	if err != nil {
		previous.Wipe()
		return SecretKey16{}, err
	}
	producer.Encrypt(previous.Bytes[:], previous.Bytes[:])
	return previous, nil
}

// AuthenticateContainer verifies the current SIDB container authentication tag.
func AuthenticateContainer(ctx context.Context, container, source []byte) error {
	if len(container) < 16 || len(source) < 48 || len(source) > 320 || (len(source)-32)%16 != 0 {
		return core.NewError("invalid current SIDB authentication geometry")
	}
	if err := core.CheckOp(ctx); err != nil {
		return err
	}
	var key SecretKey16
	for i := 0; i < 16; i++ {
		key.Bytes[i] = source[i] ^ 0x1b
	}
	cipher, err := core.NewAESCipher(key.Bytes[:])
	if err != nil {
		key.Wipe()
		return err
	}
	end := len(container) - 16
	expected := core.MD5Sum(container[:end])
	cipher.Encrypt(expected[:], expected[:])
	matches := core.ConstantTimeEqual(expected[:], container[end:])
	core.SecureZero(expected[:])
	key.Wipe()
	if !matches {
		return core.NewError("current SIDB container authentication failed")
	}
	return nil
}

// Decode authenticates and decrypts a current SIDB container.
func Decode(ctx context.Context, container, hardware []byte) (DecodedSidb, error) {
	derived, err := DeriveSelectionSource(ctx, container, hardware)
	if err != nil {
		return DecodedSidb{}, err
	}
	if err := AuthenticateContainer(ctx, container, derived.Source.Bytes()); err != nil {
		return DecodedSidb{}, err
	}
	key, err := SelectedKey(ctx, derived.Source.Bytes()[32:], derived.Layout.SelectedSlot)
	if err != nil {
		return DecodedSidb{}, err
	}
	defer key.Wipe()
	start := derived.Layout.PayloadOffset
	body, err := decodeWirePayload(ctx, container[start:start+derived.Layout.PayloadBytes], &key)
	if err != nil {
		return DecodedSidb{}, err
	}
	containerDigest := core.SHA256Sum(container)
	combined := make([]byte, 0, 32+derived.Source.Len())
	combined = append(combined, containerDigest[:]...)
	combined = append(combined, derived.Source.Bytes()...)
	digest := core.SHA256Sum(combined)
	stateSha := fmt.Sprintf("%x", digest[:])
	return DecodedSidb{Body: body, Layout: derived.Layout, StateSHA256: stateSha}, nil
}
