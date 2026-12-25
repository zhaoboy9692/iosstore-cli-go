package fairplay

import (
	"context"
	"crypto/sha256"
	"encoding/binary"

	"iosstore/core"
)

const currentAlgorithm = "unfairplay/typed-current-enrollment/v1"

func currentAlgorithmDigest() [32]byte {
	return sha256.Sum256([]byte(currentAlgorithm))
}

// AlgorithmSHA256 returns the SHA-256 hex digest of the current algorithm identifier.
func AlgorithmSHA256() string {
	digest := currentAlgorithmDigest()
	return core.HexLower(digest[:])
}

// RecoveredEnrollment is the recovered current-format enrollment model.
type RecoveredEnrollment struct {
	Model       *core.SecretBytes
	StateSHA256 string
	Layout      OuterLayout
	Route       RouteEvidence
}

// RecoveredLicense is the recovered current-format license model.
type RecoveredLicense struct {
	Model      *core.SecretBytes
	LogicalKey Key16
	Route      RouteEvidence
}

// Recover recovers a current-format enrollment model from a container, hardware
// identity and installed SINF.
func Recover(ctx context.Context, container, hardware, sinf []byte) (RecoveredEnrollment, error) {
	decoded, err := Decode(ctx, container, hardware)
	if err != nil {
		return RecoveredEnrollment{}, AnnotateRecoveryProblem(err, RecoveryPhaseDatabase)
	}
	recovered, err := RecoverLicense(ctx, decoded, hardware, sinf)
	if err != nil {
		return RecoveredEnrollment{}, err
	}
	return RecoveredEnrollment{
		Model:       recovered.Model,
		StateSHA256: decoded.StateSHA256,
		Layout:      decoded.Layout,
		Route:       recovered.Route,
	}, nil
}

// RecoverLicense recovers the license model from an already decoded SIDB body.
func RecoverLicense(ctx context.Context, decoded DecodedSidb, hardware, sinf []byte) (RecoveredLicense, error) {
	if len(sinf) > 1<<20 {
		return RecoveredLicense{}, core.NewError("installed SINF exceeds the supported bound")
	}
	if err := core.CheckOp(ctx); err != nil {
		return RecoveredLicense{}, err
	}
	selector, err := ParseSinfSelector(sinf)
	if err != nil {
		return RecoveredLicense{}, err
	}
	selected, err := Select(ctx, decoded.Body.Bytes(), hardware, selector)
	if err != nil {
		return RecoveredLicense{}, AnnotateRecoveryProblem(err, RecoveryPhaseSelection)
	}
	key, err := AccountKey(ctx, hardware, selector.User, selector.Key)
	if err != nil {
		return RecoveredLicense{}, err
	}
	defer key.Wipe()
	cipher, err := core.NewAESCipher(key.Bytes[:])
	if err != nil {
		return RecoveredLicense{}, err
	}
	cipher.Decrypt(selected.Ciphertext.Bytes[:], selected.Ciphertext.Bytes[:])
	var result RecoveredLicense
	result.Model = core.NewSecretBytesSize(4184)
	model := result.Model.Bytes()
	copy(model[0:8], "FPSENR2\x00")
	binary.LittleEndian.PutUint32(model[8:12], 2)
	binary.LittleEndian.PutUint32(model[12:16], 4184)
	algorithm := currentAlgorithmDigest()
	copy(model[16:48], algorithm[:])
	binary.LittleEndian.PutUint32(model[48:52], selector.User)
	binary.LittleEndian.PutUint32(model[52:56], selector.Key)
	copy(model[56:72], selected.Ciphertext.Bytes[:])
	for offset := 88; offset < 4184; offset += 256 {
		for value := 0; value < 256; value++ {
			model[offset+value] = byte(value)
		}
	}
	parsed, err := ParseCurrentSinfModel(model)
	if err != nil {
		result.Model.Wipe()
		return RecoveredLicense{}, err
	}
	logical, err := parsed.LogicalKey(sinf)
	parsed.Wipe()
	if err != nil {
		result.Model.Wipe()
		wrapped := core.WithContext("selected SIDB value did not authenticate the SINF", err)
		return RecoveredLicense{}, AnnotateRecoveryProblem(wrapped, RecoveryPhaseLicense)
	}
	result.LogicalKey = logical
	result.Route = selected.Evidence
	return result, nil
}
