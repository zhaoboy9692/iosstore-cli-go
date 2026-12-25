package fairplay

import (
	"context"
	"errors"
	"io"

	"iosstore/core"
)

// ReadPrivateBytes reads a bounded private input file.
func ReadPrivateBytes(ctx context.Context, path string, maxSize uint64) (*core.SecretBytes, error) {
	file, err := OpenPrivateFile(path, nil, maxSize)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	var out []byte
	buffer := make([]byte, 64*1024)
	defer core.SecureZero(buffer)
	readErr := func() error {
		remaining := maxSize + 1
		for remaining > 0 {
			if err := core.CheckOp(ctx); err != nil {
				return err
			}
			chunk := uint64(len(buffer))
			if remaining < chunk {
				chunk = remaining
			}
			count, err := file.Read(buffer[:chunk])
			if err != nil && !errors.Is(err, io.EOF) {
				return RustIOError(err)
			}
			if count == 0 {
				break
			}
			if err := core.CheckOp(ctx); err != nil {
				return err
			}
			out = append(out, buffer[:count]...)
			remaining -= uint64(count)
		}
		return nil
	}()
	if readErr != nil {
		core.SecureZero(out)
		return nil, core.WithContext("read private recovery input", readErr)
	}
	if uint64(len(out)) > maxSize {
		core.SecureZero(out)
		return nil, core.NewError("private recovery input grew beyond its size limit")
	}
	secret := core.NewSecretBytes(out)
	core.SecureZero(out)
	return secret, nil
}
