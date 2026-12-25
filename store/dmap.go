package store

import (
	"encoding/binary"
	"math"

	"iosstore/core"
)

const dmapMaxDepth = 16

func isDMAPContainer(name string) bool {
	switch name {
	case "adbs", "adsr", "aply", "avdb", "mbcl", "mccr", "mcty", "mdcl", "mlcl", "mlit", "mlog", "msrv", "mupd":
		return true
	default:
		return false
	}
}

// DMAPTag 编码一个 4 字节 tag 及其大端长度和负载。
func DMAPTag(name string, payload []byte) ([]byte, error) {
	if len(payload) > math.MaxUint32 {
		return nil, core.NewError("out of range integral type conversion attempted")
	}
	if len(name) > 4 {
		name = name[:4]
	}
	out := make([]byte, 0, 8+len(payload))
	out = append(out, name...)
	var lenBuf [4]byte
	binary.BigEndian.PutUint32(lenBuf[:], uint32(len(payload)))
	out = append(out, lenBuf[:]...)
	out = append(out, payload...)
	return out, nil
}

// DMAPUint8 编码 uint8 DMAP tag。
func DMAPUint8(name string, value uint8) []byte {
	b, _ := DMAPTag(name, []byte{value})
	return b
}

// DMAPUint32 编码 uint32 DMAP tag。
func DMAPUint32(name string, value uint32) []byte {
	var buf [4]byte
	binary.BigEndian.PutUint32(buf[:], value)
	b, _ := DMAPTag(name, buf[:])
	return b
}

// DMAPString 编码字符串 DMAP tag。
func DMAPString(name string, value string) []byte {
	b, _ := DMAPTag(name, []byte(value))
	return b
}

// DMAPWalk 遍历 DMAP 数据流（带深度上限和边界校验）。
func DMAPWalk(data []byte, visit func(name string, payload []byte) error) error {
	return dmapWalkAtDepth(data, 0, visit)
}

func dmapWalkAtDepth(data []byte, depth int, visit func(name string, payload []byte) error) error {
	if depth > dmapMaxDepth {
		return core.NewError("DMAP nesting is too deep")
	}
	offset := 0
	for offset < len(data) {
		if len(data)-offset < 8 {
			return core.Errorf("truncated DMAP tag header at byte %d", offset)
		}
		name := string(data[offset : offset+4])
		for i := 0; i < 4; i++ {
			c := data[offset+i]
			if c < 0x20 || c > 0x7e {
				return core.Errorf("invalid DMAP tag at byte %d", offset)
			}
		}
		length := uint64(binary.BigEndian.Uint32(data[offset+4 : offset+8]))
		remaining := uint64(len(data) - offset - 8)
		if length > remaining {
			return core.Errorf("DMAP tag %s length %d exceeds remaining response length %d", name, length, remaining)
		}
		end := offset + 8 + int(length)
		payload := data[offset+8 : end]
		if err := visit(name, payload); err != nil {
			return err
		}
		if isDMAPContainer(name) {
			if err := dmapWalkAtDepth(payload, depth+1, visit); err != nil {
				return err
			}
		}
		offset = end
	}
	return nil
}

// DMAPFirstUint 返回首个匹配目标 tag 的 4 字节或 8 字节大端无符号整数。
func DMAPFirstUint(data []byte, target string) (uint64, bool, error) {
	var (
		found  bool
		result uint64
	)
	err := DMAPWalk(data, func(name string, payload []byte) error {
		if found || name != target {
			return nil
		}
		switch len(payload) {
		case 4:
			result = uint64(binary.BigEndian.Uint32(payload))
			found = true
		case 8:
			result = binary.BigEndian.Uint64(payload)
			found = true
		default:
			return core.Errorf("tag %s has invalid integer length %d", target, len(payload))
		}
		return nil
	})
	if err != nil {
		return 0, false, err
	}
	return result, found, nil
}
