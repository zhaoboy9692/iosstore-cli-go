package core

import (
	"context"
	"io"
)

// RandomAccess 表示支持随机位置读取的数据源（文件、内存、HTTP Range 等）。
type RandomAccess interface {
	Size() uint64
	ReadAt(offset uint64, buf []byte) (int, error)
}

// ReadExact 从 r 精确读取 len(buf) 字节。
func ReadExact(r io.Reader, buf []byte) error {
	total := 0
	for total < len(buf) {
		n, err := r.Read(buf[total:])
		if n > 0 {
			total += n
		}
		if err == io.EOF {
			if total < len(buf) {
				return NewError("unexpected end of stream")
			}
			return nil
		}
		if err != nil {
			return err
		}
		if n == 0 {
			return NewError("unexpected end of stream")
		}
	}
	return nil
}

// ReadToEndLimit 读取 r 直至 EOF，超过 limit 字节时返回错误。
func ReadToEndLimit(r io.Reader, limit int64) ([]byte, error) {
	var out []byte
	buf := make([]byte, 64*1024)
	for {
		n, err := r.Read(buf)
		if n > 0 {
			if limit >= 0 && int64(n) > limit-int64(len(out)) {
				return nil, Errorf("stream exceeds its %d byte limit", limit)
			}
			out = append(out, buf[:n]...)
		}
		if err == io.EOF {
			return out, nil
		}
		if err != nil {
			return nil, err
		}
	}
}

// SkipBytes 从 r 丢弃 count 字节。
func SkipBytes(r io.Reader, count uint64) error {
	buf := make([]byte, 64*1024)
	for count > 0 {
		chunk := uint64(len(buf))
		if count < chunk {
			chunk = count
		}
		n, err := r.Read(buf[:chunk])
		if n > 0 {
			count -= uint64(n)
		}
		if err == io.EOF {
			if count > 0 {
				return NewError("unexpected end of stream")
			}
			return nil
		}
		if err != nil {
			return err
		}
		if n == 0 {
			return NewError("unexpected end of stream")
		}
	}
	return nil
}

// ReadExactAt 从 RandomAccess 精确读取 len(buf) 字节。
func ReadExactAt(src RandomAccess, offset uint64, buf []byte) error {
	total := 0
	for total < len(buf) {
		n, err := src.ReadAt(offset+uint64(total), buf[total:])
		if n > 0 {
			total += n
		}
		if err == io.EOF {
			if total < len(buf) {
				return Errorf("short read at offset %d", offset+uint64(total))
			}
			return nil
		}
		if err != nil {
			return err
		}
		if n == 0 {
			return Errorf("short read at offset %d", offset+uint64(total))
		}
	}
	return nil
}

// ReadBytesAt 从 RandomAccess 精确读取 size 字节并返回新切片。
func ReadBytesAt(src RandomAccess, offset uint64, size int) ([]byte, error) {
	out := make([]byte, size)
	if err := ReadExactAt(src, offset, out); err != nil {
		return nil, err
	}
	return out, nil
}

// RangeReader 是 RandomAccess 上某个字节区间的顺序 Reader。
type RangeReader struct {
	source   RandomAccess
	position uint64
	end      uint64
}

func NewRangeReader(source RandomAccess, offset, length uint64) *RangeReader {
	return &RangeReader{
		source:   source,
		position: offset,
		end:      offset + length,
	}
}

func (r *RangeReader) Remaining() uint64 {
	if r.position >= r.end {
		return 0
	}
	return r.end - r.position
}

func (r *RangeReader) Read(p []byte) (int, error) {
	if r.position >= r.end {
		return 0, io.EOF
	}
	if len(p) == 0 {
		return 0, nil
	}
	wanted := uint64(len(p))
	if rem := r.end - r.position; rem < wanted {
		wanted = rem
	}
	n, err := r.source.ReadAt(r.position, p[:wanted])
	r.position += uint64(n)
	if err == io.EOF {
		if n > 0 {
			return n, nil
		}
		return 0, io.EOF
	}
	if err != nil {
		return n, err
	}
	if n == 0 {
		return 0, io.EOF
	}
	return n, nil
}

// MemoryRandomAccess 基于字节切片的 RandomAccess。
type MemoryRandomAccess struct {
	data []byte
}

func NewMemoryRandomAccess(data []byte) *MemoryRandomAccess {
	return &MemoryRandomAccess{data: data}
}

func (m *MemoryRandomAccess) Size() uint64 {
	return uint64(len(m.data))
}

func (m *MemoryRandomAccess) Data() []byte {
	return m.data
}

func (m *MemoryRandomAccess) ReadAt(offset uint64, buf []byte) (int, error) {
	if offset >= uint64(len(m.data)) {
		return 0, io.EOF
	}
	n := copy(buf, m.data[offset:])
	return n, nil
}

// CopyWithContext 带取消检查的流拷贝（无上限）。
func CopyWithContext(ctx context.Context, dst io.Writer, src io.Reader) (uint64, error) {
	return CopyNWithContext(ctx, dst, src, ^uint64(0))
}

// CopyNWithContext 带取消检查的流拷贝（最多拷贝 limit 字节）。
func CopyNWithContext(ctx context.Context, dst io.Writer, src io.Reader, limit uint64) (uint64, error) {
	const smallBuf = 16 * 1024
	const largeBuf = 256 * 1024
	bufSize := uint64(smallBuf)
	if limit > smallBuf {
		if limit < largeBuf {
			bufSize = limit
		} else {
			bufSize = largeBuf
		}
	}
	buf := make([]byte, bufSize)
	var total uint64
	for total < limit {
		if err := CheckOp(ctx); err != nil {
			return total, err
		}
		chunk := bufSize
		if rem := limit - total; rem < chunk {
			chunk = rem
		}
		n, rerr := src.Read(buf[:chunk])
		if n > 0 {
			if err := CheckOp(ctx); err != nil {
				return total, err
			}
			written := 0
			for written < n {
				w, werr := dst.Write(buf[written:n])
				written += w
				if werr != nil {
					return total + uint64(written), werr
				}
			}
			total += uint64(n)
		}
		if rerr == io.EOF {
			return total, nil
		}
		if rerr != nil {
			return total, rerr
		}
		if n == 0 {
			return total, nil
		}
	}
	return total, nil
}
