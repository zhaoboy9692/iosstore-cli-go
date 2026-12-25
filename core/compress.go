package core

import (
	"bufio"
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"encoding/binary"
	"hash/crc32"
	"io"
	"sync"
)

// CompressFormat 表示支持的压缩格式。
type CompressFormat int

const (
	CompressRaw CompressFormat = iota
	CompressZlib
	CompressGzip
	CompressAuto // 解压时根据头部自动识别 zlib/gzip；压缩时等效于 Zlib
)

func compressFormatName(f CompressFormat) string {
	switch f {
	case CompressRaw:
		return "deflate"
	case CompressZlib:
		return "zlib"
	case CompressGzip:
		return "gzip"
	case CompressAuto:
		return "zlib/gzip"
	default:
		return "deflate"
	}
}

func clampLevel(level int) int {
	if level < 0 {
		return 0
	}
	if level > 9 {
		return 9
	}
	return level
}

// CRC32 计算或增量更新 IEEE CRC-32 校验值。
func CRC32(crc uint32, data []byte) uint32 {
	return crc32.Update(crc, crc32.IEEETable, data)
}

func CRC32Bytes(data []byte) uint32 {
	return crc32.ChecksumIEEE(data)
}

// Inflate 一次性解压数据；超过 limit 字节或数据损坏时返回错误。
func Inflate(input []byte, format CompressFormat, limit int64) ([]byte, error) {
	if limit < 0 {
		limit = ^int64(0) >> 1
	}
	br := bytes.NewReader(input)
	r, err := NewInflateReader(br, format)
	if err != nil {
		return nil, err
	}
	defer r.Close()

	var out []byte
	buf := make([]byte, 32*1024)
	for {
		n, rerr := r.Read(buf)
		if n > 0 {
			if int64(n) > limit-int64(len(out)) {
				return nil, Errorf("decompressed data exceeds its %d byte limit", limit)
			}
			out = append(out, buf[:n]...)
		}
		if rerr == io.EOF {
			return out, nil
		}
		if rerr != nil {
			return nil, rerr
		}
	}
}

// Deflate 一次性压缩数据（默认 level 6）。
func Deflate(input []byte, format CompressFormat, level int) ([]byte, error) {
	if format == CompressAuto {
		format = CompressZlib
	}
	var buf bytes.Buffer
	w, err := NewDeflateWriter(&buf, clampLevel(level), format)
	if err != nil {
		return nil, err
	}
	if len(input) > 0 {
		if _, err := w.Write(input); err != nil {
			return nil, err
		}
	}
	if err := w.Finish(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// countingByteReader 同时实现 io.Reader 与 io.ByteReader，精准统计已从底层消费的字节数。
type countingByteReader struct {
	r       *bufio.Reader
	totalIn uint64
}

func (c *countingByteReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.totalIn += uint64(n)
	return n, err
}

func (c *countingByteReader) ReadByte() (byte, error) {
	b, err := c.r.ReadByte()
	if err == nil {
		c.totalIn++
	}
	return b, err
}

// InflateReader 流式解压器。
type InflateReader struct {
	cr     *countingByteReader
	format CompressFormat
	inner  io.ReadCloser
	done   bool
}

func NewInflateReader(source io.Reader, format CompressFormat) (*InflateReader, error) {
	br := bufio.NewReaderSize(source, 64*1024)
	cr := &countingByteReader{r: br}

	actual := format
	if actual == CompressAuto {
		hdr, err := br.Peek(2)
		if err != nil && len(hdr) < 2 {
			return nil, Errorf("truncated %s stream", compressFormatName(format))
		}
		if len(hdr) >= 2 && hdr[0] == 0x1f && hdr[1] == 0x8b {
			actual = CompressGzip
		} else {
			actual = CompressZlib
		}
	}

	var (
		inner io.ReadCloser
		err   error
	)
	switch actual {
	case CompressRaw:
		inner = flate.NewReader(cr)
	case CompressZlib:
		inner, err = zlib.NewReader(cr)
	case CompressGzip:
		inner, err = gzip.NewReader(cr)
	default:
		inner = flate.NewReader(cr)
	}
	if err != nil {
		return nil, Errorf("corrupt %s stream: %s (init)", compressFormatName(actual), err.Error())
	}
	return &InflateReader{
		cr:     cr,
		format: actual,
		inner:  inner,
	}, nil
}

func (r *InflateReader) Read(p []byte) (int, error) {
	if r.done || len(p) == 0 {
		if r.done {
			return 0, io.EOF
		}
		return 0, nil
	}
	n, err := r.inner.Read(p)
	if err == io.EOF {
		r.done = true
		return n, io.EOF
	}
	if err == io.ErrUnexpectedEOF {
		return n, Errorf("truncated %s stream", compressFormatName(r.format))
	}
	if err != nil {
		return n, Errorf("corrupt %s stream: %s (inflate)", compressFormatName(r.format), err.Error())
	}
	return n, nil
}

func (r *InflateReader) TotalIn() uint64 {
	return r.cr.totalIn
}

func (r *InflateReader) Close() error {
	if r.inner != nil {
		err := r.inner.Close()
		r.inner = nil
		return err
	}
	return nil
}

// DeflateWriter 流式压缩器（支持 Raw/Zlib/Gzip）。
type DeflateWriter struct {
	sink     io.Writer
	format   CompressFormat
	inner    io.WriteCloser
	totalIn  uint64
	totalOut uint64
	finished bool
}

type countWriter struct {
	w *DeflateWriter
}

func (cw countWriter) Write(p []byte) (int, error) {
	n, err := cw.w.sink.Write(p)
	cw.w.totalOut += uint64(n)
	return n, err
}

func NewDeflateWriter(sink io.Writer, level int, format CompressFormat) (*DeflateWriter, error) {
	if format == CompressAuto {
		format = CompressZlib
	}
	dw := &DeflateWriter{
		sink:   sink,
		format: format,
	}
	cw := countWriter{w: dw}
	lvl := clampLevel(level)
	var (
		inner io.WriteCloser
		err   error
	)
	switch format {
	case CompressRaw:
		inner, err = flate.NewWriter(cw, lvl)
	case CompressZlib:
		inner, err = zlib.NewWriterLevel(cw, lvl)
	case CompressGzip:
		inner, err = gzip.NewWriterLevel(cw, lvl)
	default:
		inner, err = flate.NewWriter(cw, lvl)
	}
	if err != nil {
		return nil, Errorf("corrupt %s stream: %s (init)", compressFormatName(format), err.Error())
	}
	dw.inner = inner
	return dw, nil
}

func (w *DeflateWriter) Write(p []byte) (int, error) {
	if w.finished {
		return 0, NewError("write after deflate stream was finished")
	}
	if len(p) == 0 {
		return 0, nil
	}
	n, err := w.inner.Write(p)
	w.totalIn += uint64(n)
	if err != nil {
		return n, err
	}
	return n, nil
}

func (w *DeflateWriter) Finish() error {
	if w.finished {
		return nil
	}
	w.finished = true
	return w.inner.Close()
}

func (w *DeflateWriter) TotalIn() uint64  { return w.totalIn }
func (w *DeflateWriter) TotalOut() uint64 { return w.totalOut }

// --- ParallelDeflateWriter (pigz 风格固定 1 MiB 分块 + 32 KiB 字典预热) ---

const (
	ParallelDeflateBlockSize = 1 << 20
	parallelDictSize         = 32 * 1024
)

type deflateJobResult struct {
	data []byte
	err  error
}

type deflateJob struct {
	ch chan deflateJobResult
}

type ParallelDeflateWriter struct {
	sink        io.Writer
	level       int
	maxInFlight int
	pending     []byte
	hasPending  bool
	current     []byte
	dictionary  []byte
	inFlight    []deflateJob
	finished    bool
	wg          sync.WaitGroup
}

func NewParallelDeflateWriter(sink io.Writer, level, threads int) *ParallelDeflateWriter {
	if threads < 1 {
		threads = 1
	}
	maxInFlight := threads * 2
	if maxInFlight < 2 {
		maxInFlight = 2
	}
	return &ParallelDeflateWriter{
		sink:        sink,
		level:       clampLevel(level),
		maxInFlight: maxInFlight,
		current:     make([]byte, 0, ParallelDeflateBlockSize),
	}
}

func compressDeflateBlock(input, dict []byte, level int, last bool) ([]byte, error) {
	var buf bytes.Buffer
	var (
		fw  *flate.Writer
		err error
	)
	if len(dict) > 0 {
		fw, err = flate.NewWriterDict(&buf, level, dict)
	} else {
		fw, err = flate.NewWriter(&buf, level)
	}
	if err != nil {
		return nil, err
	}
	if len(input) > 0 {
		if _, err := fw.Write(input); err != nil {
			return nil, err
		}
	}
	if last {
		if err := fw.Close(); err != nil {
			return nil, err
		}
	} else {
		if err := fw.Flush(); err != nil {
			return nil, err
		}
	}
	return buf.Bytes(), nil
}

func (w *ParallelDeflateWriter) drain(keep int) error {
	for len(w.inFlight) > keep {
		job := w.inFlight[0]
		w.inFlight = w.inFlight[1:]
		res := <-job.ch
		if res.err != nil {
			return res.err
		}
		if len(res.data) > 0 {
			if _, err := w.sink.Write(res.data); err != nil {
				return err
			}
		}
	}
	return nil
}

func (w *ParallelDeflateWriter) dispatch(input []byte, last bool) error {
	if err := w.drain(w.maxInFlight - 1); err != nil {
		return err
	}
	dictCopy := append([]byte(nil), w.dictionary...)
	tail := len(input)
	if tail > parallelDictSize {
		tail = parallelDictSize
	}
	if tail == parallelDictSize || len(w.dictionary) == 0 {
		w.dictionary = append([]byte(nil), input[len(input)-tail:]...)
	} else {
		w.dictionary = append(w.dictionary, input[len(input)-tail:]...)
		if len(w.dictionary) > parallelDictSize {
			w.dictionary = append([]byte(nil), w.dictionary[len(w.dictionary)-parallelDictSize:]...)
		}
	}
	lvl := w.level
	ch := make(chan deflateJobResult, 1)
	w.inFlight = append(w.inFlight, deflateJob{ch: ch})
	w.wg.Add(1)
	go func() {
		defer w.wg.Done()
		out, err := compressDeflateBlock(input, dictCopy, lvl, last)
		ch <- deflateJobResult{data: out, err: err}
	}()
	return nil
}

func (w *ParallelDeflateWriter) Write(p []byte) (int, error) {
	if w.finished {
		return 0, NewError("write after deflate stream was finished")
	}
	total := len(p)
	for len(p) > 0 {
		if len(w.current) == ParallelDeflateBlockSize {
			if w.hasPending {
				if err := w.dispatch(w.pending, false); err != nil {
					return total - len(p), err
				}
			}
			w.pending = w.current
			w.hasPending = true
			w.current = make([]byte, 0, ParallelDeflateBlockSize)
		}
		rem := ParallelDeflateBlockSize - len(w.current)
		if rem > len(p) {
			rem = len(p)
		}
		w.current = append(w.current, p[:rem]...)
		p = p[rem:]
	}
	return total, nil
}

func (w *ParallelDeflateWriter) Finish() error {
	if w.finished {
		return nil
	}
	w.finished = true
	if w.hasPending {
		if len(w.current) == 0 {
			if err := w.dispatch(w.pending, true); err != nil {
				w.wg.Wait()
				return err
			}
		} else {
			if err := w.dispatch(w.pending, false); err != nil {
				w.wg.Wait()
				return err
			}
			if err := w.dispatch(w.current, true); err != nil {
				w.wg.Wait()
				return err
			}
		}
	} else {
		if err := w.dispatch(w.current, true); err != nil {
			w.wg.Wait()
			return err
		}
	}
	w.hasPending = false
	err := w.drain(0)
	w.wg.Wait()
	return err
}

// 防止未使用的导入警告
var _ = binary.LittleEndian
