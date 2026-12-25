package core

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"os"
	"time"
)

const (
	ZipMethodStored   uint16 = 0
	ZipMethodDeflated uint16 = 8

	zipLocalSig       uint32 = 0x04034b50
	zipCentralSig     uint32 = 0x02014b50
	zipEndSig         uint32 = 0x06054b50
	zipEnd64Sig       uint32 = 0x06064b50
	zipLocator64Sig   uint32 = 0x07064b50
	zip64ExtraID      uint16 = 0x0001
	zip64BytesLimit   uint64 = 0xFFFFFFFF
	zip64EntryLimit   uint64 = 0xFFFF
	zipLocalHdrSize          = 30
	zipCentralHdrSize        = 46
	zipEndSize               = 22
	zipLocatorSize           = 20
	zipEnd64MinSize          = 56

	zipFlagEncrypted        uint16 = 1 << 0
	zipFlagDataDescriptor   uint16 = 1 << 3
	zipFlagLanguageEncoding uint16 = 1 << 11

	zipIFReg uint32 = 0o100000
	zipIFDir uint32 = 0o040000
)

// DosDateTime 表示 MS-DOS 日期时间（默认值 1980-01-01 00:00:00）。
type DosDateTime struct {
	Time uint16
	Date uint16
}

func DefaultDosDateTime() DosDateTime {
	return DosDateTime{Time: 0, Date: (0 << 9) | (1 << 5) | 1}
}

func DosDateTimeNow() DosDateTime {
	t := time.Now()
	year := t.Year()
	if year < 1980 {
		return DefaultDosDateTime()
	}
	if year > 2107 {
		year = 2107
	}
	return DosDateTime{
		Time: uint16(t.Hour()<<11 | t.Minute()<<5 | t.Second()/2),
		Date: uint16((year-1980)<<9 | int(t.Month())<<5 | t.Day()),
	}
}

// ZipEntry 表示中央目录中的一条记录。
type ZipEntry struct {
	Name               string
	VersionMadeBy      uint16
	VersionNeeded      uint16
	Flags              uint16
	Method             uint16
	Modified           DosDateTime
	CRC32              uint32
	CompressedSize     uint64
	Size               uint64
	DiskStart          uint32
	InternalAttributes uint16
	ExternalAttributes uint32
	HeaderStart        uint64
	CentralHeaderStart uint64
	CentralExtra       []byte
	Comment            []byte
}

func (e ZipEntry) IsDir() bool {
	return len(e.Name) > 0 && e.Name[len(e.Name)-1] == '/'
}

// UnixMode 按 zip crate get_unix_mode(system, external_attributes) 推导 Unix 权限位。
func (e ZipEntry) UnixMode() (uint32, bool) {
	if e.ExternalAttributes == 0 {
		return 0, false
	}
	mode := e.ExternalAttributes >> 16
	system := e.VersionMadeBy >> 8
	if system == 3 {
		return mode &^ 0o7000, true
	}
	if system == 0 {
		dos := e.ExternalAttributes & 0xFF
		result := zipIFReg | 0o664
		if dos&0x10 != 0 {
			result = zipIFDir | 0o775
		}
		if dos&0x01 != 0 {
			result &^= 0o222
		}
		return result, true
	}
	if system > 19 && mode != 0 {
		return mode &^ 0o7000, true
	}
	return 0, false
}

func zipInvalid(msg string) error {
	return Errorf("invalid ZIP archive: %s", msg)
}

func isUTF8NonASCII(name string) bool {
	hasNonASCII := false
	for i := 0; i < len(name); i++ {
		if name[i] >= 0x80 {
			hasNonASCII = true
			break
		}
	}
	return hasNonASCII && IsValidUTF8(name)
}

func withoutZip64Extra(extra []byte) []byte {
	out := make([]byte, 0, len(extra))
	cursor := 0
	for cursor+4 <= len(extra) {
		id := LE16(extra[cursor:])
		size := int(LE16(extra[cursor+2:]))
		end := cursor + 4 + size
		if end > len(extra) {
			break
		}
		if id != zip64ExtraID {
			out = append(out, extra[cursor:end]...)
		}
		cursor = end
	}
	out = append(out, extra[cursor:]...)
	return out
}

func atLeastVersion(val uint16, minVer byte) uint16 {
	low := byte(val & 0xFF)
	if minVer > low {
		low = minVer
	}
	return (val & 0xFF00) | uint16(low)
}

// ZipArchive 是 ZIP64 感知的随机访问 ZIP 读取器。
type ZipArchive struct {
	source     RandomAccess
	entries    []ZipEntry
	cdStart    uint64
	cdSize     uint64
	eocdOffset uint64
	comment    []byte
	dataStarts []int64
}

func OpenZipArchive(source RandomAccess) (*ZipArchive, error) {
	if source == nil {
		return nil, zipInvalid("nil source")
	}
	fileSize := source.Size()
	if fileSize < zipEndSize {
		return nil, zipInvalid("file is smaller than end of central directory")
	}
	maxSearch := uint64(zipEndSize + 0xFFFF)
	if maxSearch > fileSize {
		maxSearch = fileSize
	}
	tailStart := fileSize - maxSearch
	tail, err := ReadBytesAt(source, tailStart, int(maxSearch))
	if err != nil {
		return nil, err
	}

	eocdRel := -1
	for i := len(tail) - zipEndSize; i >= 0; i-- {
		if LE32(tail[i:]) != zipEndSig {
			continue
		}
		commentLen := int(LE16(tail[i+20:]))
		if i+zipEndSize+commentLen == len(tail) {
			eocdRel = i
			break
		}
	}
	if eocdRel < 0 {
		return nil, zipInvalid("could not find central directory end")
	}

	eocdOffset := tailStart + uint64(eocdRel)
	eocd := tail[eocdRel:]
	commentLen := int(LE16(eocd[20:]))
	comment := append([]byte(nil), eocd[22:22+commentLen]...)

	totalEntries := uint64(LE16(eocd[10:]))
	cdSize := uint64(LE32(eocd[12:]))
	cdOffset := uint64(LE32(eocd[16:]))

	useZip64 := false
	if totalEntries == zip64EntryLimit || cdSize == zip64BytesLimit || cdOffset == zip64BytesLimit {
		if eocdOffset >= zipLocatorSize {
			loc, lerr := ReadBytesAt(source, eocdOffset-zipLocatorSize, zipLocatorSize)
			if lerr == nil && LE32(loc[0:]) == zipLocator64Sig {
				end64Offset := LE64(loc[8:])
				if end64Offset+zipEnd64MinSize <= fileSize {
					end64, eerr := ReadBytesAt(source, end64Offset, zipEnd64MinSize)
					if eerr == nil && LE32(end64[0:]) == zipEnd64Sig {
						totalEntries = LE64(end64[32:])
						cdSize = LE64(end64[40:])
						cdOffset = LE64(end64[48:])
						useZip64 = true
						// 处理存在前置偏移（self-extracting）的情况
						if end64Offset < eocdOffset-zipLocatorSize && end64Offset >= cdSize {
							computedStart := end64Offset - cdSize
							if cdOffset != computedStart {
								cdOffset = computedStart
							}
						}
					}
				}
			}
		}
	}

	if !useZip64 && eocdOffset >= cdSize {
		computedStart := eocdOffset - cdSize
		if cdOffset != computedStart {
			cdOffset = computedStart
		}
	}
	if cdOffset > fileSize || cdSize > fileSize-cdOffset {
		return nil, zipInvalid("central directory extends past end of file")
	}

	cdBytes, err := ReadBytesAt(source, cdOffset, int(cdSize))
	if err != nil {
		return nil, err
	}

	entries := make([]ZipEntry, 0, min(int(totalEntries), 1024))
	cursor := 0
	for uint64(len(entries)) < totalEntries {
		if cursor+zipCentralHdrSize > len(cdBytes) {
			return nil, zipInvalid("truncated central directory header")
		}
		if LE32(cdBytes[cursor:]) != zipCentralSig {
			return nil, zipInvalid("bad central directory signature")
		}
		hdr := cdBytes[cursor : cursor+zipCentralHdrSize]
		nameLen := int(LE16(hdr[28:]))
		extraLen := int(LE16(hdr[30:]))
		cmtLen := int(LE16(hdr[32:]))
		recordEnd := cursor + zipCentralHdrSize + nameLen + extraLen + cmtLen
		if recordEnd > len(cdBytes) {
			return nil, zipInvalid("truncated central directory record")
		}
		nameStart := cursor + zipCentralHdrSize
		extraStart := nameStart + nameLen
		cmtStart := extraStart + extraLen

		entry := ZipEntry{
			Name:               string(cdBytes[nameStart:extraStart]),
			VersionMadeBy:      LE16(hdr[4:]),
			VersionNeeded:      LE16(hdr[6:]),
			Flags:              LE16(hdr[8:]),
			Method:             LE16(hdr[10:]),
			Modified:           DosDateTime{Time: LE16(hdr[12:]), Date: LE16(hdr[14:])},
			CRC32:              LE32(hdr[16:]),
			CompressedSize:     uint64(LE32(hdr[20:])),
			Size:               uint64(LE32(hdr[24:])),
			DiskStart:          uint32(LE16(hdr[34:])),
			InternalAttributes: LE16(hdr[36:]),
			ExternalAttributes: LE32(hdr[38:]),
			HeaderStart:        uint64(LE32(hdr[42:])),
			CentralHeaderStart: cdOffset + uint64(cursor),
			CentralExtra:       append([]byte(nil), cdBytes[extraStart:cmtStart]...),
			Comment:            append([]byte(nil), cdBytes[cmtStart:recordEnd]...),
		}

		// 解析 ZIP64 extra field (0x0001)
		ec := 0
		for ec+4 <= len(entry.CentralExtra) {
			id := LE16(entry.CentralExtra[ec:])
			fsize := int(LE16(entry.CentralExtra[ec+2:]))
			fend := ec + 4 + fsize
			if fend > len(entry.CentralExtra) {
				break
			}
			if id == zip64ExtraID {
				field := entry.CentralExtra[ec+4 : fend]
				pos := 0
				if entry.Size == zip64BytesLimit && pos+8 <= len(field) {
					entry.Size = LE64(field[pos:])
					pos += 8
				}
				if entry.CompressedSize == zip64BytesLimit && pos+8 <= len(field) {
					entry.CompressedSize = LE64(field[pos:])
					pos += 8
				}
				if entry.HeaderStart == zip64BytesLimit && pos+8 <= len(field) {
					entry.HeaderStart = LE64(field[pos:])
					pos += 8
				}
				if entry.DiskStart == 0xFFFF && pos+4 <= len(field) {
					entry.DiskStart = LE32(field[pos:])
				}
			}
			ec = fend
		}

		entries = append(entries, entry)
		cursor = recordEnd
	}

	// 计算前置数据偏移（prefixed archives）：若实际 CD 偏移大于理论记录偏移，平移所有 HeaderStart。
	if len(entries) > 0 && cdOffset >= cdSize {
		baseShift := uint64(0)
		// 只有当第一个条目的 headerStart 处不是 local header 签名，但加上 shift 后是 local header 签名时才应用平移
		first := entries[0].HeaderStart
		sigBuf := make([]byte, 4)
		if err := ReadExactAt(source, first, sigBuf); err != nil || LE32(sigBuf) != zipLocalSig {
			if useZip64 {
				// 从 locator 前的 end64 计算
				loc, lerr := ReadBytesAt(source, eocdOffset-zipLocatorSize, zipLocatorSize)
				if lerr == nil && LE32(loc) == zipLocator64Sig {
					declaredEnd64 := LE64(loc[8:])
					actualEnd64 := eocdOffset - zipLocatorSize - zipEnd64MinSize
					if actualEnd64 > declaredEnd64 {
						baseShift = actualEnd64 - declaredEnd64
					}
				}
			} else {
				declaredCD := uint64(LE32(eocd[16:]))
				if cdOffset > declaredCD {
					baseShift = cdOffset - declaredCD
				}
			}
			if baseShift > 0 {
				for i := range entries {
					entries[i].HeaderStart += baseShift
				}
			}
		}
	}

	dataStarts := make([]int64, len(entries))
	for i := range dataStarts {
		dataStarts[i] = -1
	}
	return &ZipArchive{
		source:     source,
		entries:    entries,
		cdStart:    cdOffset,
		cdSize:     cdSize,
		eocdOffset: eocdOffset,
		comment:    comment,
		dataStarts: dataStarts,
	}, nil
}

func OpenZipFile(path string) (*ZipArchive, error) {
	ra, err := OpenFileRandomAccess(path)
	if err != nil {
		return nil, err
	}
	return OpenZipArchive(ra)
}

func (a *ZipArchive) Close() error {
	if c, ok := a.source.(io.Closer); ok {
		return c.Close()
	}
	return nil
}

func (a *ZipArchive) Len() int                     { return len(a.entries) }
func (a *ZipArchive) Entry(index int) ZipEntry     { return a.entries[index] }
func (a *ZipArchive) Entries() []ZipEntry          { return a.entries }
func (a *ZipArchive) CentralDirectoryStart() uint64 { return a.cdStart }
func (a *ZipArchive) CentralDirectorySize() uint64  { return a.cdSize }
func (a *ZipArchive) EOCDOffset() uint64           { return a.eocdOffset }
func (a *ZipArchive) ArchiveComment() []byte       { return a.comment }
func (a *ZipArchive) Source() RandomAccess         { return a.source }

func (a *ZipArchive) Find(name string) (int, bool) {
	for i := range a.entries {
		if a.entries[i].Name == name {
			return i, true
		}
	}
	return -1, false
}

func (a *ZipArchive) readLocalHeader(index int) (uint64, []byte, error) {
	e := a.entries[index]
	hdr, err := ReadBytesAt(a.source, e.HeaderStart, zipLocalHdrSize)
	if err != nil {
		return 0, nil, err
	}
	if LE32(hdr[0:]) != zipLocalSig {
		return 0, nil, zipInvalid("bad local file header signature")
	}
	nameLen := uint64(LE16(hdr[26:]))
	extraLen := uint64(LE16(hdr[28:]))
	extraOffset := e.HeaderStart + zipLocalHdrSize + nameLen
	var extra []byte
	if extraLen > 0 {
		extra, err = ReadBytesAt(a.source, extraOffset, int(extraLen))
		if err != nil {
			return 0, nil, err
		}
	}
	dataStart := extraOffset + extraLen
	a.dataStarts[index] = int64(dataStart)
	return dataStart, extra, nil
}

func (a *ZipArchive) DataStart(index int) (uint64, error) {
	if a.dataStarts[index] >= 0 {
		return uint64(a.dataStarts[index]), nil
	}
	ds, _, err := a.readLocalHeader(index)
	return ds, err
}

func (a *ZipArchive) LocalExtra(index int) ([]byte, error) {
	_, extra, err := a.readLocalHeader(index)
	return extra, err
}

func (a *ZipArchive) OpenRaw(index int) (io.Reader, error) {
	ds, err := a.DataStart(index)
	if err != nil {
		return nil, err
	}
	return NewRangeReader(a.source, ds, a.entries[index].CompressedSize), nil
}

type zipEntryReader struct {
	rng          *RangeReader
	inflater     *InflateReader
	expectedCRC  uint32
	expectedSize uint64
	crc          uint32
	produced     uint64
	done         bool
}

func (r *zipEntryReader) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if r.done {
		return 0, io.EOF
	}
	var (
		n   int
		err error
	)
	if r.inflater != nil {
		n, err = r.inflater.Read(p)
	} else {
		n, err = r.rng.Read(p)
	}
	if n > 0 {
		r.produced += uint64(n)
		if r.produced > r.expectedSize {
			return n, NewError("File is larger than its declared uncompressed size")
		}
		r.crc = CRC32(r.crc, p[:n])
	}
	if err == io.EOF {
		if r.inflater == nil && r.rng.Remaining() != 0 {
			return n, NewError("unexpected end of ZIP entry data")
		}
		r.done = true
		if r.produced != r.expectedSize {
			return n, NewError("File is smaller than its declared uncompressed size")
		}
		if r.crc != r.expectedCRC {
			return n, NewError("Invalid checksum")
		}
		if n > 0 {
			return n, nil
		}
		return 0, io.EOF
	}
	if err != nil {
		return n, err
	}
	return n, nil
}

func (r *zipEntryReader) Close() error {
	if r.inflater != nil {
		return r.inflater.Close()
	}
	return nil
}

func (a *ZipArchive) Open(index int) (io.ReadCloser, error) {
	e := a.entries[index]
	if e.Flags&zipFlagEncrypted != 0 {
		return nil, NewError("encrypted ZIP entries are not supported")
	}
	if e.Method != ZipMethodStored && e.Method != ZipMethodDeflated {
		return nil, Errorf("unsupported ZIP compression method %d", e.Method)
	}
	ds, err := a.DataStart(index)
	if err != nil {
		return nil, err
	}
	rng := NewRangeReader(a.source, ds, e.CompressedSize)
	er := &zipEntryReader{
		rng:          rng,
		expectedCRC:  e.CRC32,
		expectedSize: e.Size,
	}
	if e.Method == ZipMethodDeflated && e.CompressedSize != 0 {
		inf, err := NewInflateReader(rng, CompressRaw)
		if err != nil {
			return nil, err
		}
		er.inflater = inf
	}
	return er, nil
}

func (a *ZipArchive) Read(index int, limit int64) ([]byte, error) {
	rc, err := a.Open(index)
	if err != nil {
		return nil, err
	}
	defer rc.Close()
	return ReadToEndLimit(rc, limit)
}

func (a *ZipArchive) ReadByName(name string, limit int64) ([]byte, error) {
	idx, ok := a.Find(name)
	if !ok {
		return nil, Errorf("ZIP entry not found: %s", name)
	}
	return a.Read(idx, limit)
}

// --- ZipWriter ---

type ZipFileOptions struct {
	Method       uint16
	Level        int
	UnixMode     uint32
	Modified     DosDateTime
	LargeFile    bool
	LocalExtra   []byte
	CentralExtra []byte
	Threads      int
}

func DefaultZipFileOptions() ZipFileOptions {
	return ZipFileOptions{
		Method:   ZipMethodDeflated,
		Level:    6,
		UnixMode: 0o644,
		Modified: DefaultDosDateTime(),
	}
}

type zipWriterRecord struct {
	entry     ZipEntry
	largeFile bool
}

type zipActiveEntry struct {
	recordIndex   int
	method        uint16
	largeFile     bool
	uncompressed  uint64
	compressed    uint64
	crc           uint32
	deflateWriter *DeflateWriter
	parallel      *ParallelDeflateWriter
	localExtra    []byte
}

type zipOffsetWriter struct {
	w *ZipWriter
}

func (zw zipOffsetWriter) Write(p []byte) (int, error) {
	n, err := zw.w.file.Write(p)
	zw.w.offset += uint64(n)
	if zw.w.active != nil {
		zw.w.active.compressed += uint64(n)
	}
	return n, err
}

// ZipWriter 写入可 seek 的 ZIP 文件（重写 local header，无 data descriptor，自动 ZIP64）。
type ZipWriter struct {
	file     *os.File
	offset   uint64
	records  []zipWriterRecord
	names    map[string]struct{}
	active   *zipActiveEntry
	finished bool
}

func NewZipWriter(file *os.File) *ZipWriter {
	return &ZipWriter{
		file:  file,
		names: make(map[string]struct{}),
	}
}

func (w *ZipWriter) Offset() uint64 { return w.offset }

func (w *ZipWriter) writeRaw(p []byte) error {
	n, err := w.file.Write(p)
	w.offset += uint64(n)
	return err
}

func (w *ZipWriter) closeActiveEntry() error {
	if w.active == nil {
		return nil
	}
	act := w.active
	if act.deflateWriter != nil {
		if err := act.deflateWriter.Finish(); err != nil {
			w.active = nil
			return err
		}
	}
	if act.parallel != nil {
		if err := act.parallel.Finish(); err != nil {
			w.active = nil
			return err
		}
	}
	w.active = nil
	rec := &w.records[act.recordIndex]
	rec.entry.CRC32 = act.crc
	rec.entry.Size = act.uncompressed
	rec.entry.CompressedSize = act.compressed

	isZip64 := act.largeFile || act.uncompressed >= zip64BytesLimit || act.compressed >= zip64BytesLimit
	if isZip64 {
		rec.entry.VersionNeeded = atLeastVersion(rec.entry.VersionNeeded, 45)
	}

	// 回写 local header
	var hdr [zipLocalHdrSize]byte
	binary.LittleEndian.PutUint32(hdr[0:], zipLocalSig)
	binary.LittleEndian.PutUint16(hdr[4:], rec.entry.VersionNeeded)
	binary.LittleEndian.PutUint16(hdr[6:], rec.entry.Flags)
	binary.LittleEndian.PutUint16(hdr[8:], rec.entry.Method)
	binary.LittleEndian.PutUint16(hdr[10:], rec.entry.Modified.Time)
	binary.LittleEndian.PutUint16(hdr[12:], rec.entry.Modified.Date)
	binary.LittleEndian.PutUint32(hdr[14:], rec.entry.CRC32)
	if isZip64 {
		binary.LittleEndian.PutUint32(hdr[18:], uint32(zip64BytesLimit))
		binary.LittleEndian.PutUint32(hdr[22:], uint32(zip64BytesLimit))
	} else {
		binary.LittleEndian.PutUint32(hdr[18:], uint32(rec.entry.CompressedSize))
		binary.LittleEndian.PutUint32(hdr[22:], uint32(rec.entry.Size))
	}
	binary.LittleEndian.PutUint16(hdr[26:], uint16(len(rec.entry.Name)))
	extraLen := len(act.localExtra)
	if isZip64 {
		extraLen += 20
	}
	binary.LittleEndian.PutUint16(hdr[28:], uint16(extraLen))

	if _, err := w.file.WriteAt(hdr[:], int64(rec.entry.HeaderStart)); err != nil {
		return IOError("patch ZIP local header", err)
	}
	if isZip64 {
		var z64 [20]byte
		binary.LittleEndian.PutUint16(z64[0:], zip64ExtraID)
		binary.LittleEndian.PutUint16(z64[2:], 16)
		binary.LittleEndian.PutUint64(z64[4:], rec.entry.Size)
		binary.LittleEndian.PutUint64(z64[12:], rec.entry.CompressedSize)
		pos := rec.entry.HeaderStart + zipLocalHdrSize + uint64(len(rec.entry.Name))
		if _, err := w.file.WriteAt(z64[:], int64(pos)); err != nil {
			return IOError("patch ZIP64 local extra", err)
		}
	}
	return nil
}

func (w *ZipWriter) StartFile(name string, opts ZipFileOptions) error {
	if w.finished {
		return NewError("ZIP archive already finished")
	}
	if err := w.closeActiveEntry(); err != nil {
		return err
	}
	if _, exists := w.names[name]; exists {
		return Errorf("duplicate ZIP entry name: %s", name)
	}
	if opts.Method != ZipMethodStored && opts.Method != ZipMethodDeflated {
		return Errorf("unsupported ZIP compression method %d", opts.Method)
	}
	mod := opts.Modified
	if mod.Date == 0 && mod.Time == 0 {
		mod = DefaultDosDateTime()
	}
	isDir := len(name) > 0 && name[len(name)-1] == '/'
	mode := opts.UnixMode
	if mode == 0 {
		if isDir {
			mode = 0o755
		} else {
			mode = 0o644
		}
	}
	if mode&0o170000 == 0 {
		if isDir {
			mode |= zipIFDir
		} else {
			mode |= zipIFReg
		}
	}
	flags := uint16(0)
	if isUTF8NonASCII(name) {
		flags |= zipFlagLanguageEncoding
	}
	var verNeeded uint16 = 20
	if opts.LargeFile {
		verNeeded = 45
	}
	localExtra := withoutZip64Extra(opts.LocalExtra)
	centralExtra := withoutZip64Extra(opts.CentralExtra)

	headerStart := w.offset
	entry := ZipEntry{
		Name:               name,
		VersionMadeBy:      (3 << 8) | 46, // Unix, 4.6 (matches zip crate)
		VersionNeeded:      verNeeded,
		Flags:              flags,
		Method:             opts.Method,
		Modified:           mod,
		ExternalAttributes: mode << 16,
		HeaderStart:        headerStart,
		CentralExtra:       centralExtra,
	}

	// 写入占位 local header
	var hdr [zipLocalHdrSize]byte
	binary.LittleEndian.PutUint32(hdr[0:], zipLocalSig)
	binary.LittleEndian.PutUint16(hdr[4:], verNeeded)
	binary.LittleEndian.PutUint16(hdr[6:], flags)
	binary.LittleEndian.PutUint16(hdr[8:], opts.Method)
	binary.LittleEndian.PutUint16(hdr[10:], mod.Time)
	binary.LittleEndian.PutUint16(hdr[12:], mod.Date)
	binary.LittleEndian.PutUint16(hdr[26:], uint16(len(name)))
	extraLen := len(localExtra)
	if opts.LargeFile {
		extraLen += 20
	}
	binary.LittleEndian.PutUint16(hdr[28:], uint16(extraLen))

	if err := w.writeRaw(hdr[:]); err != nil {
		return err
	}
	if err := w.writeRaw([]byte(name)); err != nil {
		return err
	}
	if opts.LargeFile {
		var z64 [20]byte
		binary.LittleEndian.PutUint16(z64[0:], zip64ExtraID)
		binary.LittleEndian.PutUint16(z64[2:], 16)
		if err := w.writeRaw(z64[:]); err != nil {
			return err
		}
	}
	if len(localExtra) > 0 {
		if err := w.writeRaw(localExtra); err != nil {
			return err
		}
	}

	idx := len(w.records)
	w.records = append(w.records, zipWriterRecord{entry: entry, largeFile: opts.LargeFile})
	w.names[name] = struct{}{}

	act := &zipActiveEntry{
		recordIndex: idx,
		method:      opts.Method,
		largeFile:   opts.LargeFile,
		localExtra:  localExtra,
	}
	if opts.Method == ZipMethodDeflated {
		sink := zipOffsetWriter{w: w}
		if opts.Threads > 1 {
			act.parallel = NewParallelDeflateWriter(sink, opts.Level, opts.Threads)
		} else {
			dw, err := NewDeflateWriter(sink, opts.Level, CompressRaw)
			if err != nil {
				return err
			}
			act.deflateWriter = dw
		}
	}
	w.active = act
	return nil
}

func (w *ZipWriter) Write(data []byte) (int, error) {
	if w.active == nil {
		return 0, NewError("no active ZIP entry")
	}
	if len(data) == 0 {
		return 0, nil
	}
	w.active.crc = CRC32(w.active.crc, data)
	w.active.uncompressed += uint64(len(data))
	if w.active.deflateWriter != nil {
		return w.active.deflateWriter.Write(data)
	}
	if w.active.parallel != nil {
		return w.active.parallel.Write(data)
	}
	n, err := w.file.Write(data)
	w.offset += uint64(n)
	w.active.compressed += uint64(n)
	return n, err
}

func (w *ZipWriter) EntryWriter() io.Writer {
	return w
}

func (w *ZipWriter) AddDirectory(name string, opts ZipFileOptions) error {
	if len(name) == 0 || name[len(name)-1] != '/' {
		name += "/"
	}
	opts.Method = ZipMethodStored
	if opts.UnixMode == 0 {
		opts.UnixMode = 0o755
	}
	if err := w.StartFile(name, opts); err != nil {
		return err
	}
	return w.closeActiveEntry()
}

func (w *ZipWriter) RawCopy(src *ZipArchive, index int, newName string) error {
	if w.finished {
		return NewError("ZIP archive already finished")
	}
	if err := w.closeActiveEntry(); err != nil {
		return err
	}
	e := src.Entry(index)
	name := e.Name
	if newName != "" {
		name = newName
	}
	if _, exists := w.names[name]; exists {
		return Errorf("duplicate ZIP entry name: %s", name)
	}
	localExtra, err := src.LocalExtra(index)
	if err != nil {
		return err
	}
	dataStart, err := src.DataStart(index)
	if err != nil {
		return err
	}

	e.Name = name
	e.Flags &^= zipFlagDataDescriptor
	if isUTF8NonASCII(name) {
		e.Flags |= zipFlagLanguageEncoding
	}
	e.HeaderStart = w.offset

	var hdr [zipLocalHdrSize]byte
	binary.LittleEndian.PutUint32(hdr[0:], zipLocalSig)
	binary.LittleEndian.PutUint16(hdr[4:], e.VersionNeeded)
	binary.LittleEndian.PutUint16(hdr[6:], e.Flags)
	binary.LittleEndian.PutUint16(hdr[8:], e.Method)
	binary.LittleEndian.PutUint16(hdr[10:], e.Modified.Time)
	binary.LittleEndian.PutUint16(hdr[12:], e.Modified.Date)
	binary.LittleEndian.PutUint32(hdr[14:], e.CRC32)
	isZip64 := e.Size >= zip64BytesLimit || e.CompressedSize >= zip64BytesLimit
	if isZip64 {
		binary.LittleEndian.PutUint32(hdr[18:], uint32(zip64BytesLimit))
		binary.LittleEndian.PutUint32(hdr[22:], uint32(zip64BytesLimit))
	} else {
		binary.LittleEndian.PutUint32(hdr[18:], uint32(e.CompressedSize))
		binary.LittleEndian.PutUint32(hdr[22:], uint32(e.Size))
	}
	binary.LittleEndian.PutUint16(hdr[26:], uint16(len(name)))
	binary.LittleEndian.PutUint16(hdr[28:], uint16(len(localExtra)))

	if err := w.writeRaw(hdr[:]); err != nil {
		return err
	}
	if err := w.writeRaw([]byte(name)); err != nil {
		return err
	}
	if len(localExtra) > 0 {
		if err := w.writeRaw(localExtra); err != nil {
			return err
		}
	}
	if e.CompressedSize > 0 {
		rng := NewRangeReader(src.Source(), dataStart, e.CompressedSize)
		copied, err := CopyWithContext(context.Background(), w.file, rng)
		w.offset += copied
		if err != nil {
			return err
		}
	}

	w.records = append(w.records, zipWriterRecord{entry: e, largeFile: isZip64})
	w.names[name] = struct{}{}
	return nil
}

func (w *ZipWriter) Finish(comment string) error {
	if w.finished {
		return NewError("ZIP archive already finished")
	}
	if err := w.closeActiveEntry(); err != nil {
		return err
	}
	w.finished = true

	cdStart := w.offset
	var cdBuf bytes.Buffer
	needZip64End := len(w.records) >= int(zip64EntryLimit) || cdStart >= zip64BytesLimit

	for _, rec := range w.records {
		e := rec.entry
		needSizes := rec.largeFile || e.Size >= zip64BytesLimit || e.CompressedSize >= zip64BytesLimit
		needOffset := e.HeaderStart != 0 && e.HeaderStart >= zip64BytesLimit
		if needSizes || needOffset {
			e.VersionNeeded = atLeastVersion(e.VersionNeeded, 45)
			needZip64End = true
		}

		var extra bytes.Buffer
		if len(e.CentralExtra) > 0 {
			extra.Write(e.CentralExtra)
		}
		if needSizes || needOffset {
			var fsz uint16
			if needSizes {
				fsz += 16
			}
			if needOffset {
				fsz += 8
			}
			_ = binary.Write(&extra, binary.LittleEndian, zip64ExtraID)
			_ = binary.Write(&extra, binary.LittleEndian, fsz)
			if needSizes {
				_ = binary.Write(&extra, binary.LittleEndian, e.Size)
				_ = binary.Write(&extra, binary.LittleEndian, e.CompressedSize)
			}
			if needOffset {
				_ = binary.Write(&extra, binary.LittleEndian, e.HeaderStart)
			}
		}

		var hdr [zipCentralHdrSize]byte
		binary.LittleEndian.PutUint32(hdr[0:], zipCentralSig)
		binary.LittleEndian.PutUint16(hdr[4:], e.VersionMadeBy)
		binary.LittleEndian.PutUint16(hdr[6:], e.VersionNeeded)
		binary.LittleEndian.PutUint16(hdr[8:], e.Flags)
		binary.LittleEndian.PutUint16(hdr[10:], e.Method)
		binary.LittleEndian.PutUint16(hdr[12:], e.Modified.Time)
		binary.LittleEndian.PutUint16(hdr[14:], e.Modified.Date)
		binary.LittleEndian.PutUint32(hdr[16:], e.CRC32)
		if needSizes {
			binary.LittleEndian.PutUint32(hdr[20:], uint32(zip64BytesLimit))
			binary.LittleEndian.PutUint32(hdr[24:], uint32(zip64BytesLimit))
		} else {
			binary.LittleEndian.PutUint32(hdr[20:], uint32(e.CompressedSize))
			binary.LittleEndian.PutUint32(hdr[24:], uint32(e.Size))
		}
		binary.LittleEndian.PutUint16(hdr[28:], uint16(len(e.Name)))
		binary.LittleEndian.PutUint16(hdr[30:], uint16(extra.Len()))
		binary.LittleEndian.PutUint16(hdr[32:], uint16(len(e.Comment)))
		binary.LittleEndian.PutUint16(hdr[34:], uint16(e.DiskStart))
		binary.LittleEndian.PutUint16(hdr[36:], e.InternalAttributes)
		binary.LittleEndian.PutUint32(hdr[38:], e.ExternalAttributes)
		if needOffset {
			binary.LittleEndian.PutUint32(hdr[42:], uint32(zip64BytesLimit))
		} else {
			binary.LittleEndian.PutUint32(hdr[42:], uint32(e.HeaderStart))
		}

		cdBuf.Write(hdr[:])
		cdBuf.WriteString(e.Name)
		cdBuf.Write(extra.Bytes())
		cdBuf.Write(e.Comment)
	}

	cdSize := uint64(cdBuf.Len())
	if cdSize >= zip64BytesLimit {
		needZip64End = true
	}
	if err := w.writeRaw(cdBuf.Bytes()); err != nil {
		return err
	}

	if needZip64End {
		end64Offset := w.offset
		var end64 [zipEnd64MinSize]byte
		binary.LittleEndian.PutUint32(end64[0:], zipEnd64Sig)
		binary.LittleEndian.PutUint64(end64[4:], zipEnd64MinSize-12)
		binary.LittleEndian.PutUint16(end64[12:], 46)
		binary.LittleEndian.PutUint16(end64[14:], 45)
		binary.LittleEndian.PutUint64(end64[24:], uint64(len(w.records)))
		binary.LittleEndian.PutUint64(end64[32:], uint64(len(w.records)))
		binary.LittleEndian.PutUint64(end64[40:], cdSize)
		binary.LittleEndian.PutUint64(end64[48:], cdStart)
		if err := w.writeRaw(end64[:]); err != nil {
			return err
		}

		var loc [zipLocatorSize]byte
		binary.LittleEndian.PutUint32(loc[0:], zipLocator64Sig)
		binary.LittleEndian.PutUint64(loc[8:], end64Offset)
		binary.LittleEndian.PutUint32(loc[16:], 1)
		if err := w.writeRaw(loc[:]); err != nil {
			return err
		}
	}

	var eocd [zipEndSize]byte
	binary.LittleEndian.PutUint32(eocd[0:], zipEndSig)
	if len(w.records) >= int(zip64EntryLimit) {
		binary.LittleEndian.PutUint16(eocd[8:], uint16(zip64EntryLimit))
		binary.LittleEndian.PutUint16(eocd[10:], uint16(zip64EntryLimit))
	} else {
		binary.LittleEndian.PutUint16(eocd[8:], uint16(len(w.records)))
		binary.LittleEndian.PutUint16(eocd[10:], uint16(len(w.records)))
	}
	if cdSize >= zip64BytesLimit {
		binary.LittleEndian.PutUint32(eocd[12:], uint32(zip64BytesLimit))
	} else {
		binary.LittleEndian.PutUint32(eocd[12:], uint32(cdSize))
	}
	if cdStart >= zip64BytesLimit {
		binary.LittleEndian.PutUint32(eocd[16:], uint32(zip64BytesLimit))
	} else {
		binary.LittleEndian.PutUint32(eocd[16:], uint32(cdStart))
	}
	binary.LittleEndian.PutUint16(eocd[20:], uint16(len(comment)))
	if err := w.writeRaw(eocd[:]); err != nil {
		return err
	}
	if len(comment) > 0 {
		if err := w.writeRaw([]byte(comment)); err != nil {
			return err
		}
	}
	return nil
}
