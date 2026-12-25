package store

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"hash"
	"io"
	"math"
	"os"
	"strconv"
	"strings"

	"iosstore/core"
)

// ResumeCheckpoint 记录断点续传校验信息。
type ResumeCheckpoint struct {
	Identity  string
	Validator string
	Total     *uint64
	Length    uint64
	Digest    string
}

// RangePlan 描述 HTTP 下载响应的写入偏移与长度计划。
type RangePlan struct {
	Complete     bool
	CompleteSize uint64
	Offset       uint64
	Length       *uint64
	Total        *uint64
}

// ResumeCheckpointPath 返回 "<package>.resume.json"。
func ResumeCheckpointPath(pkg string) string {
	return pkg + ".resume.json"
}

// ResumeIdentity 计算 sha256(le64(len(scope)) || scope || urlWithoutQuery) 的小写 hex。
func ResumeIdentity(scope, rawURL string) string {
	if idx := strings.IndexAny(rawURL, "?#"); idx >= 0 {
		rawURL = rawURL[:idx]
	}
	h := sha256.New()
	var lenBuf [8]byte
	binary.LittleEndian.PutUint64(lenBuf[:], uint64(len(scope)))
	h.Write(lenBuf[:])
	h.Write([]byte(scope))
	h.Write([]byte(rawURL))
	return hex.EncodeToString(h.Sum(nil))
}

func headerTextValid(val string) bool {
	for i := 0; i < len(val); i++ {
		b := val[i]
		if !((b >= 0x20 && b < 0x7f) || b == '\t') {
			return false
		}
	}
	return true
}

func requirePackageHeader(headers core.Headers, name string) (string, error) {
	v, ok := headers.Get(name)
	if !ok {
		return "", core.NewError("missing package response header")
	}
	if !headerTextValid(v) {
		return "", core.NewError("failed to convert header to a str").Context("invalid package response header")
	}
	return v, nil
}

func contentRangeValue(header string) (string, error) {
	space := strings.IndexByte(header, ' ')
	if space < 0 || !core.IEquals(header[:space], "bytes") {
		return "", core.NewError("invalid package Content-Range unit")
	}
	return header[space+1:], nil
}

// ResumeValidator 优先返回带引号的 ETag，否则返回 Last-Modified。
func ResumeValidator(headers core.Headers) (string, bool) {
	var val string
	if etag, ok := headers.Get("ETag"); ok && len(etag) >= 2 && headerTextValid(etag) &&
		strings.HasPrefix(etag, `"`) && strings.HasSuffix(etag, `"`) {
		val = etag
	} else if mod, ok := headers.Get("Last-Modified"); ok && headerTextValid(mod) {
		val = mod
	}
	if val == "" {
		return "", false
	}
	return val, true
}

func sha256HexOf(h hash.Hash) string {
	return hex.EncodeToString(h.Sum(nil))
}

func digestFile(ctx context.Context, pkg string) (uint64, hash.Hash, error) {
	f, err := os.Open(pkg)
	if err != nil {
		return 0, nil, core.IOError("open "+pkg, err)
	}
	defer f.Close()
	h := sha256.New()
	var length uint64
	buf := make([]byte, 64*1024)
	for {
		if err := core.CheckOp(ctx); err != nil {
			return 0, nil, err
		}
		n, rErr := f.Read(buf)
		if n > 0 {
			h.Write(buf[:n])
			length += uint64(n)
		}
		if rErr == io.EOF {
			break
		}
		if rErr != nil {
			return 0, nil, core.IOError("read "+pkg, rErr)
		}
	}
	return length, h, nil
}

// LoadResumeCheckpoint 加载并校验与本地部分文件摘要一致的续传检查点。
func LoadResumeCheckpoint(ctx context.Context, pkg, identity string) (*ResumeCheckpoint, hash.Hash, bool, error) {
	sidecar := ResumeCheckpointPath(pkg)
	meta, err := core.LstatFile(sidecar)
	if err != nil || meta == nil || !meta.IsFile() || meta.Size > 4096 {
		return nil, nil, false, nil
	}
	data, err := os.ReadFile(sidecar)
	if err != nil {
		return nil, nil, false, nil
	}
	val, err := core.ParseJSON(string(data))
	if err != nil || !val.IsObject() {
		return nil, nil, false, nil
	}
	schema, err := JSONRequiredU64(val, "schema")
	if err != nil || schema > math.MaxUint32 {
		return nil, nil, false, nil
	}
	idStr, err := JSONRequiredString(val, "identity")
	if err != nil {
		return nil, nil, false, nil
	}
	validator, err := JSONRequiredString(val, "validator")
	if err != nil {
		return nil, nil, false, nil
	}
	var total *uint64
	if tVal, ok := jsonGet(val, "total"); ok && !tVal.IsNull() {
		parsed, ok := tVal.AsU64()
		if !ok {
			return nil, nil, false, nil
		}
		total = &parsed
	}
	length, err := JSONRequiredU64(val, "length")
	if err != nil {
		return nil, nil, false, nil
	}
	digest, err := JSONRequiredString(val, "digest")
	if err != nil {
		return nil, nil, false, nil
	}
	if schema != 1 || idStr != identity || validator == "" {
		return nil, nil, false, nil
	}
	actualLen, h, err := digestFile(ctx, pkg)
	if err != nil {
		return nil, nil, false, err
	}
	if actualLen != length || sha256HexOf(h) != digest {
		return nil, nil, false, nil
	}
	return &ResumeCheckpoint{
		Identity:  idStr,
		Validator: validator,
		Total:     total,
		Length:    length,
		Digest:    digest,
	}, h, true, nil
}

// SaveResumeCheckpoint 保存或移除断点续传检查点文件。
func SaveResumeCheckpoint(pkg, identity string, validator string, hasValidator bool, length uint64, total *uint64, h hash.Hash) error {
	sidecar := ResumeCheckpointPath(pkg)
	if !hasValidator {
		_, err := core.RemoveFile(sidecar)
		return err
	}
	totalJSON := "null"
	if total != nil {
		totalJSON = strconv.FormatUint(*total, 10)
	}
	record := fmt.Sprintf(`{"schema":1,"identity":%s,"validator":%s,"total":%s,"length":%d,"digest":%s}`+"\n",
		core.JSONQuote(identity), core.JSONQuote(validator), totalJSON, length, core.JSONQuote(sha256HexOf(h)))
	return core.WriteFileAtomic(sidecar, []byte(record), 0o644)
}

// ResponseRangeHeaders 根据 HTTP 状态码与 Range/Content-Range 头计算下载计划。
func ResponseRangeHeaders(status int, headers core.Headers, localSize uint64) (RangePlan, error) {
	var contentLen *uint64
	if val, ok := headers.Get("Content-Length"); ok {
		if !headerTextValid(val) {
			return RangePlan{}, core.NewError("failed to convert header to a str").Context("invalid package Content-Length")
		}
		parsed, err := RequireU64(val, "invalid package Content-Length")
		if err != nil {
			return RangePlan{}, err
		}
		contentLen = &parsed
	}
	var plan RangePlan
	switch status {
	case 200:
		plan.Offset = 0
		plan.Length = contentLen
		plan.Total = contentLen
		return plan, nil
	case 206:
		raw, err := requirePackageHeader(headers, "Content-Range")
		if err != nil {
			return RangePlan{}, err
		}
		span, err := contentRangeValue(raw)
		if err != nil {
			return RangePlan{}, err
		}
		slash := strings.IndexByte(span, '/')
		if slash < 0 {
			return RangePlan{}, core.NewError("invalid package Content-Range total")
		}
		bounds := span[:slash]
		totalText := span[slash+1:]
		dash := strings.IndexByte(bounds, '-')
		if dash < 0 {
			return RangePlan{}, core.NewError("invalid package Content-Range bounds")
		}
		start, err := RequireU64(bounds[:dash], "invalid package range start")
		if err != nil {
			return RangePlan{}, err
		}
		end, err := RequireU64(bounds[dash+1:], "invalid package range end")
		if err != nil {
			return RangePlan{}, err
		}
		total, err := RequireU64(totalText, "invalid package range total")
		if err != nil {
			return RangePlan{}, err
		}
		if start != localSize || end < start || end >= total {
			return RangePlan{}, core.NewError("package Content-Range does not match partial file")
		}
		length := end - start + 1
		if contentLen != nil && *contentLen != length {
			return RangePlan{}, core.NewError("package Content-Length does not match Content-Range")
		}
		plan.Offset = start
		plan.Length = &length
		plan.Total = &total
		return plan, nil
	case 416:
		raw, err := requirePackageHeader(headers, "Content-Range")
		if err != nil {
			return RangePlan{}, err
		}
		val, err := contentRangeValue(raw)
		if err != nil {
			return RangePlan{}, err
		}
		if val != fmt.Sprintf("*/%d", localSize) {
			return RangePlan{}, core.NewError("rejected package range does not match partial file")
		}
		plan.Complete = true
		plan.CompleteSize = localSize
		return plan, nil
	default:
		return RangePlan{}, core.Errorf("unexpected package download status: %d", status)
	}
}

func openPartialFile(dest string) (*os.File, error) {
	f, err := os.OpenFile(dest, os.O_RDWR|os.O_CREATE, 0o644)
	if err != nil {
		return nil, core.IOError("open "+dest, err).Context("open partial package")
	}
	return f, nil
}

func downloadCancellable(ctx context.Context, transport *Transport, urlText, dest string) (uint64, error) {
	if err := core.CheckOp(ctx); err != nil {
		return 0, err
	}
	identity := ""
	hasIdentity := false
	if scope, ok := core.TransferIdentityFromContext(ctx); ok {
		identity = ResumeIdentity(scope, urlText)
		hasIdentity = true
	}
	u, err := core.ParseURL(urlText)
	if err != nil {
		return 0, core.ToError(err).Context("invalid package URL")
	}
	if u.Scheme() != "http" && u.Scheme() != "https" {
		return 0, core.NewError("package URL must use HTTP or HTTPS")
	}
	if hasIdentity {
		meta, err := core.LstatFile(dest)
		if err == nil && meta != nil && !meta.IsFile() {
			return 0, core.NewError("partial package must be a regular file")
		}
	}
	file, err := openPartialFile(dest)
	if err != nil {
		return 0, err
	}
	defer file.Close()

	var (
		cp      *ResumeCheckpoint
		cpHash  hash.Hash
		hasCP   bool
	)
	if hasIdentity {
		cp, cpHash, hasCP, err = LoadResumeCheckpoint(ctx, dest, identity)
		if err != nil {
			return 0, err
		}
	}
	fi, err := file.Stat()
	if err != nil {
		return 0, core.IOError("stat "+dest, err)
	}
	actualSize := uint64(fi.Size())
	localSize := uint64(0)
	if !hasIdentity || hasCP {
		localSize = actualSize
	}
	var hdr core.Headers
	hdr.Set("Accept-Encoding", "identity")
	hdr.Set("Range", fmt.Sprintf("bytes=%d-", localSize))
	if hasCP {
		if !ValidHeaderValue(cp.Validator) {
			return 0, core.NewError("failed to parse header value")
		}
		hdr.Set("If-Range", cp.Validator)
	}
	resp, err := transport.StreamGet(ctx, u, hdr, 0, false, true)
	if err != nil {
		return 0, err
	}
	defer resp.Close()

	validator, hasValidator := ResumeValidator(resp.Headers)
	if hasCP && resp.Status != 200 && (!hasValidator || validator != cp.Validator) {
		_, _ = core.RemoveFile(ResumeCheckpointPath(dest))
		return 0, core.NewError("package validator changed; restart the transfer")
	}
	plan, err := ResponseRangeHeaders(resp.Status, resp.Headers, localSize)
	if err != nil {
		return 0, err
	}
	if plan.Complete {
		if hasIdentity && !hasCP {
			return 0, core.NewError("cannot accept completed transfer without a verified checkpoint")
		}
		if hasCP && cp.Total != nil && *cp.Total != plan.CompleteSize {
			_, _ = core.RemoveFile(ResumeCheckpointPath(dest))
			return 0, core.NewError("completed package length changed; restart the transfer")
		}
		return plan.CompleteSize, nil
	}
	offset := plan.Offset
	if resp.Status == 206 && hasCP && cp.Total != nil && (plan.Total == nil || *cp.Total != *plan.Total) {
		_, _ = core.RemoveFile(ResumeCheckpointPath(dest))
		return 0, core.NewError("package total length changed; restart the transfer")
	}
	if err := core.CheckOp(ctx); err != nil {
		return 0, err
	}
	h := sha256.New()
	if offset != 0 && hasCP {
		h = cpHash
	}
	if offset == 0 {
		if err := file.Truncate(0); err != nil {
			return 0, core.IOError("truncate "+dest, err)
		}
	}
	if _, err := file.Seek(int64(offset), io.SeekStart); err != nil {
		return 0, core.IOError("seek "+dest, err)
	}
	var written uint64
	core.ReportProgress(ctx, core.StageDownloading, offset, plan.Total)
	var transferErr error
	buf := make([]byte, 64*1024)
	for {
		n, rErr := resp.Read(buf)
		if n > 0 {
			if err := core.CheckOp(ctx); err != nil {
				transferErr = err
				break
			}
			if plan.Length != nil && uint64(n) > *plan.Length-written {
				transferErr = core.NewError("package download exceeds the advertised range")
				break
			}
			if _, wErr := file.Write(buf[:n]); wErr != nil {
				transferErr = core.IOError("write "+dest, wErr)
				break
			}
			h.Write(buf[:n])
			written += uint64(n)
			core.ReportProgress(ctx, core.StageDownloading, offset+written, plan.Total)
		}
		if rErr == io.EOF {
			break
		}
		if rErr != nil {
			transferErr = rErr
			break
		}
	}
	_ = file.Sync()
	var cpErr error
	if hasIdentity {
		cpErr = SaveResumeCheckpoint(dest, identity, validator, hasValidator, offset+written, plan.Total, h)
	}
	if transferErr != nil {
		return 0, transferErr
	}
	if cpErr != nil {
		return 0, cpErr
	}
	if (plan.Length != nil && written != *plan.Length) || (plan.Total != nil && offset+written != *plan.Total) {
		return 0, core.NewError("package download is incomplete")
	}
	return offset + written, nil
}

func downloadPlain(ctx context.Context, transport *Transport, urlText, dest string) (uint64, error) {
	if err := core.CheckOp(ctx); err != nil {
		return 0, err
	}
	u, err := core.ParseURL(urlText)
	if err != nil {
		return 0, core.ToError(err).Context("invalid package URL")
	}
	if u.Scheme() != "https" && u.Scheme() != "http" {
		return 0, core.NewError("package URL must use HTTP or HTTPS")
	}
	file, err := openPartialFile(dest)
	if err != nil {
		return 0, err
	}
	defer file.Close()
	fi, err := file.Stat()
	if err != nil {
		return 0, core.IOError("stat "+dest, err)
	}
	localSize := uint64(fi.Size())
	var hdr core.Headers
	hdr.Set("Accept-Encoding", "identity")
	hdr.Set("Range", fmt.Sprintf("bytes=%d-", localSize))
	resp, err := transport.StreamGet(ctx, u, hdr, 0, false, false)
	if err != nil {
		return 0, err
	}
	defer resp.Close()
	plan, err := ResponseRangeHeaders(resp.Status, resp.Headers, localSize)
	if err != nil {
		return 0, err
	}
	if plan.Complete {
		s := plan.CompleteSize
		core.ReportProgress(ctx, core.StageDownloading, s, &s)
		return s, nil
	}
	if resp.Status == 200 {
		if err := file.Truncate(0); err != nil {
			return 0, core.IOError("restart package download", err)
		}
	}
	if _, err := file.Seek(int64(plan.Offset), io.SeekStart); err != nil {
		return 0, core.IOError("seek partial package", err)
	}
	core.ReportProgress(ctx, core.StageDownloading, plan.Offset, plan.Total)
	var written uint64
	buf := make([]byte, 64*1024)
	for {
		if err := core.CheckOp(ctx); err != nil {
			return 0, err
		}
		want := len(buf)
		if plan.Length != nil {
			rem := *plan.Length - written
			if rem == 0 {
				break
			}
			if uint64(want) > rem {
				want = int(rem)
			}
		}
		n, rErr := resp.Read(buf[:want])
		if err := core.CheckOp(ctx); err != nil {
			return 0, err
		}
		if n > 0 {
			if _, wErr := file.Write(buf[:n]); wErr != nil {
				return 0, core.IOError("write package download", wErr)
			}
			written += uint64(n)
			core.ReportProgress(ctx, core.StageDownloading, plan.Offset+written, plan.Total)
		}
		if rErr == io.EOF {
			break
		}
		if rErr != nil {
			return 0, core.ToError(rErr).Context("read package download")
		}
	}
	if (plan.Length != nil && written != *plan.Length) || (plan.Total != nil && plan.Offset+written != *plan.Total) {
		return 0, core.NewError("package download is incomplete")
	}
	return plan.Offset + written, nil
}

// DownloadFileWithTransport 使用指定 Transport 将 URL 下载到本地文件（支持断点续传）。
func DownloadFileWithTransport(ctx context.Context, transport *Transport, urlText, dest string) (uint64, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if core.OperationFromContext(ctx) != nil {
		return downloadCancellable(ctx, transport, urlText, dest)
	}
	return downloadPlain(ctx, transport, urlText, dest)
}

// DownloadFile 使用无 Cookie Transport 将 URL 下载到本地文件。
func DownloadFile(ctx context.Context, urlText, dest string) (uint64, error) {
	return DownloadFileWithTransport(ctx, NewTransport(), urlText, dest)
}
