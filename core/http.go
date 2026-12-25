package core

import (
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

// HeaderItem 表示有序的 HTTP 头键值对。
type HeaderItem struct {
	Name  string
	Value string
}

// Headers 是有序、ASCII 大小写不敏感的多值 HTTP 头集合。
type Headers struct {
	items []HeaderItem
}

func (h *Headers) Set(name, value string) {
	h.Remove(name)
	h.items = append(h.items, HeaderItem{Name: name, Value: value})
}

func (h *Headers) Add(name, value string) {
	h.items = append(h.items, HeaderItem{Name: name, Value: value})
}

func (h *Headers) Remove(name string) {
	n := 0
	for _, it := range h.items {
		if !IEquals(it.Name, name) {
			h.items[n] = it
			n++
		}
	}
	h.items = h.items[:n]
}

func (h *Headers) Contains(name string) bool {
	for _, it := range h.items {
		if IEquals(it.Name, name) {
			return true
		}
	}
	return false
}

func (h *Headers) Get(name string) (string, bool) {
	for _, it := range h.items {
		if IEquals(it.Name, name) {
			return it.Value, true
		}
	}
	return "", false
}

func (h *Headers) GetAll(name string) []string {
	var vals []string
	for _, it := range h.items {
		if IEquals(it.Name, name) {
			vals = append(vals, it.Value)
		}
	}
	return vals
}

func (h *Headers) Items() []HeaderItem {
	return append([]HeaderItem(nil), h.items...)
}

func (h *Headers) Empty() bool {
	return len(h.items) == 0
}

// HTTPRequest 表示一次 HTTP 请求参数。
type HTTPRequest struct {
	Method          string
	URL             string
	Headers         Headers
	Body            []byte
	HasBody         bool
	FollowRedirects bool
	Timeout         time.Duration
	ConnectTimeout  time.Duration
	ReadTimeout     time.Duration
	Decompress      bool
}

func NewHTTPGetRequest(url string) HTTPRequest {
	return HTTPRequest{
		Method:          "GET",
		URL:             url,
		FollowRedirects: true,
		ConnectTimeout:  15 * time.Second,
		ReadTimeout:     60 * time.Second,
		Decompress:      true,
	}
}

// HTTPResponse 表示完整读取到内存的 HTTP 响应。
type HTTPResponse struct {
	Status        int
	URL           string
	Headers       Headers
	Body          []byte
	ContentLength int64
}

func (r *HTTPResponse) Header(name string) (string, bool) { return r.Headers.Get(name) }
func (r *HTTPResponse) HeaderAll(name string) []string    { return r.Headers.GetAll(name) }
func (r *HTTPResponse) Success() bool                     { return r.Status >= 200 && r.Status < 300 }

// HTTPStreamResponse 表示流式 HTTP 响应。
type HTTPStreamResponse struct {
	Status        int
	URL           string
	Headers       Headers
	ContentLength int64
	reader        io.Reader
	closeFn       func() error
	cancelFn      func()
	closeOnce     sync.Once
}

func (s *HTTPStreamResponse) Header(name string) (string, bool) { return s.Headers.Get(name) }

func (s *HTTPStreamResponse) Read(p []byte) (int, error) {
	if s.reader == nil {
		return 0, io.EOF
	}
	n, err := s.reader.Read(p)
	if n > 0 {
		AddBytesReceived(uint64(n))
	}
	if err != nil && err != io.EOF {
		return n, classifyNetworkError(err)
	}
	return n, err
}

func (s *HTTPStreamResponse) Cancel() {
	if s.cancelFn != nil {
		s.cancelFn()
	}
}

func (s *HTTPStreamResponse) Close() error {
	var err error
	s.closeOnce.Do(func() {
		if s.closeFn != nil {
			err = s.closeFn()
		}
	})
	return err
}

// HTTPClient 是纯 Go HTTP 客户端接口。
type HTTPClient interface {
	Send(ctx context.Context, req HTTPRequest, maxBody int64) (*HTTPResponse, error)
	Open(ctx context.Context, req HTTPRequest) (*HTTPStreamResponse, error)
}

var (
	httpClientMu  sync.RWMutex
	defaultClient HTTPClient
	bytesRecv     atomic.Uint64
)

func SetHTTPClient(c HTTPClient) {
	httpClientMu.Lock()
	defaultClient = c
	httpClientMu.Unlock()
}

func DefaultHTTPClient() (HTTPClient, error) {
	httpClientMu.RLock()
	defer httpClientMu.RUnlock()
	if defaultClient == nil {
		return nil, NewError("no HTTP client is installed")
	}
	return defaultClient, nil
}

func HasHTTPClient() bool {
	httpClientMu.RLock()
	defer httpClientMu.RUnlock()
	return defaultClient != nil
}

func HTTPSend(ctx context.Context, req HTTPRequest, maxBody int64) (*HTTPResponse, error) {
	c, err := DefaultHTTPClient()
	if err != nil {
		return nil, err
	}
	return c.Send(ctx, req, maxBody)
}

func HTTPOpen(ctx context.Context, req HTTPRequest) (*HTTPStreamResponse, error) {
	c, err := DefaultHTTPClient()
	if err != nil {
		return nil, err
	}
	return c.Open(ctx, req)
}

func BytesReceived() uint64         { return bytesRecv.Load() }
func AddBytesReceived(count uint64) { bytesRecv.Add(count) }

// ContentRange 表示解析后的 HTTP Content-Range 头。
type ContentRange struct {
	Start uint64
	End   uint64
	Total uint64
}

func ParseContentRange(value string) (ContentRange, error) {
	slash := strings.IndexByte(value, '/')
	if slash < 0 {
		return ContentRange{}, NewError("invalid Content-Range")
	}
	total, ok := ParseU64(value[slash+1:])
	if !ok {
		return ContentRange{}, NewError("invalid Content-Range total")
	}
	rng := value[:slash]
	if !strings.HasPrefix(rng, "bytes ") {
		return ContentRange{}, NewError("invalid Content-Range unit")
	}
	span := rng[6:]
	dash := strings.IndexByte(span, '-')
	if dash < 0 {
		return ContentRange{}, NewError("invalid Content-Range span")
	}
	start, ok1 := ParseU64(span[:dash])
	if !ok1 {
		return ContentRange{}, NewError("invalid Content-Range start")
	}
	end, ok2 := ParseU64(span[dash+1:])
	if !ok2 {
		return ContentRange{}, NewError("invalid Content-Range end")
	}
	if total == 0 || end < start || end >= total {
		return ContentRange{}, Errorf("invalid Content-Range %q", value)
	}
	return ContentRange{Start: start, End: end, Total: total}, nil
}

// NetworkError 构造带 ErrorKindNetwork 与 "network" 字段的错误。
func NetworkError(message, flavor string) *Error {
	if flavor == "" {
		flavor = "other"
	}
	return NewErrorKind(ErrorKindNetwork, message).Set("network", flavor)
}

func classifyNetworkError(err error) error {
	if err == nil {
		return nil
	}
	var ce *Error
	if errors.As(err, &ce) && (ce.HasKind(ErrorKindCancelled) || ce.HasKind(ErrorKindNetwork)) {
		return ce
	}
	if errors.Is(err, context.Canceled) {
		return NewCancelledError()
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return NetworkError(err.Error(), "timeout")
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return NetworkError(err.Error(), "timeout")
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return NetworkError(err.Error(), "eof")
	}
	if errors.Is(err, syscall.ECONNRESET) {
		return NetworkError(err.Error(), "reset")
	}
	if errors.Is(err, syscall.EPIPE) {
		return NetworkError(err.Error(), "broken_pipe")
	}
	msg := LowerASCII(err.Error())
	switch {
	case strings.Contains(msg, "timeout") || strings.Contains(msg, "deadline"):
		return NetworkError(err.Error(), "timeout")
	case strings.Contains(msg, "connection reset"):
		return NetworkError(err.Error(), "reset")
	case strings.Contains(msg, "broken pipe"):
		return NetworkError(err.Error(), "broken_pipe")
	case strings.Contains(msg, "eof"):
		return NetworkError(err.Error(), "eof")
	default:
		return NetworkError(err.Error(), "other")
	}
}

// GoHTTPClient 基于 Go 标准库 net/http 的纯 Go HTTPClient 实现（无 CookieJar）。
type GoHTTPClient struct {
	Transport http.RoundTripper
}

func NewGoHTTPClient() *GoHTTPClient {
	return &GoHTTPClient{}
}

func (c *GoHTTPClient) Open(ctx context.Context, req HTTPRequest) (*HTTPStreamResponse, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := CheckOp(ctx); err != nil {
		return nil, err
	}
	reqCtx, cancel := context.WithCancel(ctx)
	if req.Timeout > 0 {
		var tCancel context.CancelFunc
		reqCtx, tCancel = context.WithTimeout(reqCtx, req.Timeout)
		origCancel := cancel
		cancel = func() {
			tCancel()
			origCancel()
		}
	}

	var hookToken uint64
	op := OperationFromContext(ctx)
	if op != nil {
		hookToken = op.AddCancelHook(cancel)
	}

	method := req.Method
	if method == "" {
		method = "GET"
	}
	var bodyReader io.Reader
	if req.HasBody {
		bodyReader = bytes.NewReader(req.Body)
	}
	httpReq, err := http.NewRequestWithContext(reqCtx, method, req.URL, bodyReader)
	if err != nil {
		if op != nil {
			op.RemoveCancelHook(hookToken)
		}
		cancel()
		return nil, NetworkError(err.Error(), "other")
	}

	for _, it := range req.Headers.items {
		if req.Decompress && IEquals(it.Name, "Accept-Encoding") {
			continue
		}
		httpReq.Header.Add(it.Name, it.Value)
	}
	if req.Decompress {
		httpReq.Header.Set("Accept-Encoding", "gzip, deflate")
	} else if !req.Headers.Contains("Accept-Encoding") {
		httpReq.Header.Set("Accept-Encoding", "identity")
	}

	connectTimeout := req.ConnectTimeout
	if connectTimeout <= 0 {
		connectTimeout = 15 * time.Second
	}
	readTimeout := req.ReadTimeout
	if readTimeout <= 0 {
		readTimeout = 60 * time.Second
	}

	rt := c.Transport
	if rt == nil {
		rt = &http.Transport{
			Proxy: http.ProxyFromEnvironment,
			DialContext: (&net.Dialer{
				Timeout:   connectTimeout,
				KeepAlive: 30 * time.Second,
			}).DialContext,
			TLSHandshakeTimeout:   connectTimeout,
			ResponseHeaderTimeout: readTimeout,
			DisableCompression:    true, // 我们显式处理 gzip/deflate
		}
	}

	hc := &http.Client{
		Transport: rt,
		Jar:       nil, // 不保存 cookies，由上层 Store 传输层维护
		CheckRedirect: func(next *http.Request, via []*http.Request) error {
			if !req.FollowRedirects {
				return http.ErrUseLastResponse
			}
			if len(via) >= 10 {
				return NewError("too many redirects")
			}
			prev := via[len(via)-1]
			if prev.URL != nil && next.URL != nil &&
				IEquals(prev.URL.Scheme, "https") && IEquals(next.URL.Scheme, "http") {
				return NewError("refusing HTTPS to HTTP redirect downgrade")
			}
			return nil
		},
	}

	if p := os.Getenv("IOSSTORE_DIAG_FILE"); p != "" {
		if dump, derr := httputil.DumpRequestOut(httpReq, true); derr == nil {
			_ = appendFileFile(p, dump)
		}
	}
	resp, err := hc.Do(httpReq)
	if p := os.Getenv("IOSSTORE_DIAG_FILE"); p != "" && err == nil && resp != nil {
		if dump, derr := httputil.DumpResponse(resp, false); derr == nil {
			_ = appendFileFile(p, append([]byte("\n===RESP===\n"), dump...))
		}
	}
	if err != nil {
		if op != nil {
			op.RemoveCancelHook(hookToken)
		}
		cancel()
		if op != nil && op.IsCancelled() {
			return nil, NewCancelledError()
		}
		return nil, classifyNetworkError(err)
	}

	var headers Headers
	for k, vals := range resp.Header {
		for _, v := range vals {
			headers.Add(k, v)
		}
	}

	finalURL := req.URL
	if resp.Request != nil && resp.Request.URL != nil {
		finalURL = resp.Request.URL.String()
	}

	bodyStream := io.Reader(resp.Body)
	var extraClose func() error
	if req.Decompress {
		enc := LowerASCII(TrimASCII(resp.Header.Get("Content-Encoding")))
		switch enc {
		case "gzip":
			gz, gerr := gzip.NewReader(resp.Body)
			if gerr != nil {
				_ = resp.Body.Close()
				if op != nil {
					op.RemoveCancelHook(hookToken)
				}
				cancel()
				return nil, NetworkError(gerr.Error(), "other")
			}
			bodyStream = gz
			extraClose = gz.Close
		case "deflate":
			zr, zerr := zlib.NewReader(resp.Body)
			if zerr != nil {
				_ = resp.Body.Close()
				if op != nil {
					op.RemoveCancelHook(hookToken)
				}
				cancel()
				return nil, NetworkError(zerr.Error(), "other")
			}
			bodyStream = zr
			extraClose = zr.Close
		}
	}

	return &HTTPStreamResponse{
		Status:        resp.StatusCode,
		URL:           finalURL,
		Headers:       headers,
		ContentLength: resp.ContentLength,
		reader:        bodyStream,
		cancelFn:      cancel,
		closeFn: func() error {
			if op != nil {
				op.RemoveCancelHook(hookToken)
			}
			cancel()
			if extraClose != nil {
				_ = extraClose()
			}
			return resp.Body.Close()
		},
	}, nil
}

func (c *GoHTTPClient) Send(ctx context.Context, req HTTPRequest, maxBody int64) (*HTTPResponse, error) {
	stream, err := c.Open(ctx, req)
	if err != nil {
		return nil, err
	}
	defer stream.Close()

	body, err := ReadToEndLimit(stream, maxBody)
	if err != nil {
		if OperationFromContext(ctx) != nil && OperationFromContext(ctx).IsCancelled() {
			return nil, NewCancelledError()
		}
		return nil, err
	}
	return &HTTPResponse{
		Status:        stream.Status,
		URL:           stream.URL,
		Headers:       stream.Headers,
		Body:          body,
		ContentLength: stream.ContentLength,
	}, nil
}

func appendFileFile(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0600)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = f.Write(data)
	return err
}
