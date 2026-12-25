package adi

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"unicode/utf8"
)

// Store-scoped ADI domain constants (ADI/machine.cpp).
const (
	StoreDSID    int64  = -1
	StoreDSIDArg uint64 = ^uint64(0)
	LibraryDir          = "/adi_lib"
	MaxOutput           = 16 << 20
)

// Documented CoreADI status codes surfaced by check_adi in machine.cpp and by
// the native_runtime.cpp wrapper.
const (
	ErrInvalidParameters   int32 = -45001
	ErrDecipherFailure     int32 = -45002
	ErrInvalidTrustKey     int32 = -45003
	ErrPTMTKMismatch       int32 = -45006
	ErrInvalidInputHeader  int32 = -45018
	ErrUnknownADIFunction  int32 = -45019
	ErrInvalidInputData    int32 = -45020
	ErrUnknownSession      int32 = -45025
	ErrEmptySession        int32 = -45026
	ErrMalformedPayload31  int32 = -45031
	ErrMalformedPayload32  int32 = -45032
	ErrMalformedPayload33  int32 = -45033
	ErrClockSkew           int32 = -45036
	ErrEmptyHardwareID     int32 = -45046
	ErrFilesystem          int32 = -45054
	ErrNotProvisioned      int32 = -45061
	ErrEraseNotProvisioned int32 = -45062
	ErrSessionPending      int32 = -45063
	ErrSessionConsumed     int32 = -45066
	ErrCoreADILibraryLoad  int32 = -45075
	ErrUnknownCoreADI      int32 = 0 // sentinel used only for description lookup
)

// ADIError mirrors the C++ `ADI <context>: <description> (<code>)` errors
// produced by detail::check_adi.
type ADIError struct {
	Context     string
	Code        int32
	Description string
}

func (e *ADIError) Error() string {
	return fmt.Sprintf("ADI %s: %s (%d)", e.Context, e.Description, e.Code)
}

// ADIDescription returns the check_adi description for a CoreADI status code.
// Codes not present in the C++ table (for example -45070) map to the generic
// "unexpected CoreADI error" text; they are not invented here.
func ADIDescription(code int32) string {
	switch code {
	case -45001:
		return "invalid parameters or missing initialization"
	case -45002:
		return "decipher failure"
	case -45003:
		return "invalid trust key"
	case -45006:
		return "ptm/tk mismatch with cpim"
	case -45018:
		return "invalid input header"
	case -45019:
		return "unknown ADI function"
	case -45020:
		return "invalid input data"
	case -45025:
		return "unknown provisioning session"
	case -45026:
		return "empty provisioning session"
	case -45031, -45032, -45033:
		return "malformed provisioning payload"
	case -45036:
		return "clock skew error"
	case -45046:
		return "empty hardware identifier"
	case -45054:
		return "filesystem or libc error"
	case -45061:
		return "machine is not provisioned"
	case -45062:
		return "not provisioned (cannot erase)"
	case -45063:
		return "provisioning session already pending"
	case -45066:
		return "provisioning session already consumed"
	case -45075:
		return "CoreADI library loading error"
	default:
		return "unexpected CoreADI error"
	}
}

// CheckADI maps a non-zero CoreADI return code to an ADIError and returns nil
// for zero, matching detail::check_adi.
func CheckADI(context string, code int32) error {
	if code == 0 {
		return nil
	}
	return &ADIError{Context: context, Code: code, Description: ADIDescription(code)}
}

// AmdHeaders is the base64 X-Apple-AMD / X-Apple-AMD-M pair returned by
// AmdProvider::headers.
type AmdHeaders struct {
	AMD  string // X-Apple-AMD (base64 of OTP bytes)
	AMDM string // X-Apple-AMD-M (base64 of machine-id bytes)
}

// ProvisioningStartResult is the (cpim, session) pair from start_provisioning.
type ProvisioningStartResult struct {
	CPIM    []byte
	Session uint32
}

// CoreADI is the closed-source cryptographic/protocol boundary. The concrete
// implementation is Apple's libCoreADI.so (reached through
// libstoreservicescore.so's 11 ADI wrappers); its opaque machine-id, OTP,
// provisioning and synchronize computations are not part of this module.
// StateMachine drives it with the exact call order, DSID argument (-1), output
// handling and error mapping of machine.cpp / native_runtime.cpp.
type CoreADI interface {
	GetLoginCode(dsid int64) int32
	OTPRequest(dsid int64) (mid, otp []byte, code int32)
	ProvisioningStart(dsid int64, spim []byte) (cpim []byte, session uint32, code int32)
	ProvisioningEnd(session uint32, ptm, tk []byte) int32
	ProvisioningDestroy(session uint32) int32
	Synchronize(dsid int64, sim []byte) (mid, srm []byte, code int32)
	ProvisioningErase(dsid int64) int32
}

// AmdProvider mirrors the C++ adi::AmdProvider trait.
type AmdProvider interface {
	Headers() (*AmdHeaders, error)
	StartProvisioning(spim []byte) ([]byte, uint32, error)
	EndProvisioning(session uint32, ptm, tk []byte) error
	DestroyProvisioning(session uint32) error
	Synchronize(sim []byte) (mid, srm []byte, err error)
	EraseProvisioning() error
}

// ADIStateDirectory mirrors adi_state_directory: join(stateDir, "adi").
func ADIStateDirectory(stateDir string) string {
	if stateDir == "" {
		return "adi"
	}
	if stateDir[len(stateDir)-1] == '/' {
		return stateDir + "adi"
	}
	return stateDir + "/adi"
}

// LoadOrCreateDeviceID mirrors detail::load_or_create_device_id in
// machine.cpp: reuse a valid 16-hex-character device_id (lowercased), refuse
// to overwrite an invalid one, otherwise generate 8 random bytes as 16
// lowercase hex characters and install them through an exclusive 0600 temp
// file and rename.
var (
	deviceIDMux sync.Mutex
	deviceIDSeq uint64
)

func LoadOrCreateDeviceID(stateDir string, env *ShimEnvironment) (string, error) {
	deviceIDMux.Lock()
	defer deviceIDMux.Unlock()

	path := joinHostPath(stateDir, "device_id")
	if raw, err := os.ReadFile(path); err == nil && utf8.Valid(raw) {
		trimmed := UnicodeTrim(string(raw))
		if len(trimmed) == 16 && isHexString(trimmed) {
			return strings.ToLower(trimmed), nil
		}
		return "", fmt.Errorf("stored ADI device_id in %s is invalid; refusing to overwrite", path)
	}

	var random [8]byte
	env.Random(random[:])
	hexID := hex.EncodeToString(random[:])

	if err := createDirAll(stateDir); err != nil {
		return "", fmt.Errorf("create %s: %w", stateDir, err)
	}
	_ = os.Chmod(stateDir, 0700)

	seq := atomic.AddUint64(&deviceIDSeq, 1) - 1
	temp := joinHostPath(stateDir, fmt.Sprintf("device_id.%d.%d.partial", os.Getpid(), seq))
	f, err := os.OpenFile(temp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0600)
	if err != nil {
		return "", fmt.Errorf("write %s: %w", temp, err)
	}
	if _, err := f.WriteString(hexID); err != nil {
		_ = f.Close()
		return "", fmt.Errorf("write %s: %w", temp, err)
	}
	if err := f.Close(); err != nil {
		return "", fmt.Errorf("write %s: %w", temp, err)
	}
	_ = os.Chmod(temp, 0600)
	if err := os.Rename(temp, path); err != nil {
		return "", fmt.Errorf("install %s: %w", path, err)
	}
	return hexID, nil
}

func isHexString(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		isDigit := c >= '0' && c <= '9'
		isLower := c >= 'a' && c <= 'f'
		isUpper := c >= 'A' && c <= 'F'
		if !isDigit && !isLower && !isUpper {
			return false
		}
	}
	return true
}

// SessionState tracks the pure-Go model of CoreADI provisioning sessions.
type SessionState int

const (
	SessionPending SessionState = iota + 1
	SessionConsumed
)

// SessionTable is the pure-Go provisioning session bookkeeping model. The
// error codes match the documented CoreADI table (unknown -45025, empty
// -45026, already pending -45063, already consumed -45066).
type SessionTable struct {
	states map[uint32]SessionState
	next   uint32
}

// NewSessionTable creates an empty session table.
func NewSessionTable() *SessionTable {
	return &SessionTable{states: make(map[uint32]SessionState)}
}

// Allocate reserves a new pending session identifier.
func (t *SessionTable) Allocate() (uint32, error) {
	if t.states == nil {
		t.states = make(map[uint32]SessionState)
	}
	t.next++
	id := t.next
	t.states[id] = SessionPending
	return id, nil
}

// Begin registers a pending session, rejecting a pending duplicate with
// -45063 and a consumed duplicate with -45066.
func (t *SessionTable) Begin(session uint32) error {
	if t.states == nil {
		t.states = make(map[uint32]SessionState)
	}
	switch t.states[session] {
	case SessionPending:
		return CheckADI("start provisioning", ErrSessionPending)
	case SessionConsumed:
		return CheckADI("start provisioning", ErrSessionConsumed)
	}
	t.states[session] = SessionPending
	return nil
}

// End marks a pending session consumed; unknown sessions fail with -45025,
// already consumed sessions with -45066.
func (t *SessionTable) End(session uint32) error {
	if session == 0 {
		return CheckADI("end provisioning", ErrEmptySession)
	}
	switch t.states[session] {
	case 0:
		return CheckADI("end provisioning", ErrUnknownSession)
	case SessionConsumed:
		return CheckADI("end provisioning", ErrSessionConsumed)
	}
	t.states[session] = SessionConsumed
	return nil
}

// Destroy removes a session, failing with -45025 for unknown identifiers.
func (t *SessionTable) Destroy(session uint32) error {
	if session == 0 {
		return CheckADI("destroy provisioning", ErrEmptySession)
	}
	if _, ok := t.states[session]; !ok {
		return CheckADI("destroy provisioning", ErrUnknownSession)
	}
	delete(t.states, session)
	return nil
}

// State returns the recorded state of session (0 when unknown).
func (t *SessionTable) State(session uint32) SessionState {
	if t.states == nil {
		return 0
	}
	return t.states[session]
}


// ShimEnvironment supplies random bytes for device_id generation.
type ShimEnvironment struct {
	RandomFunc func([]byte)
}

// Random fills out with random bytes.
func (e *ShimEnvironment) Random(out []byte) {
	if e != nil && e.RandomFunc != nil {
		e.RandomFunc(out)
		return
	}
	_, _ = rand.Read(out)
}

// UnicodeTrim mirrors Rust str::trim.
func UnicodeTrim(s string) string {
	start := 0
	for start < len(s) {
		r, size := utf8.DecodeRuneInString(s[start:])
		if !isUnicodeWhitespace(r) {
			break
		}
		start += size
	}
	end := len(s)
	for end > start {
		r, size := utf8.DecodeLastRuneInString(s[start:end])
		if !isUnicodeWhitespace(r) {
			break
		}
		end -= size
	}
	return s[start:end]
}

func isUnicodeWhitespace(c rune) bool {
	return (c >= 0x09 && c <= 0x0D) || c == 0x20 || c == 0x85 || c == 0xA0 || c == 0x1680 ||
		(c >= 0x2000 && c <= 0x200A) || c == 0x2028 || c == 0x2029 || c == 0x202F || c == 0x205F ||
		c == 0x3000
}

func joinHostPath(base, name string) string {
	if base == "" {
		return name
	}
	if base[len(base)-1] == '/' {
		return base + name
	}
	return base + "/" + name
}

func parentOf(path string) string {
	pos := strings.LastIndexByte(path, '/')
	if pos < 0 {
		return ""
	}
	if pos == 0 {
		return "/"
	}
	return path[:pos]
}

func createDirAll(path string) error {
	if path == "" {
		return nil
	}
	if st, err := os.Stat(path); err == nil && st.IsDir() {
		return nil
	}
	parent := parentOf(path)
	if parent != "" && parent != path {
		if err := createDirAll(parent); err != nil {
			return err
		}
	}
	if err := os.Mkdir(path, 0700); err != nil {
		if st, statErr := os.Stat(path); statErr == nil && st.IsDir() {
			return nil
		}
		return err
	}
	return nil
}
