// Pure-Go, zero-CGO SAP setup nonce generator.
//
// The algorithm is the closed 16-byte SAP action-signature nonce recovered
// from the traced 0x1a24e0200..0x1a24e030c loop. It does not emulate ARM64
// and does not need the AppleMediaServices binary at runtime: the three
// 256-byte tables and their SHA-256 checksums are embedded below.
//
// Scope and limits (mirrors the Python reference):
//   - NonceGenerator.NextNonce reproduces the four consecutive baseline
//     calls captured in /tmp/sap_blob23_nonce_work/pstate/out/state_trace.txt
//     exactly (byte-for-byte).
//   - The PRNG is MT19937 seeded from three 32-bit RAND words and a fixed
//     TIME word. The baseline session starts after 440 full twists; each
//     consumed 4-byte nonce group advances one more full twist and indexes
//     nonceTemper(mt[k_start + group_index]).
//   - The output loop is closed. For each group it tests shifts 0, 8, 16,
//     24. A computed byte of zero is "written" but rejected by the caller:
//     the next shift (or group) retries the same destination address.
//   - blob2, blob3, blob4 and the message/tag generator are NOT produced
//     here.
package sap

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"sync"
)

const (
	nonceMTN = 624
	nonceMTM = 397
	nonceMTA = 0x9908B0DF

	// Baseline inputs (SAP_TRACE_RAND=11111111,22222222,33333333,
	// SAP_TRACE_TIME=1700000000 == 0x6553f100).
	DefaultR1   = 0x11111111
	DefaultR2   = 0x22222222
	DefaultR3   = 0x33333333
	DefaultTime = 0x6553F100

	// SessionTwists is the number of full MT19937 twists performed to build
	// the baseline-shaped session state.
	SessionTwists = 440

	// NonceFirstAddress / NonceBaseAddress delimit the closed output loop.
	NonceFirstAddress = 0x7FED9F
	NonceBaseAddress  = 0x7FED90
	NonceSize         = 16

	hashConst1    = 0x4AB5144A
	hashConst2    = 0x84EDB2EB
	finalXorConst = 0x12
	mixMultiplier = 0x2F
)

// mtTwistMagic is indexed by the low bit of mt[k+1] during the twist.
var mtTwistMagic = [2]uint32{0x00000000, nonceMTA}

// Embedded static tables. The trace loads them with biased pointers followed
// by ldurb #-8 (T1), #-0xc (T2) and #-0xa (T3), giving these exact base
// addresses in the cached AppleMediaServices image (__TEXT base 0x1a241d000).
var (
	t1 = mustHex(
		"5f15a27f3a72a8facb4fde22da3376a1a033be9158f9178feff8f69c0c3241f7" +
			"854959426952ee020da196c4b9dcb14726ea37820e9c87e0867e9d897e4651ae" +
			"136387728a753b6eab667b12b0daf81a7edbc11cadd64cc9ac1ecee865c128e9" +
			"905b288966adcd779de6ec0d276f9d94569e967d8b9a20bf3768e16fbcbcc111" +
			"4e2964f96f15750ca95da61223677ebaa0fb4717b672cfa3d1b2e219f98bb5bf" +
			"fa0193ede158050510059685c56e8ed6d4c93238452356afdc6b2c2494902506" +
			"f55765da30c5ee0c2adbd8762413ee0932bdf4f806e1c98972d27b66cab21044" +
			"ce56f895c84ae1380b7d7dad7f6e90fddb3015e40b2fae827965c1b873cfbdf3",
	)
	t2 = mustHex(
		"fac84643930c705cbb633250f17feb7e3fece11c4fe3b1a85543478912bf3b3f" +
			"3d77ddfc092c2ed15d5a36a72ea2317a49e9db0d0e4afe8cc67541e19721734c" +
			"239b88bf181aec76b9dd1cb42fb373670fd0a924772badd9b705aa02921309bf" +
			"41b06a5ca2e236afb0394a03932e63f92ca8482eb490ed651a19f05db76e6ab3" +
			"6aede52fdf09c2686bd917cda0336e8842d0e6356afe525fdf8b18ff24b1d368" +
			"d8c29ac2547f3a5244cf9795224685577c26e312fa89efbb8c01c180f33d0f1d" +
			"bf6ef3264157c9e4cfa767be165e387c19f4b0988e219e492c409a1443b4b140" +
			"b6ad213e7f170c48c8cfd9c91c5263da4b3b7f1d985ec67ef655c2c23f4923fc",
	)
	t3 = mustHex(
		"6ea0f19b15e1f219ab0aa5152e0e934b79c1273fb51164060461db5bc049445f" +
			"76ab5228b4a5569015400c9985d20be2ccc8fac7cdef4e5eb72d56eecafd14f0" +
			"81539e07ed92f258ea1b96930099404ae85259d04b25f2db84405f5b69b49062" +
			"cfc376f2d2ff9915376cade7fb6f464af82660799d94996ac880dc3ab9323146" +
			"c258183afe573303ac4584966f956da730d0d5c364f2891e86dce3cf9250518b" +
			"9dde118d51a51f8768c82c4bd9935d079653fa338eabd41ec5dd1513388b8a84" +
			"fb75adddf6aebff9ee2b5594cdb061baafb7e2d2183bbd53274d2609d4186a44" +
			"ea577b5f03c6c336d27833c9f2cf8c115a250ff5b60e3d77872f48e3ffa24b2b",
	)
)

// tableSHA256Hex are the expected SHA-256 digests of (T1, T2, T3).
var tableSHA256Hex = [3]string{
	"938582c59d4c26afed092dd7f3b103966088e307429c1ec93d9e9ff00ad3fc94",
	"e255cb7c916fa5857a623497713dfd313432ddd40cc02c420b6d7497599c92ba",
	"6efca2d4eb9feaf65cb31fd6c2914bdd806f6e3c654b69f38d5c91c8621c6dc3",
}

// tableSources are the AppleMediaServices image addresses each table was
// recovered from. Documented for cross-referencing with the trace.
var tableSources = [3]uint64{0x1A2D75180, 0x1A2D67140, 0x1A2DB0962}

// StaticTables exposes the immutable 256-byte substitution tables and their
// provenance. The arrays are copies so callers cannot mutate shared state.
type StaticTables struct {
	T1, T2, T3 [256]byte
	SHA256     [3]string
	Sources    [3]uint64
}

// LoadStaticTables returns a defensive copy of the embedded tables together
// with their expected SHA-256 digests and trace source addresses.
func LoadStaticTables() StaticTables {
	var st StaticTables
	copy(st.T1[:], t1)
	copy(st.T2[:], t2)
	copy(st.T3[:], t3)
	st.SHA256 = tableSHA256Hex
	st.Sources = tableSources
	return st
}

// VerifyStaticTables checks each table's length and SHA-256 against the
// embedded expectation. Returns nil on success.
func VerifyStaticTables() error {
	tables := [3][]byte{t1, t2, t3}
	for i, table := range tables {
		if len(table) != 256 {
			return fmt.Errorf("T%d has length %d, expected 256", i+1, len(table))
		}
		sum := sha256.Sum256(table)
		actual := hex.EncodeToString(sum[:])
		if actual != tableSHA256Hex[i] {
			return fmt.Errorf("T%d at %#x has SHA-256 %s, expected %s",
				i+1, tableSources[i], actual, tableSHA256Hex[i])
		}
	}
	return nil
}

// nonceMTState is the standard 624-word MT19937 state vector for the nonce
// generator. Declared separately from step1_ring_pure.go's [mtN]uint32 to
// keep the two algorithms' state spaces distinct.
type nonceMTState [nonceMTN]uint32

// nonceInitGenrand performs the canonical MT19937 init_genrand seeding.
func nonceInitGenrand(seed uint32) nonceMTState {
	var mt nonceMTState
	mt[0] = seed
	for i := 1; i < nonceMTN; i++ {
		prev := mt[i-1]
		mt[i] = 1812433253*(prev^(prev>>30)) + uint32(i)
	}
	return mt
}

// nonceReconstructState rebuilds the pre-twist MT state from RAND[0..2] and
// TIME. The traced eight-word key schedule is:
//
//	[r3, 0x201, time ^ 0x201, r2 ^ 0x201,
//	 r3 ^ 0x200, 0, time, r2]
//
// Each of the 624 key-mixing rounds adds key[t % 8] + (t % 4).
func nonceReconstructState(r1, r2, r3, time uint32) nonceMTState {
	mt := nonceInitGenrand(r1)
	key := [8]uint32{
		r3,
		0x201,
		time ^ 0x201,
		r2 ^ 0x201,
		r3 ^ 0x200,
		0,
		time,
		r2,
	}
	i := 1
	for t := 0; t < nonceMTN; t++ {
		term := (mt[i-1] ^ (mt[i-1] >> 30)) * 1664525
		mt[i] = (mt[i] ^ term) + key[t%8] + uint32(t%4)
		i++
		if i >= nonceMTN {
			mt[0] = mt[nonceMTN-1]
			i = 1
		}
	}
	i = 2
	for n := 0; n < nonceMTN-1; n++ {
		term := (mt[i-1] ^ (mt[i-1] >> 30)) * 1566083941
		mt[i] = (mt[i] ^ term) - uint32(i)
		i++
		if i >= nonceMTN {
			mt[0] = mt[nonceMTN-1]
			i = 1
		}
	}
	mt[0] = 0x80000000
	return mt
}

// nonceTwist applies one full MT19937 twist. The input is not mutated.
func nonceTwist(state nonceMTState) nonceMTState {
	mt := state
	for k := 0; k < nonceMTN-nonceMTM; k++ {
		y := (mt[k] & 0x80000000) | (mt[k+1] & 0x7FFFFFFF)
		mt[k] = mt[k+nonceMTM] ^ (y >> 1) ^ mtTwistMagic[mt[k+1]&1]
	}
	for k := nonceMTN - nonceMTM; k < nonceMTN-1; k++ {
		y := (mt[k] & 0x80000000) | (mt[k+1] & 0x7FFFFFFF)
		mt[k] = mt[k+nonceMTM-nonceMTN] ^ (y >> 1) ^ mtTwistMagic[mt[k+1]&1]
	}
	y := (mt[nonceMTN-1] & 0x80000000) | (mt[0] & 0x7FFFFFFF)
	mt[nonceMTN-1] = mt[nonceMTM-1] ^ (y >> 1) ^ mtTwistMagic[mt[0]&1]
	return mt
}

// nonceTemper performs standard MT19937 output tempering.
func nonceTemper(y uint32) uint32 {
	y ^= y >> 11
	y ^= (y << 7) & 0x9D2C5680
	y ^= (y << 15) & 0xEFC60000
	y ^= y >> 18
	return y
}

// nonceByte computes one output-store iteration at (address, shift) for the
// supplied group_word. A return value of zero signals a rejected write and
// the caller must retry the same address with the next shift.
func nonceByte(groupWord uint32, address, shift int) byte {
	// h = ((address ^ 0x4ab5144a) & 0x7fffffff) * 0x84edb2eb
	h := ((hashConst1 ^ uint32(address)) & 0x7FFFFFFF) * hashConst2
	h ^= h >> 16
	h *= hashConst2
	h24 := (h >> 24) & 0xFF
	word := groupWord >> uint(shift)
	mixed := word ^ h
	mixed ^= h24 * mixMultiplier
	mixed ^= uint32(t1[h24]) ^ uint32(t2[h24]) ^ uint32(t3[h24]) ^ finalXorConst
	return byte(mixed & 0xFF)
}

// NonceRejection records one rejected (zero-byte) write attempt within a
// single NextNonce call. Group is 1-based; Index is the MT word index; Shift
// is the bit shift; Address is the destination that was not advanced.
type NonceRejection struct {
	Group   int
	Index   int
	Shift   int
	Address int
}

// NonceResult captures the outcome of a single NextNonce call. It mirrors
// the Python NonceRun dataclass for byte-exact verification.
type NonceResult struct {
	// Nonce is the produced 16-byte buffer.
	Nonce [NonceSize]byte
	// NextState is the MT state after the call (twisted once per group).
	NextState nonceMTState
	// KStart / KEnd are the MT indices consumed by this call.
	KStart, KEnd int
	// Groups is the number of full twists performed.
	Groups int
	// Writes counts total output-store iterations (accepted + rejected).
	Writes int
	// Rejections lists each zero-byte rejection in order.
	Rejections []NonceRejection
}

// nonceFromState is the unexported core. It mirrors Python's
// nonce_from_state exactly: starting from an already-twisted state and a
// k_start index, produce one 16-byte nonce and return the post-call state.
func nonceFromState(state nonceMTState, kStart int) NonceResult {
	mt := state
	var out [NonceSize]byte
	address := NonceFirstAddress
	remaining := NonceSize
	usedGroups := 0
	writes := 0
	var rejections []NonceRejection

	for remaining > 0 {
		mt = nonceTwist(mt)
		index := kStart + usedGroups
		groupWord := nonceTemper(mt[index])
		usedGroups++
		for _, shift := range [...]int{0, 8, 16, 24} {
			value := nonceByte(groupWord, address, shift)
			writes++
			if value == 0 {
				rejections = append(rejections, NonceRejection{
					Group:   usedGroups,
					Index:   index,
					Shift:   shift,
					Address: address,
				})
				continue
			}
			out[address-NonceBaseAddress] = value
			address--
			remaining--
			if remaining == 0 {
				break
			}
		}
	}

	return NonceResult{
		Nonce:      out,
		NextState:  mt,
		KStart:     kStart,
		KEnd:       kStart + usedGroups,
		Groups:     usedGroups,
		Writes:     writes,
		Rejections: rejections,
	}
}

// initialSessionState reconstructs and twists the MT state "twists" times.
// With the default arguments this is the baseline session state.
func initialSessionState(r1, r2, r3, time uint32, twists int) nonceMTState {
	state := nonceReconstructState(r1, r2, r3, time)
	for i := 0; i < twists; i++ {
		state = nonceTwist(state)
	}
	return state
}

// InitialSessionState exposes the baseline-shaped session state. With the
// zero value of SessionParams the defaults (DEFAULT_R1/R2/R3/TIME, 440
// twists) are used.
func InitialSessionState(p SessionParams) nonceMTState {
	p = p.withDefaults()
	return initialSessionState(p.R1, p.R2, p.R3, p.Time, SessionTwists)
}

// SessionParams holds the four 32-bit inputs that fully define a session.
// The zero value selects the baseline defaults captured in the trace.
type SessionParams struct {
	R1, R2, R3, Time uint32
}

func (p SessionParams) withDefaults() SessionParams {
	if p.R1 == 0 && p.R2 == 0 && p.R3 == 0 && p.Time == 0 {
		return SessionParams{
			R1: DefaultR1, R2: DefaultR2, R3: DefaultR3, Time: DefaultTime,
		}
	}
	return p
}

// DefaultSessionParams returns the canonical baseline inputs.
func DefaultSessionParams() SessionParams {
	return SessionParams{
		R1: DefaultR1, R2: DefaultR2, R3: DefaultR3, Time: DefaultTime,
	}
}

// SAPNonceGenerator is the stateful, concurrency-safe nonce generator for a
// single session. Each instance owns its own MT state; concurrent NextNonce
// calls on the same instance are serialised by an internal mutex, and
// independent instances never share mutable memory.
type SAPNonceGenerator struct {
	mu    sync.Mutex
	state nonceMTState
	k     int
}

// NewSAPNonceGenerator builds a generator seeded from p. The zero value of
// p selects the baseline defaults; otherwise all four fields are used
// verbatim. The generator's MT index starts at SessionTwists, matching the
// Python nonce_session helper.
func NewSAPNonceGenerator(p SessionParams) *SAPNonceGenerator {
	p = p.withDefaults()
	return &SAPNonceGenerator{
		state: initialSessionState(p.R1, p.R2, p.R3, p.Time, SessionTwists),
		k:     SessionTwists,
	}
}

// NextNonce produces the next 16-byte nonce. The generator's internal MT
// state and index are advanced exactly as in the Python reference.
func (g *SAPNonceGenerator) NextNonce() [NonceSize]byte {
	g.mu.Lock()
	defer g.mu.Unlock()
	run := nonceFromState(g.state, g.k)
	g.state = run.NextState
	g.k = run.KEnd
	return run.Nonce
}

// NextNonceDetailed returns the full NonceResult (state, groups, writes,
// rejections) for callers that need diagnostics or want to mirror the
// Python NonceRun structure.
func (g *SAPNonceGenerator) NextNonceDetailed() NonceResult {
	g.mu.Lock()
	defer g.mu.Unlock()
	run := nonceFromState(g.state, g.k)
	g.state = run.NextState
	g.k = run.KEnd
	return run
}

// NonceSession is a convenience helper that returns the first n nonces for a
// session, equivalent to Python's nonce_session(calls=n, ...).
func NonceSession(n int, p SessionParams) ([]NonceResult, error) {
	if n < 0 {
		return nil, errors.New("sap: NonceSession: n must be non-negative")
	}
	g := NewSAPNonceGenerator(p)
	out := make([]NonceResult, n)
	for i := 0; i < n; i++ {
		out[i] = g.NextNonceDetailed()
	}
	return out, nil
}

// mustHex decodes a compile-time-constant hex string. It panics on error,
// which is acceptable because the inputs are static and unit-tested.
func mustHex(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic("sap: invalid embedded table hex: " + err.Error())
	}
	return b
}
