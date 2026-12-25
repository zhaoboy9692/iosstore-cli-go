// Pure-Go, zero-CGO CoreADI MID generation algorithm and TOTP 30-second window.
//
// Pure-Go implementation of the ADI OTP / X-Apple-AMD-M generator,
// mid_pure() routine, the data-independent post-fold documented in
// backed by Go's standard library AES-128-CBC and SHA-256 primitives.
// plus the empirically verified TOTP window-index bit-mask and envelope
// sizing rule from the same analysis.
//
// Recovered MID whitening, all per-byte (no cross-position diffusion):
//
//	post[n] = ((pre[n] ^ (pre[n] >> 16)) * 0x26D2D179) & 0xFFFFFFFF
//	x       = (post[n] >> 24) & 0xFF
//	mid[n]  = T20[x] ^ T19[x] ^ T21[x+4] ^ payload[n]
//	          ^ (post[n] & 0xFF) ^ ((0x77 * x) & 0xFF)
//
// `pre[]` is a data-independent keystream recovered from a single emulated
// run; it is supplied by the
// caller here, mirroring the Python signature mid_pure(payload, pre, tables).
//
// T19/T20/T21 are 0x200-byte .rodata tables at fixed file offsets 0x288e0,
// 0x68f0 and 0x417f0 in libCoreADI.so. T21 is indexed at x+4, so the dump
// must exceed 256 bytes; the reference uses the full 0x200.
//
// TOTP window:
//
//	w = t // 30          30-second window index
//
// Only a subset of the window-index bits are consumed. Verified sensitive
// bits are 0..15 and 26..31; bits 16..25 are masked out. The OTP envelope is
// 24 bytes for format tags F<3 and 28 bytes for F>=3, regardless of the
// payload length.
//
// The 16-byte OTP body itself is NOT reproduced here -- it remains an open
// problem. Only the window-index
// mapping and envelope sizing are ported.
package adi

// MIDMulK is the keystream multiplier recovered from the loop at 0x17f7d4
// (`mul w1, w1, w13`).
const MIDMulK uint32 = 0x26D2D179

// MIDTables bundles the three 0x200-byte .rodata tables that the MID
// whitening loop indexes. They are dumped verbatim from libCoreADI.so.
type MIDTables struct {
	// T19 is the table read by `ldrb w4, [x19, x4]` at 0x17f800.
	T19 []byte
	// T20 is the table read by `ldrb w6, [x20, x4]` at 0x17f7f0.
	T20 []byte
	// T21 is the table read by `ldrb w5, [x5, #4]` at 0x17f7f8 where
	// x5 = x21 + x; the dump must exceed 256 bytes for indices x+4.
	T21 []byte
}

// ComputeMID ports the per-byte whitening loop from adi_otp_unlock.py.
//
// payload is the object window obj[0x1c : 0x1c+N1]; pre is the data-
// independent keystream of N1 uint32 words; tables carries T19/T20/T21.
// The returned slice has the same length as payload.
//
// The function panics if pre is shorter than payload, if any table is
// smaller than 0x104 bytes (the minimum needed to index T21[x+4] for the
// full x range 0..0xFF), to surface misconfiguration loudly rather than
// silently producing wrong output.
func ComputeMID(payload []byte, pre []uint32, tables MIDTables) []byte {
	if len(pre) < len(payload) {
		panic("mid: pre keystream shorter than payload")
	}
	// T19 and T20 are indexed by x in 0..0xFF; T21 is indexed by x+4 in
	// 4..0x103, so all three tables need at least 0x104 bytes. The real
	// dumps are 0x200 bytes.
	const minTable = 0x104
	if len(tables.T19) < minTable || len(tables.T20) < minTable || len(tables.T21) < minTable {
		panic("mid: table shorter than 0x104 bytes")
	}

	out := make([]byte, len(payload))
	for n := range payload {
		p := pre[n]
		// post[n] = ((pre[n] ^ (pre[n] >> 16)) * MUL_K) & 0xFFFFFFFF
		// Go's uint32 multiply is already mod-2^32.
		post := (p ^ (p >> 16)) * MIDMulK
		x := byte(post >> 24)
		xi := int(x)
		out[n] = tables.T20[xi] ^ tables.T19[xi] ^ tables.T21[xi+4] ^
			payload[n] ^ byte(post) ^ byte(0x77*uint32(x))
	}
	return out
}

// otpWindowMask keeps bits 0..15 and 26..31 of the window index. Bits
// 16..25 are empirically insensitive: flipping any of them at two
// independent bases (w = 0x0360aa2a and w = 0x01234567) leaves otp
// unchanged.
const otpWindowMask uint32 = 0xFC00FFFF

// OTPWindowIndex maps a Unix timestamp (seconds) to the 30-second window
// index consumed by otp_request, with the empirically insensitive bits
// 16..25 masked out.
//
// Usec is irrelevant: t=...+5 with
// usec=0 and usec=999999 produce byte-identical otp. The boundary is at
// t % 30 == 0, so t=29 and t=30 fall in different windows while t=30 and
// t=59 share one.
func OTPWindowIndex(unixSec int64) uint32 {
	// Floor division for negative timestamps is unnecessary for the ADI
	// use case (real Unix time is positive), but we mirror Python's `//`
	// behaviour to be safe: Python's `//` floors, Go's `/` truncates.
	w := unixSec / 30
	if unixSec%30 != 0 && (unixSec < 0) != (30 < 0) {
		w--
	}
	return uint32(w) & otpWindowMask
}

// OTPEnvelopeSize returns the otp buffer length for a given format tag F.
//
//	otp = u32be count | u32be body_len | body(16B) | tail
//
// F<3 -> 24 bytes (count=4, no trailer).
// F>=3 -> 28 bytes (count=5, trailer 0x00000004).
//
// The size is independent of N1, N2, N3 and the timestamp; see
// ADI OTP envelope layout.
func OTPEnvelopeSize(formatTag uint32) int {
	if formatTag < 3 {
		return 24
	}
	return 28
}
