// Pure-Go fixed-session SAP sign helpers (SHA-1 + 2-block AES-128-Decrypt CBC-MAC).
// Zero SSA, zero VM, zero embedded static memory pages.
package sap

import (
	"encoding/hex"
	"fmt"
	"sync"
)

// Synthetic fixed-session parameters for ComputeSAPSignDigest20SSAPure /
// ComputeSAPSignTag16SSAPure (base session after warmup, r1=0x11111111,
// r2=0x22222222, r3=0x33333333, tvSec=1700000000).
const sapFixedBaseBodyHex = "" +
	"03000000010000010009796be6079b6761255e25f06ad10762aa512b7db26350" +
	"19a2f60d77e1151d8c32ec3ba7a7232d7112a5e1b7294baf2a231a36e4e529ec" +
	"4927c1b0a6333c605ffabbf04a5960e7e71c1f65a57ab6735930a022a3435bd5" +
	"ec43f1e36251f85615b8ade0103de3727f920704641897d26a0e8b670c1e76f9" +
	"3fbf301a037119d50ae5d667284d0a7b340425a28ba47b54a0f80b16a00d7271" +
	"5c153c4ed6f3a448bf31ebfe9bb51b927f7b556c69f11cc7ccfe7fcd50d699a3" +
	"92c03085a4ce5d4959f6077a09c6afe2aa0fa58cbe2bbd01b817c2b6f36923c8" +
	"688d6809c8df1514f9d2fc0b7745f5e65cc561f16d862bae4b3a000a83f7d71e" +
	"660baffa1d2a95d76f00000019566ab37d8d994c9f99e4c6c7ad7a22d3f13cec" +
	"9621491e22470000009f0110263d851991d6fba4cdea68f11c5fb4f80942f100" +
	"0000860206f3086466ede57655c5cf10ed42a7be776b281ac8ec59eb1a5059cf" +
	"3720934abadbdf5025950aaaa203931fcef0ec01353be2649f439eb79b30274f" +
	"15acb758a3a0d9d1a66e218f286402731e28913554e3786ee44422ba56e4326b" +
	"e5d0ac4ad492f27f7fb364bab4778d55cdf530833bd04ff9827f0d06bf80a105" +
	"9526d63c89e2fdee3a00000000000000"

var (
	sapFixedBaseBodyOnce sync.Once
	sapFixedBaseBody     []byte
	sapFixedBaseKey16    = [16]byte{0xd5, 0xa9, 0xea, 0xac, 0x82, 0xc5, 0xcd, 0xaf, 0xcc, 0x50, 0xe7, 0x2a, 0x5b, 0x8d, 0xf0, 0x68}
	sapFixedBaseNonce16  = [16]byte{0x9d, 0xd0, 0xee, 0x36, 0xbf, 0x92, 0x27, 0x6f, 0x62, 0xbe, 0x7c, 0x52, 0x47, 0x1c, 0xad, 0x3f}
)

func getSAPFixedBaseBody() []byte {
	sapFixedBaseBodyOnce.Do(func() {
		b, err := hex.DecodeString(sapFixedBaseBodyHex)
		if err != nil {
			panic(fmt.Sprintf("sap: invalid base body hex: %v", err))
		}
		sapFixedBaseBody = b
	})
	return sapFixedBaseBody
}

// ComputeSAPSignDigest20SSAPure computes the 20-byte SHA-1 digest of the
// fixed base-session envelope body concatenated with msg.
func ComputeSAPSignDigest20SSAPure(msg []byte) [20]byte {
	return ComputeSAPSignFrontendDigest20Dyn(getSAPFixedBaseBody(), msg)
}

// ComputeSAPSignTag16SSAPure computes the 16-byte SAP tag for msg under the
// fixed base session using standard SHA-1 + 2-block AES-128-Decrypt CBC-MAC.
func ComputeSAPSignTag16SSAPure(msg []byte) [16]byte {
	digest20 := ComputeSAPSignDigest20SSAPure(msg)
	return sapSignTag16AES(sapFixedBaseKey16, digest20, sapFixedBaseNonce16)
}
