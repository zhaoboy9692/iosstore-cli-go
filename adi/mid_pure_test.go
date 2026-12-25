// Golden-vector unit tests for the pure-Go CoreADI mid algorithm and TOTP window.
//
// The test data below was captured once from tools/adi_otp_unlock.py by running
//
//	random.seed(1234)
//	payload = bytes(random.randrange(256) for _ in range(0x800))
//	pre     = calibrate(0x800)
//	mid     = mid_pure(payload, pre, load_tables())
//
// `mid_pure` was verified to byte-equal the emulated `mid` for all 2,048
// indices (see analysis/adi_otp_unlock.md, "Verification" table).
package adi

import (
	"encoding/hex"
	"testing"
)

// ---- mid golden vectors ---------------------------------------------------

func TestMIDPure_GoldenVector2048(t *testing.T) {
	payload := mustHex(t, goldenPayload2048Hex)
	pre := parsePre2048(t)
	expected := mustHex(t, goldenMid2048Hex)
	tables := MIDTables{
		T19: mustHex(t, goldenT19Hex),
		T20: mustHex(t, goldenT20Hex),
		T21: mustHex(t, goldenT21Hex),
	}

	if got, want := len(payload), 2048; got != want {
		t.Fatalf("payload len = %d, want %d", got, want)
	}
	if got, want := len(pre), 2048; got != want {
		t.Fatalf("pre len = %d, want %d", got, want)
	}

	got := ComputeMID(payload, pre, tables)
	if len(got) != len(expected) {
		t.Fatalf("mid len = %d, want %d", len(got), len(expected))
	}

	// Per-index 0-diff, matching the verification table in
	// analysis/adi_otp_unlock.md (2048/2048 indices must match).
	diffs := 0
	for i := range expected {
		if got[i] != expected[i] {
			if diffs < 8 {
				t.Errorf("mid[%d] = %02x, want %02x", i, got[i], expected[i])
			}
			diffs++
		}
	}
	if diffs != 0 {
		t.Fatalf("mid per-index diff count = %d, want 0", diffs)
	}
}

// A single payload-byte flip must move exactly one mid byte (byte-wise
// whitening, no cross-position diffusion).
func TestMIDPure_ByteWiseNoDiffusion(t *testing.T) {
	payload := mustHex(t, goldenPayload2048Hex)
	pre := parsePre2048(t)
	tables := MIDTables{
		T19: mustHex(t, goldenT19Hex),
		T20: mustHex(t, goldenT20Hex),
		T21: mustHex(t, goldenT21Hex),
	}
	base := ComputeMID(payload, pre, tables)

	// Flip byte 0.
	mutated := append([]byte(nil), payload...)
	mutated[0] ^= 0x01
	got := ComputeMID(mutated, pre, tables)

	changed := 0
	for i := range got {
		if got[i] != base[i] {
			changed++
			if i != 0 {
				t.Errorf("flip at payload[0] also changed mid[%d]", i)
			}
		}
	}
	if changed != 1 {
		t.Fatalf("changed byte count = %d, want 1 (byte-wise whitening)", changed)
	}
}

// ---- TOTP window ----------------------------------------------------------

// The 30 s step must fall exactly at t % 30 == 0.
func TestMIDPure_OTPWindowBoundaries(t *testing.T) {
	cases := []struct {
		name string
		a, b int64
		same bool
	}{
		{"t=0_vs_29", 0, 29, true},
		{"t=29_vs_30", 29, 30, false},
		{"t=30_vs_59", 30, 59, true},
		{"t=59_vs_60", 59, 60, false},
		{"t=60_vs_89", 60, 89, true},
		{"t=89_vs_90", 89, 90, false},
		{"t=1700000009_vs_1700000010", 1700000009, 1700000010, false}, // boundary at %30==0
		{"t=1700000010_vs_1700000039", 1700000010, 1700000039, true},
	}
	for _, c := range cases {
		wa, wb := OTPWindowIndex(c.a), OTPWindowIndex(c.b)
		same := wa == wb
		if same != c.same {
			t.Errorf("%s: OTPWindowIndex(%d)=%#x OTPWindowIndex(%d)=%#x same=%v want=%v",
				c.name, c.a, wa, c.b, wb, same, c.same)
		}
	}
}

// Verified bit sensitivity: bits 0..15 and 26..31 are consumed; bits 16..25
// are masked out (see analysis/adi_otp_unlock.md, "TOTP window"). The
// sensitivity analysis in the reference is performed on the window index
// `w`, not on `t`, so we construct t = w*30 to land exactly on a window
// boundary.
func TestMIDPure_OTPWindowIndexBitMask(t *testing.T) {
	const base uint32 = 0x0360aa2a
	toT := func(w uint32) int64 { return int64(w) * 30 }

	// Insensitive bits: flipping any of 16..25 must not change the index.
	for b := uint(16); b <= 25; b++ {
		w := base ^ (1 << b)
		if got, want := OTPWindowIndex(toT(w)), OTPWindowIndex(toT(base)); got != want {
			t.Errorf("bit %d should be insensitive: OTPWindowIndex(t for w=%#x)=%#x, want %#x",
				b, w, got, want)
		}
	}
	// Sensitive low bits 0..15 must change the index.
	for b := uint(0); b <= 15; b++ {
		w := base ^ (1 << b)
		if OTPWindowIndex(toT(w)) == OTPWindowIndex(toT(base)) {
			t.Errorf("bit %d should be sensitive", b)
		}
	}
	// Sensitive high bits 26..31 must change the index.
	for b := uint(26); b <= 31; b++ {
		w := base ^ (1 << b)
		if OTPWindowIndex(toT(w)) == OTPWindowIndex(toT(base)) {
			t.Errorf("bit %d should be sensitive", b)
		}
	}
}

// ---- OTP envelope sizing --------------------------------------------------

func TestMIDPure_OTPEnvelopeSize(t *testing.T) {
	cases := []struct {
		f    uint32
		want int
	}{
		{0, 24}, {1, 24}, {2, 24},
		{3, 28}, {4, 28}, {5, 28}, {6, 28}, {7, 28},
	}
	for _, c := range cases {
		if got := OTPEnvelopeSize(c.f); got != c.want {
			t.Errorf("OTPEnvelopeSize(%d) = %d, want %d", c.f, got, c.want)
		}
	}
}

// ---- helpers --------------------------------------------------------------

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("hex decode: %v", err)
	}
	return b
}

func parsePre2048(t *testing.T) []uint32 {
	t.Helper()
	if len(goldenPre2048Hex) != 2048 {
		t.Fatalf("goldenPre2048Hex len = %d, want 2048", len(goldenPre2048Hex))
	}
	out := make([]uint32, len(goldenPre2048Hex))
	for i, s := range goldenPre2048Hex {
		var v uint32
		if _, err := hexDecode(s, &v); err != nil {
			t.Fatalf("pre[%d]: %v", i, err)
		}
		out[i] = v
	}
	return out
}

// hexDecode parses a fixed-width big-endian hex string into a uint32.
func hexDecode(s string, out *uint32) (int, error) {
	b, err := hex.DecodeString(s)
	if err != nil {
		return 0, err
	}
	if len(b) != 4 {
		return 0, errShortPre
	}
	*out = uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
	return 4, nil
}

var errShortPre = errShortPreError{}

type errShortPreError struct{}

func (errShortPreError) Error() string { return "pre word must be 4 bytes" }
// 2048-byte payload (hex)
const goldenPayload2048Hex = `e13b032e112a32b579080f08b1f7ed4c2e5d3a07f97f21ee232d178a209af6b5887f66e8092402aa49f2c1551b27fe53266e490db138489ce814d58d145a8b4f994fed15c5b2fdaeeff317f157e1e0978c3f5fd5df3d34f8c08262b03750894fa5e42428ca6d189213702ca29ceb218325da6733cb63eb78b869d759689a1eb44efff1aa474318544a23a657001f2c4b6f14ddc8a66ac38f9bd8a34d2f858ed2cc8d3ac08c6d98cb1ab2e177fb54c29d0125f5ca98dbf55fcdf45090bdb16956eaf20eef350dbbf32147a9b29498a996638e2568adaba4ea882b3d7d83be460eca13166a4fa0b5de239c85f870b22a09a97553f4ff47224a7c54c9a742e414be23bcd11624a07465b1c2fc1a0fe52996daae4bf87b0fb6bed45926096c6448438219efb9be93cbd0bc779204a0883d126fbd5ea495b98b5ae95601d17a62e38b59b5d1f8f6f5e3be34cd4136f0f93143837a24abc896b5cf60f2eea3e237ed2b26655aab58c18b66870f50a133171c85d9a5ae9dde55c0ca049491a27f4f63e7e3d5ac89dec884fca17e925053d2501177b569dce30ccf2320247dc3f8c2799aa7e7209b0d5c494bc0db5a469a30faab4488dcf18ea15521e075e27f22884f8c4ac96f664a6cafd300b161720809b9e17905d4d8fed7a97ff89cf0080a953fe77dcad66b15dcc839d35b5925bc577520c21041890eb01e8c0917d2f60f935d76fa1f967ce4ea598652d59f0495a6695e109dff09d953dead923028d6ab13d1e25dcf36a96133ca2da24025a9f6862720e605b4126e37e45b1588cc9e10acaf6c2c7c329908222b0e98b0dc09c8e92c6f28b2abb4c6b5300f4244e6b740311f885110adfc2adeb809d7a1625475d857ddff47c2f3c59c8d8449b743859f7f97554fe91d85d6bc19b20413659c61f3c690a1c4d48be41cab8363a130cebabada97c7d1908356e8b7665d1fc1e84379c09bbed28272a7e2a03f54805acfe6858de62e54e9fb181d9a6cc243d224604e94be955cdff01a7bf4c831511b3a314b423ff1bd350a296945a0c183d896b8e57520a0186899cdbffc9c83555ea20a14afa8b8e83edf2996d536a545c989f615c003d00e712020bebafa141e0009703dc58e768298202695aaafd9f313e9d5a66c6a668b06d20fef038bdd071bd0d8552de47813743086046bccc40d604931ad34292f3be71067cecb66a8ac1d1fd6d1e372e3e7b9a792f93889fbb8efa6354a5e368cd295e9898b2d17f4a5e3331c7e106a2e31cccbbba9308b6447b2ba8ef714ee15d90d6438985c87db5195fc232764afe931ec39fafec8909525d672119d4dfe84ffa67b7ee434cc3c2a671fc69b7dcb5e6163457e3f079a8d69421f97c7a1e679564adefc44a25646fce7a9b059746b3984b8f6916ac829b9cacbc77362b782544546de80e98bdf7ec9c82823a09d1b17300b22f78475835f312738ae0fbb9b47eee432d9e138f454e447b30b69780c41b1b6530078174c6d299fadc8b821838cb6c7432a107d7f124d31daefb5abcb19df9aa05b29b7e52f90dae57e3c6dc8e78c87399ad2be3281e8be9b30e33a93b7ff56601bc2b5ac14b48cec73e80a11ff35a33d6c84b0db61109d80bdcbe4a37a5dd70788f4919daf8fb9cf5d995232460d23afa10f3596fca9f4d9781f41d2ced485a839d95e0992cf04f6278c56ff8e5819c3c91f17aea31b97b4703bcb48d065d8f98715eaea5911cb24e14a258373ca7adfa50f6b4266ab97b1bf7b508319a7328c47330f17b173460e0cd1fba8b04ffc4ded80b2b4fe8e3eec880870ede1871f9c8678f7c08d9f17501e2d36a215c3b186ff8369c71fffb83d53d7a847272430e6b0ff4767059384765046452008fedd7e5380d8d3244db5ae874fb8db19952e0e4bdb659ac24837e572fe3ed7358e453d4781c7ab64c3112e142fedc6df8dd688985b52949f6e7faf343981eca6ca9cd91bad95864b5c141a120988b0f95f83b4bd333611e5a497dd6d084446dd8d006a37abde7cd3ebf018203739ab868ceb269922864cb60dbe21160aed9a06163ff9be6b5ea04c151ef530743f8e9456910909e924416d24f90cfaedd0aa665764a72b4d9ab6f2d59994cb284d9891d2617fd56c8baebd794cac8c64679122fb09257edb08a2b246d735952bbb1b4d9fa5406e7ebeeaa2bfce7219c8363ee04c09e1538ce48d970462bbbf35c8c21a7de3000667c577d638291e349e1b61ecd4584435bc78a84f3d8b4d76c20b7a347002f057e89d977789a2022bd789dd912685ff54e74396a9a894a549649768e11d00f8c3b9cdf3a15dea7dcf65054fb3ee28d345c52d5464d75d19a317e2df9d55f77d2e49bf74c142a034f86a9eb2591617373f5bbc70b959ae2646ab409d18eda4bb0b85d0178b9a41f14508323a877cd48b336b0a430ede6e9e1468d44e272f4513c4cedbdb7fd3e2434a6b8493300f15184eca87208898836a043070291ee4c51d15a92655a93cc95965a36c0935d065aa14065740fdfac11b7bbdb9823ce3922ddb7cda5d9bb1f2d17e3dd0b8a793d023c99214a8558e88722430e77912e006e41838e9cc7b185c4dfb3399865cc1b58df3e2c044dfe02503ef11a24f3b569cd6eea17f30d6c782a2e71f7ab1f71ba550184b405b711ec9e3f1e50736174db65c4c20fdbadc5637d86e346e119fd6599fb75b17c4836c61b9c3bf4186205574a6e90eb679e3b16285f35ad36044eb3ea15cb727d2095e9c19e8d469226615d94d05e2fef63023caa6e798b4fe0cf61329b83a28c1cddea8b7cdd1edc252e32b323c159263af5bf4948f52be7e28fb2f9a4f7dc4922d90ae7efcc21d7411394e4339ecc2af348f84b68fa2ac89e9c994d344da98f1c247f264da686ba0`

// 2048-word pre keystream (hex, comma-separated)
var goldenPre2048Hex = []string{
	"cf22eaa2", "f5f5bc1b", "535f195c", "7a31ead5", "a104bc4e", "c7d78dc7", "b813d378", "dee6a4f1",
	"05b9766a", "2c8c47e3", "af9b7604", "d66e477d", "fd4118f6", "2413ea6f", "14503020", "3b230199",
	"61f5d312", "88c8a48b", "e63201cc", "0d04d345", "33d7a4be", "5aaa7637", "4ae6bbe8", "71b98d61",
	"988c5eda", "bf5f3053", "8dba0034", "b48cd1ad", "db5fa326", "0232749f", "f26eba50", "19418bc9",
	"40145d42", "66e72ebb", "c4508bfc", "eb235d75", "11f62eee", "38c90067", "29054618", "4fd81791",
	"76aae90a", "9d7dba83", "208ce8a4", "475fba1d", "6e328b96", "95055d0f", "8541a2c0", "ac147439",
	"d2e745b2", "f9ba172b", "5723746c", "7df645e5", "a4c9175e", "cb9be8d7", "bbd82e88", "e2ab0001",
	"097dd17a", "3050a2f3", "68142f54", "8ee700cd", "b5b9d246", "dc8ca3bf", "ccc8e970", "f39bbae9",
	"1a6e8c62", "41415ddb", "9eaabb1c", "c57d8c95", "ec505e0e", "13232f87", "035f7538", "2a3246b1",
	"5105182a", "77d7e9a3", "fae717c4", "21b9e93d", "488cbab6", "6f5f8c2f", "5f9bd1e0", "866ea359",
	"ad4174d2", "d414464b", "317da38c", "58507505", "7f23467e", "a5f617f7", "96325da8", "bd052f21",
	"e3d8009a", "0aaad213", "d905a1f4", "ffd8736d", "26ab44e6", "4d7e165f", "3dba5c10", "648d2d89",
	"8b5fff02", "b232d07b", "0f9c2dbc", "366eff35", "5d41d0ae", "8414a227", "7450e7d8", "9b23b951",
	"c1f68aca", "e8c95c43", "6bd88a64", "92ab5bdd", "b97e2d56", "e050fecf", "d08d4480", "f76015f9",
	"1e32e772", "4505b8eb", "a26f162c", "c941e7a5", "f014b91e", "16e78a97", "0723d048", "2df6a1c1",
	"54c9733a", "7b9c44b3", "b35fd114", "da32a28d", "01057406", "27d8457f", "18148b30", "3ee75ca9",
	"65ba2e22", "8c8cff9b", "e9f65cdc", "10c92e55", "379bffce", "5e6ed147", "4eab16f8", "757de871",
	"9c50b9ea", "c3238b63", "4632b984", "6d058afd", "93d85c76", "baab2def", "aae773a0", "d1ba4519",
	"f88d1692", "1f5fe80b", "7cc9454c", "a39c16c5", "ca6ee83e", "f141b9b7", "e17dff68", "0850d0e1",
	"2f23a25a", "55f673d3", "245143b4", "4b24152d", "71f6e6a6", "98c9b81f", "8905fdd0", "afd8cf49",
	"d6aba0c2", "fd7e723b", "5ae7cf7c", "81baa0f5", "a88d726e", "cf6043e7", "bf9c8998", "e66f5b11",
	"0d422c8a", "3414fe03", "b7242c24", "ddf6fd9d", "04c9cf16", "2b9ca08f", "1bd8e640", "42abb7b9",
	"697e8932", "90515aab", "edbab7ec", "148d8965", "3b605ade", "62332c57", "526f7208", "79424381",
	"a01514fa", "c6e7e673", "feab72d4", "257e444d", "4c5115c6", "7323e73f", "63602cf0", "8a32fe69",
	"b105cfe2", "d7d8a15b", "3541fe9c", "5c14d015", "82e7a18e", "a9ba7307", "99f6b8b8", "c0c98a31",
	"e79c5baa", "0e6f2d23", "917e5b44", "b8512cbd", "df23fe36", "05f6cfaf", "f6331560", "1d05e6d9",
	"43d8b852", "6aab89cb", "c814e70c", "eee7b885", "15ba89fe", "3c8d5b77", "2cc9a128", "539c72a1",
	"7a6f441a", "a1421593", "6f9ce574", "966fb6ed", "bd428866", "e41559df", "d4519f90", "fb247109",
	"21f74282", "48ca13fb", "a633713c", "cd0642b5", "f3d9142e", "1aabe5a7", "0ae82b58", "31bafcd1",
	"588dce4a", "7f609fc3", "026fcde4", "29429f5d", "501570d6", "76e8424f", "67248800", "8df75979",
	"b4ca2af2", "db9cfc6b", "390659ac", "5fd92b25", "86abfc9e", "ad7ece17", "9dbb13c8", "c48de541",
	"eb60b6ba", "12338833", "49f71494", "70c9e60d", "979cb786", "be6f88ff", "aeabceb0", "d57ea029",
	"fc5171a2", "2324431b", "808da05c", "a76071d5", "ce33434e", "f50614c7", "e5425a78", "0c152bf1",
	"32e7fd6a", "59bacee3", "dcc9fd04", "039cce7d", "2a6f9ff6", "5142716f", "417eb720", "68518899",
	"8f245a12", "b5f72b8b", "136088cc", "3a335a45", "61062bbe", "87d8fd37", "781542e8", "9ee81461",
	"c5bae5da", "ec8db753", "51744f34", "784720ad", "9f19f226", "c5ecc39f", "b6290950", "dcfbdac9",
	"03ceac42", "2aa17dbb", "880adafc", "aeddac75", "d5b07dee", "fc834f67", "ecbf9518", "13926691",
	"3a65380a", "61380983", "e44737a4", "0b1a091d", "31ecda96", "58bfac0f", "48fbf1c0", "6fcec339",
	"96a194b2", "bd74662b", "1addc36c", "41b094e5", "6883665e", "8f5637d7", "7f927d88", "a6654f01",
	"cd38207a", "f40af1f3", "2bce7e54", "52a14fcd", "79742146", "a046f2bf", "90833870", "b75609e9",
	"de28db62", "04fbacdb", "62650a1c", "8937db95", "b00aad0e", "d6dd7e87", "c719c438", "edec95b1",
	"14bf672a", "3b9238a3", "bea166c4", "e574383d", "0c4709b6", "3319db2f", "235620e0", "4a28f259",
	"70fbc3d2", "97ce954b", "f537f28c", "1c0ac405", "42dd957e", "69b066f7", "59ecaca8", "80bf7e21",
	"a7924f9a", "ce652113", "9cbff0f4", "c392c26d", "ea6593e6", "1138655f", "0174ab10", "28477c89",
	"4f1a4e02", "75ed1f7b", "d3567cbc", "fa294e35", "20fc1fae", "47cef127", "380b36d8", "5ede0851",
	"85b0d9ca", "ac83ab43", "2f92d964", "5665aadd", "7d387c56", "a40b4dcf", "94479380", "bb1a64f9",
	"e1ed3672", "08c007eb", "6629652c", "8cfc36a5", "b3cf081e", "daa1d997", "cade1f48", "f1b0f0c1",
	"1883c23a", "3f5693b3", "771a2014", "9decf18d", "c4bfc306", "eb92947f", "dbceda30", "02a1aba9",
	"29747d22", "50474e9b", "adb0abdc", "d4837d55", "fb564ece", "22292047", "126565f8", "39383771",
	"600b08ea", "86ddda63", "09ed0884", "30bfd9fd", "5792ab76", "7e657cef", "6ea1c2a0", "95749419",
	"bc476592", "e31a370b", "4083944c", "675665c5", "8e29373e", "b4fc08b7", "a5384e68", "cc0b1fe1",
	"f2ddf15a", "19b0c2d3", "e80b92b4", "0ede642d", "35b135a6", "5c84071f", "4cc04cd0", "73931e49",
	"9a65efc2", "c138c13b", "1ea21e7c", "4574eff5", "6c47c16e", "931a92e7", "8356d898", "aa29aa11",
	"d0fc7b8a", "f7cf4d03", "7ade7b24", "a1b14c9d", "c8841e16", "ef56ef8f", "df933540", "066606b9",
	"2d38d832", "540ba9ab", "b17506ec", "d847d865", "ff1aa9de", "25ed7b57", "1629c108", "3cfc9281",
	"63cf63fa", "8aa23573", "c265c1d4", "e938934d", "100b64c6", "36de363f", "271a7bf0", "4ded4d69",
	"74c01ee2", "9b92f05b", "f8fc4d9c", "1fcf1f15", "46a1f08e", "6d74c207", "5db107b8", "8483d931",
	"ab56aaaa", "d2297c23", "5538aa44", "7c0b7bbd", "a2de4d36", "c9b11eaf", "b9ed6460", "e0c035d9",
	"07930752", "2e65d8cb", "8bcf360c", "b2a20785", "d974d8fe", "0047aa77", "f083f028", "1756c1a1",
	"3e29931a", "64fc6493", "33573474", "5a2a05ed", "80fcd766", "a7cfa8df", "980bee90", "bedec009",
	"e5b19182", "0c8462fb", "69edc03c", "90c091b5", "b793632e", "de6634a7", "cea27a58", "f5754bd1",
	"1c481d4a", "431aeec3", "c62a1ce4", "ecfcee5d", "13cfbfd6", "3aa2914f", "2aded700", "51b1a879",
	"788479f2", "9f574b6b", "fcc0a8ac", "23937a25", "4a664b9e", "71391d17", "617562c8", "88483441",
	"af1b05ba", "d5edd733", "0db16394", "3484350d", "5b570686", "8229d7ff", "72661db0", "9938ef29",
	"c00bc0a2", "e6de921b", "4447ef5c", "6b1ac0d5", "91ed924e", "b8c063c7", "a8fca978", "cfcf7af1",
	"f6a24c6a", "1d751de3", "a0844c04", "c7571d7d", "ee29eef6", "14fcc06f", "05390620", "2c0bd799",
	"52dea912", "79b17a8b", "d71ad7cc", "fdeda945", "24c07abe", "4b934c37", "3bcf91e8", "62a26361",
	"897534da", "b0480653", "7ea2d634", "a575a7ad", "cc487926", "f31b4a9f", "e3579050", "0a2a61c9",
	"30fd3342", "57d004bb", "b53961fc", "dc0c3375", "02df04ee", "29b1d667", "19ee1c18", "40c0ed91",
	"6793bf0a", "8e669083", "1175bea4", "3848901d", "5f1b6196", "85ee330f", "762a78c0", "9cfd4a39",
	"c3d01bb2", "eaa2ed2b", "480c4a6c", "6edf1be5", "95b1ed5e", "bc84bed7", "acc10488", "d393d601",
	"fa66a77a", "213978f3", "58fd0554", "7fcfd6cd", "a6a2a846", "cd7579bf", "bdb1bf70", "e48490e9",
	"0b576262", "322a33db", "8f93911c", "b6666295", "dd39340e", "040c0587", "f4484b38", "1b1b1cb1",
	"41edee2a", "68c0bfa3", "ebcfedc4", "12a2bf3d", "397590b6", "6048622f", "5084a7e0", "77577959",
	"9e2a4ad2", "c4fd1c4b", "2266798c", "49394b05", "700c1c7e", "96deedf7", "871b33a8", "adee0521",
	"d4c0d69a", "fb93a813", "c9ee77f4", "f0c1496d", "17941ae6", "3e66ec5f", "2ea33210", "55760389",
	"7c48d502", "a31ba67b", "008503bc", "2757d535", "4e2aa6ae", "74fd7827", "6539bdd8", "8c0c8f51",
	"b2df60ca", "d9b23243", "5cc16064", "839431dd", "aa670356", "d139d4cf", "c1761a80", "e848ebf9",
	"0f1bbd72", "35ee8eeb", "9357ec2c", "ba2abda5", "e0fd8f1e", "07d06097", "f80ca648", "1edf77c1",
	"45b2493a", "6c851ab3", "a448a714", "cb1b788d", "f1ee4a06", "18c11b7f", "08fd6130", "2fd032a9",
	"56a30422", "7d75d59b", "dadf32dc", "01b20455", "2884d5ce", "4f57a747", "3f93ecf8", "6666be71",
	"8d398fea", "b40c6163", "371b8f84", "5dee60fd", "84c13276", "ab9403ef", "9bd049a0", "c2a31b19",
	"e975ec92", "1048be0b", "6db21b4c", "9484ecc5", "bb57be3e", "e22a8fb7", "d266d568", "f939a6e1",
	"200c785a", "46df49d3", "153a19b4", "3c0ceb2d", "62dfbca6", "89b28e1f", "79eed3d0", "a0c1a549",
	"c79476c2", "ee67483b", "4bd0a57c", "72a376f5", "9976486e", "c04919e7", "b0855f98", "d7583111",
	"fe2b028a", "24fdd403", "a80d0224", "cedfd39d", "f5b2a516", "1c85768f", "0cc1bc40", "33948db9",
	"5a675f32", "813a30ab", "dea38dec", "05765f65", "2c4930de", "531c0257", "43584808", "6a2b1981",
	"90fdeafa", "b7d0bc73", "ef9448d4", "16671a4d", "3d39ebc6", "640cbd3f", "544902f0", "7b1bd469",
	"a1eea5e2", "c8c1775b", "262ad49c", "4cfda615", "73d0778e", "9aa34907", "8adf8eb8", "b1b26031",
	"d88531aa", "ff580323", "82673144", "a93a02bd", "d00cd436", "f6dfa5af", "e71beb60", "0deebcd9",
	"34c18e52", "5b945fcb", "b8fdbd0c", "dfd08e85", "06a35ffe", "2d763177", "1db27728", "448548a1",
	"6b581a1a", "922aeb93", "6085bb74", "87588ced", "ae2b5e66", "d4fe2fdf", "c53a7590", "ec0d4709",
	"12e01882", "39b2e9fb", "971c473c", "bdef18b5", "e4c1ea2e", "0b94bba7", "fbd10158", "22a3d2d1",
	"4976a44a", "704975c3", "f358a3e4", "1a2b755d", "40fe46d6", "67d1184f", "580d5e00", "7ee02f79",
	"a5b300f2", "cc85d26b", "29ef2fac", "50c20125", "7794d29e", "9e67a417", "8ea3e9c8", "b576bb41",
	"dc498cba", "031c5e33", "3adfea94", "61b2bc0d", "88858d86", "af585eff", "9f94a4b0", "c6677629",
	"ed3a47a2", "140d191b", "7176765c", "984947d5", "bf1c194e", "e5eeeac7", "d62b3078", "fcfe01f1",
	"23d0d36a", "4aa3a4e3", "cdb2d304", "f485a47d", "1b5875f6", "422b476f", "32678d20", "593a5e99",
	"800d3012", "a6e0018b", "04495ecc", "2b1c3045", "51ef01be", "78c1d337", "68fe18e8", "8fd0ea61",
	"b6a3bbda", "dd768d53", "abd15d34", "d2a42ead", "f9770026", "2049d19f", "10861750", "3758e8c9",
	"5e2bba42", "84fe8bbb", "e267e8fc", "093aba75", "300d8bee", "56e05d67", "471ca318", "6def7491",
	"94c2460a", "bb951783", "3ea445a4", "6577171d", "8c49e896", "b31cba0f", "a358ffc0", "ca2bd139",
	"f0fea2b2", "17d1742b", "753ad16c", "9c0da2e5", "c2e0745e", "e9b345d7", "d9ef8b88", "00c25d01",
	"27952e7a", "4e67fff3", "862b8c54", "acfe5dcd", "d3d12f46", "faa400bf", "eae04670", "11b317e9",
	"3885e962", "5f58badb", "bcc2181c", "e394e995", "0a67bb0e", "313a8c87", "2176d238", "4849a3b1",
	"6f1c752a", "95ef46a3", "18fe74c4", "3fd1463d", "66a417b6", "8d76e92f", "7db32ee0", "a4860059",
	"cb58d1d2", "f22ba34b", "4f95008c", "7667d205", "9d3aa37e", "c40d74f7", "b449baa8", "db1c8c21",
	"01ef5d9a", "28c22f13", "f71cfef4", "1defd06d", "44c2a1e6", "6b95735f", "5bd1b910", "82a48a89",
	"a9775c02", "d04a2d7b", "2db38abc", "54865c35", "7b592dae", "a22bff27", "926844d8", "b93b1651",
	"e00de7ca", "06e0b943", "89efe764", "b0c2b8dd", "d7958a56", "fe685bcf", "eea4a180", "157772f9",
	"3c4a4472", "631d15eb", "c086732c", "e75944a5", "0e2c161e", "34fee797", "253b2d48", "4c0dfec1",
	"72e0d03a", "99b3a1b3", "d1772e14", "f849ff8d", "1f1cd106", "45efa27f", "362be830", "5cfeb9a9",
	"83d18b22", "aaa45c9b", "080db9dc", "2ee08b55", "55b35cce", "7c862e47", "6cc273f8", "93954571",
	"ba6816ea", "e13ae863", "644a1684", "8b1ce7fd", "b1efb976", "d8c28aef", "c8fed0a0", "efd1a219",
	"16a47392", "3d77450b", "9ae0a24c", "c1b373c5", "e886453e", "0f5916b7", "ff955c68", "26682de1",
	"4d3aff5a", "740dd0d3", "4268a0b4", "693b722d", "900e43a6", "b6e1151f", "a71d5ad0", "cdf02c49",
	"f4c2fdc2", "1b95cf3b", "78ff2c7c", "9fd1fdf5", "c6a4cf6e", "ed77a0e7", "ddb3e698", "0486b811",
	"2b59898a", "522c5b03", "d53b8924", "fc0e5a9d", "22e12c16", "49b3fd8f", "39f04340", "60c314b9",
	"8795e632", "ae68b7ab", "0bd214ec", "32a4e665", "5977b7de", "804a8957", "7086cf08", "9759a081",
	"be2c71fa", "e4ff4373", "1cc2cfd4", "4395a14d", "6a6872c6", "913b443f", "817789f0", "a84a5b69",
	"cf1d2ce2", "f5effe5b", "53595b9c", "7a2c2d15", "a0fefe8e", "c7d1d007", "b80e15b8", "dee0e731",
	"05b3b8aa", "2c868a23", "af95b844", "d66889bd", "fd3b5b36", "240e2caf", "144a7260", "3b1d43d9",
	"61f01552", "88c2e6cb", "e62c440c", "0cff1585", "33d1e6fe", "5aa4b877", "4ae0fe28", "71b3cfa1",
	"9886a11a", "bf597293", "8db44274", "b48713ed", "db59e566", "022cb6df", "f268fc90", "193bce09",
	"400e9f82", "66e170fb", "c44ace3c", "eb1d9fb5", "11f0712e", "38c342a7", "28ff8858", "4fd259d1",
	"76a52b4a", "9d77fcc3", "20872ae4", "4759fc5d", "6e2ccdd6", "94ff9f4f", "853be500", "ac0eb679",
	"d2e187f2", "f9b4596b", "571db6ac", "7df08825", "a4c3599e", "cb962b17", "bbd270c8", "e2a54241",
	"097813ba", "304ae533", "680e7194", "8ee1430d", "b5b41486", "dc86e5ff", "ccc32bb0", "f395fd29",
	"1a68cea2", "413ba01b", "9ea4fd5c", "c577ced5", "ec4aa04e", "131d71c7", "0359b778", "2a2c88f1",
	"50ff5a6a", "77d22be3", "fae15a04", "21b42b7d", "4886fcf6", "6f59ce6f", "5f961420", "8668e599",
	"ad3bb712", "d40e888b", "3177e5cc", "584ab745", "7f1d88be", "a5f05a37", "962c9fe8", "bcff7161",
	"e3d242da", "0aa51453", "d8ffe434", "ffd2b5ad", "26a58726", "4d78589f", "3db49e50", "64876fc9",
	"8b5a4142", "b22d12bb", "0f966ffc", "36694175", "5d3c12ee", "840ee467", "744b2a18", "9b1dfb91",
	"c1f0cd0a", "e8c39e83", "6bd2cca4", "92a59e1d", "b9786f96", "e04b410f", "d08786c0", "f75a5839",
	"1e2d29b2", "44fffb2b", "a269586c", "c93c29e5", "f00efb5e", "16e1ccd7", "071e1288", "2df0e401",
	"54c3b57a", "7b9686f3", "b35a1354", "da2ce4cd", "00ffb646", "27d287bf", "180ecd70", "3ee19ee9",
	"65b47062", "8c8741db", "e9f09f1c", "10c37095", "3796420e", "5e691387", "4ea55938", "75782ab1",
	"9c4afc2a", "c31dcda3", "462cfbc4", "6cffcd3d", "93d29eb6", "baa5702f", "aae1b5e0", "d1b48759",
	"f88758d2", "1f5a2a4b", "7cc3878c", "a3965905", "ca692a7e", "f13bfbf7", "e17841a8", "084b1321",
	"2f1de49a", "55f0b613", "244b85f4", "4b1e576d", "71f128e6", "98c3fa5f", "89004010", "afd31189",
	"d6a5e302", "fd78b47b", "5ae211bc", "81b4e335", "a887b4ae", "cf5a8627", "bf96cbd8", "e6699d51",
	"0d3c6eca", "340f4043", "b71e6e64", "ddf13fdd", "04c41156", "2b96e2cf", "1bd32880", "42a5f9f9",
	"6978cb72", "904b9ceb", "edb4fa2c", "1487cba5", "3b5a9d1e", "622d6e97", "5269b448", "793c85c1",
	"a00f573a", "c6e228b3", "fea5b514", "2578868d", "4c4b5806", "731e297f", "635a6f30", "8a2d40a9",
	"b1001222", "d7d2e39b", "353c40dc", "5c0f1255", "82e1e3ce", "a9b4b547", "99f0faf8", "c0c3cc71",
	"e7969dea", "0e696f63", "91789d84", "b84b6efd", "df1e4076", "05f111ef", "f62d57a0", "1d002919",
	"43d2fa92", "6aa5cc0b", "c80f294c", "eee1fac5", "15b4cc3e", "3c879db7", "2cc3e368", "5396b4e1",
	"7a69865a", "a13c57d3", "6f9727b4", "9669f92d", "bd3ccaa6", "e40f9c1f", "d44be1d0", "fb1eb349",
	"21f184c2", "48c4563b", "a62db37c", "cd0084f5", "f3d3566e", "1aa627e7", "0ae26d98", "31b53f11",
	"5888108a", "7f5ae203", "026a1024", "293ce19d", "500fb316", "76e2848f", "671eca40", "8df19bb9",
	"b4c46d32", "db973eab", "39009bec", "5fd36d65", "86a63ede", "ad791057", "9db55608", "c4882781",
	"eb5af8fa", "122dca73", "49f156d4", "70c4284d", "9796f9c6", "be69cb3f", "aea610f0", "d578e269",
	"fc4bb3e2", "231e855b", "8087e29c", "a75ab415", "ce2d858e", "f5005707", "e53c9cb8", "0c0f6e31",
	"32e23faa", "59b51123", "dcc43f44", "039710bd", "2a69e236", "513cb3af", "4178f960", "684bcad9",
	"8f1e9c52", "b5f16dcb", "135acb0c", "3a2d9c85", "61006dfe", "87d33f77", "780f8528", "9ee256a1",
	"c5b5281a", "ec87f993", "bae2c974", "e1b59aed", "08886c66", "2f5b3ddf", "1f978390", "466a5509",
	"6d3d2682", "940ff7fb", "f179553c", "184c26b5", "3f1ef82e", "65f1c9a7", "562e0f58", "7d00e0d1",
	"a3d3b24a", "caa683c3", "4db5b1e4", "7488835d", "9b5b54d6", "c22e264f", "b26a6c00", "d93d3d79",
	"00100ef2", "26e2e06b", "844c3dac", "ab1f0f25", "d1f1e09e", "f8c4b217", "e900f7c8", "0fd3c941",
	"36a69aba", "5d796c33", "953cf894", "bc0fca0d", "e2e29b86", "09b56cff", "f9f1b2b0", "20c48429",
	"479755a2", "6e6a271b", "cbd3845c", "f2a655d5", "1979274e", "404bf8c7", "30883e78", "575b0ff1",
	"7e2de16a", "a500b2e3", "280fe104", "4ee2b27d", "75b583f6", "9c88556f", "8cc49b20", "b3976c99",
	"da6a3e12", "013d0f8b", "5ea66ccc", "85793e45", "ac4c0fbe", "d31ee137", "c35b26e8", "ea2df861",
	"1100c9da", "37d39b53", "6fa2a334", "967574ad", "bd484626", "e41b179f", "d4575d50", "fb2a2ec9",
	"21fd0042", "48cfd1bb", "a6392efc", "cd0c0075", "f3ded1ee", "1ab1a367", "0aede918", "31c0ba91",
	"58938c0a", "7f665d83", "02758ba4", "29485d1d", "501b2e96", "76ee000f", "672a45c0", "8dfd1739",
	"b4cfe8b2", "dba2ba2b", "390c176c", "5fdee8e5", "86b1ba5e", "ad848bd7", "9dc0d188", "c493a301",
	"eb66747a", "123945f3", "49fcd254", "70cfa3cd", "97a27546", "be7546bf", "aeb18c70", "d5845de9",
	"fc572f62", "232a00db", "80935e1c", "a7662f95", "ce39010e", "f50bd287", "e5481838", "0c1ae9b1",
	"32edbb2a", "59c08ca3", "dccfbac4", "03a28c3d", "2a755db6", "51482f2f", "418474e0", "68574659",
	"8f2a17d2", "b5fce94b", "1366468c", "3a391805", "610be97e", "87debaf7", "781b00a8", "9eedd221",
	"c5c0a39a", "ec937513", "baee44f4", "e1c1166d", "0893e7e6", "2f66b95f", "1fa2ff10", "4675d089",
	"6d48a202", "941b737b", "f184d0bc", "1857a235", "3f2a73ae", "65fd4527", "56398ad8", "7d0c5c51",
	"a3df2dca", "cab1ff43", "4dc12d64", "7493fedd", "9b66d056", "c239a1cf", "b275e780", "d948b8f9",
	"001b8a72", "26ee5beb", "8457b92c", "ab2a8aa5", "d1fd5c1e", "f8d02d97", "e90c7348", "0fdf44c1",
	"36b2163a", "5d84e7b3", "95487414", "bc1b458d", "e2ee1706", "09c0e87f", "f9fd2e30", "20cfffa9",
	"47a2d122", "6e75a29b", "cbdeffdc", "f2b1d155", "1984a2ce", "40577447", "3093b9f8", "57668b71",
	"7e395cea", "a50c2e63", "281b5c84", "4eee2dfd", "75c0ff76", "9c93d0ef", "8cd016a0", "b3a2e819",
	"da75b992", "01488b0b", "5eb1e84c", "8584b9c5", "ac578b3e", "d32a5cb7", "c366a268", "ea3973e1",
	"110c455a", "37df16d3", "0639e6b4", "2d0cb82d", "53df89a6", "7ab25b1f", "6aeea0d0", "91c17249",
	"b89443c2", "df67153b", "3cd0727c", "63a343f5", "8a76156e", "b148e6e7", "a1852c98", "c857fe11",
	"ef2acf8a", "15fda103", "990ccf24", "bfdfa09d", "e6b27216", "0d85438f", "fdc18940", "24945ab9",
	"4b672c32", "7239fdab", "cfa35aec", "f6762c65", "1d48fdde", "441bcf57", "34581508", "5b2ae681",
	"81fdb7fa", "a8d08973", "e09415d4", "0766e74d", "2e39b8c6", "550c8a3f", "4548cff0", "6c1ba169",
	"92ee72e2", "b9c1445b", "172aa19c", "3dfd7315", "64d0448e", "8ba31607", "7bdf5bb8", "a2b22d31",
	"c984feaa", "f057d023", "7366fe44", "9a39cfbd", "c10ca136", "e7df72af", "d81bb860", "feee89d9",
	"25c15b52", "4c942ccb", "a9fd8a0c", "d0d05b85", "f7a32cfe", "1e75fe77", "0eb24428", "358515a1",
	"5c57e71a", "832ab893", "51858874", "785859ed", "9f2b2b66", "c5fdfcdf", "b63a4290", "dd0d1409",
	"03dfe582", "2ab2b6fb", "881c143c", "aeeee5b5", "d5c1b72e", "fc9488a7", "ecd0ce58", "13a39fd1",
	"3a76714a", "614942c3", "e45870e4", "0b2b425d", "31fe13d6", "58d0e54f", "490d2b00", "6fdffc79",
	"96b2cdf2", "bd859f6b", "1aeefcac", "41c1ce25", "68949f9e", "8f677117", "7fa3b6c8", "a6768841",
	"cd4959ba", "f41c2b33", "2bdfb794", "52b2890d", "79855a86", "a0582bff", "909471b0", "b7674329",
	"de3a14a2", "050ce61b", "6276435c", "894914d5", "b01be64e", "d6eeb7c7", "c72afd78", "edfdcef1",
	"14d0a06a", "3ba371e3", "beb2a004", "e585717d", "0c5842f6", "332b146f", "23675a20", "4a3a2b99",
	"710cfd12", "97dfce8b", "f5492bcc", "1c1bfd45", "42eecebe", "69c1a037", "59fde5e8", "80d0b761",
	"a7a388da", "ce765a53", "9cd12a34", "c3a3fbad", "ea76cd26", "11499e9f", "0185e450", "2858b5c9",
	"4f2b8742", "75fe58bb", "d367b5fc", "fa3a8775", "210d58ee", "47e02a67", "381c7018", "5eef4191",
	"85c2130a", "ac94e483", "2fa412a4", "5676e41d", "7d49b596", "a41c870f", "9458ccc0", "bb2b9e39",
	"e1fe6fb2", "08d1412b", "663a9e6c", "8d0d6fe5", "b3e0415e", "dab312d7", "caef5888", "f1c22a01",
	"1894fb7a", "3f67ccf3", "772b5954", "9dfe2acd", "c4d0fc46", "eba3cdbf", "dbe01370", "02b2e4e9",
	"2985b662", "505887db", "adc1e51c", "d494b695", "fb67880e", "223a5987", "12769f38", "394970b1",
	"601c422a", "86ef13a3", "09fe41c4", "30d1133d", "57a3e4b6", "7e76b62f", "6eb2fbe0", "9585cd59",
	"bc589ed2", "e32b704b", "4094cd8c", "67679f05", "8e3a707e", "b50d41f7", "a54987a8", "cc1c5921",
	"f2ef2a9a", "19c1fc13", "e81ccbf4", "0eef9d6d", "35c26ee6", "5c95405f", "4cd18610", "73a45789",
	"9a772902", "c149fa7b", "1eb357bc", "45862935", "6c58faae", "932bcc27", "836811d8", "aa3ae351",
	"d10db4ca", "f7e08643", "7aefb464", "a1c285dd", "c8955756", "ef6828cf", "dfa46e80", "06773ff9",
	"2d4a1172", "541ce2eb", "b186402c", "d85911a5", "ff2be31e", "25feb497", "163afa48", "3d0dcbc1",
	"63e09d3a", "8ab36eb3", "c276fb14", "e949cc8d", "101c9e06", "36ef6f7f", "272bb530", "4dfe86a9",
	"74d15822", "9ba4299b", "f90d86dc", "1fe05855", "46b329ce", "6d85fb47", "5dc240f8", "84951271",
	"ab67e3ea", "d23ab563", "5549e384", "7c1cb4fd", "a2ef8676", "c9c257ef", "b9fe9da0", "e0d16f19",
	"07a44092", "2e77120b", "8be06f4c", "b2b340c5", "d986123e", "0058e3b7", "f0952968", "1767fae1",
	"3e3acc5a", "650d9dd3", "33686db4", "5a3b3f2d", "810e10a6", "a7e0e21f", "981d27d0", "beeff949",
	"e5c2cac2", "0c959c3b", "69fef97c", "90d1caf5", "b7a49c6e", "de776de7", "ceb3b398", "f5868511",
	"1c59568a", "432c2803", "c63b5624", "ed0e279d", "13e0f916", "3ab3ca8f", "2af01040", "51c2e1b9",
	"7895b332", "9f6884ab", "fcd1e1ec", "23a4b365", "4a7784de", "714a5657", "61869c08", "88596d81",
	"af2c3efa", "d5ff1073", "0dc29cd4", "34956e4d", "5b683fc6", "823b113f", "727756f0", "994a2869",
	"c01cf9e2", "e6efcb5b", "4459289c", "6b2bfa15", "91fecb8e", "b8d19d07", "a90de2b8", "cfe0b431",
	"f6b385aa", "1d865723", "a0958544", "c76856bd", "ee3b2836", "150df9af", "054a3f60", "2c1d10d9",
	"52efe252", "79c2b3cb", "d72c110c", "fdfee285", "24d1b3fe", "4ba48577", "3be0cb28", "62b39ca1",
	"89866e1a", "b0593f93", "7eb40f74", "a586e0ed", "cc59b266", "f32c83df", "e368c990", "0a3b9b09",
	"310e6c82", "57e13dfb", "b54a9b3c", "dc1d6cb5", "02f03e2e", "29c30fa7", "19ff5558", "40d226d1",
	"67a4f84a", "8e77c9c3", "1186f7e4", "3859c95d", "5f2c9ad6", "85ff6c4f", "763bb200", "9d0e8379",
	"c3e154f2", "eab4266b", "481d83ac", "6ef05525", "95c3269e", "bc95f817", "acd23dc8", "d3a50f41",
	"fa77e0ba", "214ab233", "590e3e94", "7fe1100d", "a6b3e186", "cd86b2ff", "bdc2f8b0", "e495ca29",
	"0b689ba2", "323b6d1b", "8fa4ca5c", "b6779bd5", "dd4a6d4e", "041d3ec7", "f4598478", "1b2c55f1",
	"41ff276a", "68d1f8e3", "ebe12704", "12b3f87d", "3986c9f6", "60599b6f", "5095e120", "7768b299",
	"9e3b8412", "c50e558b", "2277b2cc", "494a8445", "701d55be", "96f02737", "872c6ce8", "adff3e61",
	"d4d20fda", "fba4e153", "c9ffb134", "f0d282ad", "17a55426", "3e78259f", "2eb46b50", "55873cc9",
	"7c5a0e42", "a32cdfbb", "00963cfc", "27690e75", "4e3bdfee", "750eb167", "654af718", "8c1dc891",
	"b2f09a0a", "d9c36b83", "5cd299a4", "83a56b1d", "aa783c96", "d14b0e0f", "c18753c0", "e85a2539",
	"0f2cf6b2", "35ffc82b", "9369256c", "ba3bf6e5", "e10ec85e", "07e199d7", "f81ddf88", "1ef0b101",
	"45c3827a", "6c9653f3", "a459e054", "cb2cb1cd", "f1ff8346", "18d254bf", "090e9a70", "2fe16be9",
	"56b43d62", "7d870edb", "daf06c1c", "01c33d95", "28960f0e", "4f68e087", "3fa52638", "6677f7b1",
	"8d4ac92a", "b41d9aa3", "372cc8c4", "5dff9a3d", "84d26bb6", "aba53d2f", "9be182e0", "c2b45459",
	"e98725d2", "1059f74b", "6dc3548c", "94962605", "bb68f77e", "e23bc8f7", "d2780ea8", "f94ae021",
	"201db19a", "46f08313", "154b52f4", "3c1e246d", "62f0f5e6", "89c3c75f", "7a000d10", "a0d2de89",
	"c7a5b002", "ee78817b", "4be1debc", "72b4b035", "998781ae", "c05a5327", "b09698d8", "d7696a51",
	"fe3c3bca", "250f0d43", "a81e3b64", "cef10cdd", "f5c3de56", "1c96afcf", "0cd2f580", "33a5c6f9",
	"5a789872", "814b69eb", "deb4c72c", "058798a5", "2c5a6a1e", "532d3b97", "43698148", "6a3c52c1",
	"910f243a", "b7e1f5b3", "efa58214", "1678538d", "3d4b2506", "641df67f", "545a3c30", "7b2d0da9",
	"a1ffdf22", "c8d2b09b", "263c0ddc", "4d0edf55", "73e1b0ce", "9ab48247", "8af0c7f8", "b1c39971",
	"d8966aea", "ff693c63", "82786a84", "a94b3bfd", "d01e0d76", "f6f0deef", "e72d24a0", "0dfff619",
	"34d2c792", "5ba5990b", "b90ef64c", "dfe1c7c5", "06b4993e", "2d876ab7", "1dc3b068", "449681e1",
	"6b69535a", "923c24d3", "6096f4b4", "8769c62d", "ae3c97a6", "d50f691f", "c54baed0", "ec1e8049",
	"12f151c2", "39c4233b", "972d807c", "be0051f5", "e4d3236e", "0ba5f4e7", "fbe23a98", "22b50c11",
	"4987dd8a", "705aaf03", "f369dd24", "1a3cae9d", "410f8016", "67e2518f", "581e9740", "7ef168b9",
	"a5c43a32", "cc970bab", "2a0068ec", "50d33a65", "77a60bde", "9e78dd57", "8eb52308", "b587f481",
	"dc5ac5fa", "032d9773", "3af123d4", "61c3f54d", "8896c6c6", "af69983f", "9fa5ddf0", "c678af69",
	"ed4b80e2", "141e525b", "7187af9c", "985a8115", "bf2d528e", "e6002407", "d63c69b8", "fd0f3b31",
	"23e20caa", "4ab4de23", "cdc40c44", "f496ddbd", "1b69af36", "423c80af", "3278c660", "594b97d9",
	"801e6952", "a6f13acb", "045a980c", "2b2d6985", "52003afe", "78d30c77", "690f5228", "8fe223a1",
	"b6b4f51a", "dd87c693", "abe29674", "d2b567ed", "f9883966", "205b0adf", "10975090", "376a2209",
	"5e3cf382", "850fc4fb", "e279223c", "094bf3b5", "301ec52e", "56f196a7", "472ddc58", "6e00add1",
	"94d37f4a", "bba650c3", "3eb57ee4", "6588505d", "8c5b21d6", "b32df34f", "a36a3900", "ca3d0a79",
	"f10fdbf2", "17e2ad6b", "754c0aac", "9c1edc25", "c2f1ad9e", "e9c47f17", "da00c4c8", "00d39641",
	"27a667ba", "4e793933", "863cc594", "ad0f970d", "d3e26886", "fab539ff", "eaf17fb0", "11c45129",
}

// 2048-byte expected mid (hex)
const goldenMid2048Hex = `f6da153dab851f40db4e55c94b656e7329cf87f66924324150d8e501c8e79209b916b4673b03c3431fd713d8720bf9f25d1069b71eff43efe7e53dcab6b549a036b25f3ec137ce9f4c6e3f162375f44fc756ec78e8e1c657e67e6c336c544946eb989795edb59c3e08e0945baaeb3119d1a1ec48538c7e239f5e7db8425940de1af70f9ab3fb497b5798710ceaee40c6d8b64e47bd849efd0be4f4652dc783f7dfeff4a03917fc5503b230dda398de5da108e053d7fce3622a5d589cb7e92e38b67f93661a90a35283ab1c55245c8f9e655e2a9e88ec2d0e3505cd0f9e9e298694a08a8d752394108c1a97848c100be01d5c93667fd1af0dcb25e7a0b9ac660099bdcf29472115fec1adbe3176cde5b35fb4cf7655c65a57ccb8ad7943389cb599da46c66c4760f8feb47699b6141c86262837f0b5efeb1b6dc6d0905777472350d58fdeac6b2b8c65a75acf3b84236bbc2b8966877ef1b668df7c0f44ea23acaa3bb0d99901c3a80e8ecc1555d7fa306391b8b0b74e8c5bde19ffa082fdb498133a25a61caade99043cfd96f973263cb542674eec6a72a760a1140066d98a393659a84cc2557a6600acb760c83fb467bf99bce11532becf6325f4bd4e3ebad08bf176429d66567eb1cd9f40faba70b9b4464314dfd4b7ed24049fa6b02b73d66dc2d0146f08554a256ba02e94602b783e63d4c3c14bec1e6892ca79598ff599c89bddda503a07f33b7d4a2206c0861ad3e7e6ee1196383b852740e5c7c60080e6ea945468b6c71a5cd86aec719d084631b4253aae8923e4b940833eaf8d606ec7269b9546576b09c9709ec02cff3dfc47975ebc30a5df05cfad1902e7c2b3557c62024442f4a68bd158bb75476c4d8cc4451e56705bceb4982a8b16b03b0f671d5f4b17f222253e9247bc9a401ee5692ba12e318e4e77acbaf36a4ce419752fbabc37f4661faf6296646824d0dc710b3d8993e226e9438fdd9ef53826154d7e60642afd8c60f3773b1cc4917248a510ab67a779ad7bbe0dedf40880d8bee81d450cda4f77be8805961e478f7ed5ac7bbdc979461b8df8573bd8727508ad440c6f0c1e2ad27dd7fbdcc23d5f6e238306ec4d5374cc6111175ab3b56e6480f22e38a5ff8de14fadfe8a851348204f876cb3981ebcfacda8a12492212af19d8e404e85ad96bdb99bf576e561c3fd06d11da9bb488e10663b12721bf6293a4d42f0e3cd9b167adaef6c8b3248c46ed84db9ae14d38a6ed08f8db8a49a0adef0bb8f469f4c3ba05740c157f1c4fd7aba5b2a71a535d4603766a048f183d0067b7b4a769ede362ea8e21297fda8c41cf0e28f4304337924a5b24ae48f939799d1d4075039ce5630745ae762e23671a49ec8cddc235ead5a958446f73f714febfbd837938949655c8cc92e8593e368a52f5133319bfb7c7ab7206dc81188230146791b6aec3daae3cea629dda57defb832cf44866ac73e2a79cfe674a8ea792f16724612fec301a07788141a21b9ae54604af83399e192d0ee2d7d21672dfb0d8994f6d53b567e02a5f8c84e0919953211374a2b3522724753cab8dd74d19bced2e586dab2a7967f6ed8ccc09c46393ed3c24a291394883bc324c74a5994f645ecab1ec7de5a8e72fbc4b797180bbfd6314cd4bf1f55b6bf25ab37045717c86d9fe9d34d7338d7c3eec04d754e3bb62ab9daa5610eb6ce257947b587dcceb80e36ebd78325968292e77d63837989af4f118b555e6faf6ecb35d9841fe78124f7af89d7d194320268fd89695668035e60f36c06d429aa1bec2d889e5ce331d875bfff38d8fd8a4e2313311df4b597663dcb45f29f759d9f44fc8fc1210fc78929e25aef2d03192f2031e613f66b38995ac3ea0a94d4aab16e182d295426738fd753a7bb5c08a94b687f4be074dae330ecd70976ab49114699b08345dd14b105ddb4d1ad5e6a3d00702717b35b9d5a6d1d094569a5cad289767b475f8be9eeb18c85d94dbedc8fbbfdcd9850faadf62fd40cd18c1382392f99806997e7ee6c788419a6defce450f7bcf2ae1e8aab5f0388fcc590b60569afdf81689188cb47eb31dc130c6b2b3019d0760d58792ae652763b4576706e359517d19d28956a9d26ce3c0026390017237d62826401481fb21530bf55c6c658f51604bc46147f8d3e420bef52b5025adeaa4e142f4500aff3c8a0a266790f5f786e3f04a3426122e609076def3343f6c041825583f76e2a28b2e78909ee50a06a084b314a7102451ce0af3d3d923da73c852231f2b14e413fcbca942c5268a35c019e3e533e9cf5e7035617241dc444617db2a5473544c5d23f32dd382061f86db3c79469dfa8c84c88c2bd118843f804ec4792a8bb2a0c6fbd41792e5081dc32d7e238251f0a41799f8b95e576a45b2ee7ca3fcec3c66e21073c6cd24ba6dceb469e5361ae0b72c7d879a8ed524187942117a8b9b59fe9f196b3f195b2a023ed4fdb0a38247ae690b4b5db6210074af79d353c0b28f5ab59e09ee9ef62c75739342f82684b41a37654cc538af62a6fb6b56f627e3a2b0be46bb6032ada7992bc7ce5c19b4b41456d2792328fa0ce46350194c962108183e10a6978cf8cd9917a53280ff7d049c1cd4e28db91cd3d1dae2434429bbcd9a3402dd57d8e909b01f1e64fa239282e70a2b6759a3cad79aefea053a06200bcabe7426c458d57d435894b75b1388f8f4e03a5e0e06ab209095dbb4fd37c077881755f41ba0502b0d7972d98345834af8b4a5831af3bb6cf495f3f35d4bce87ea4c6dd5f2ef68c487652216842742703c763e832a6016c64c894664c7c9c8938e0f8c92bbb04a77933c6a960cd98e4aa7a6b5002aaec24734b448dca16db84c315d7b51916715f64ce181018c4521bf5b08c63463fd4`

// T19 (512B)
const goldenT19Hex = `36f2350cf898cca1297119a47819330968ef798c1c64d8c2b6f3a3f8a22919304cc8e2c25186617cf561a67760a715c9cb49e3eca3a804955e0c7dc612613d4676b8af7a4b8b58a69a5c91b81daac61e2bc06e872c50fac0815685a7c8d844621922b2132ae9b89c4f936c307aa8cebf9d1e1f76e350e3a700071cd648cdfdb7eecdd0b1607489662d8b50c0c0cc40dec4c9598dacb0e114a00d04c27e69dc2ad9e9eaa64209faf44b919c21bf75f044595216e12447a5352b8372c6f294f1791d2e382489289ad4dcfcdbad170a956b4c75b94d37119486ef088ecf4df7ce404e7a598f03fefa34241f0c89137bd36f1daefed755961702fb9dbf86cd54edae41b3cf64fcc8ee26b892fd7b6e0630b07a76531537ebccef893b44bfdb6aa5baea4340e23dc449e6744e73b7a44813c98f65b4d6ed4f2404b99bc76cda965fa1821c09ff797cc5b56bd1317d2ef0cd007060f6f8ca20f9e7c3fea0bc2c258072861234e094199ca759d918e40ed09de35cd8fba2be5168acd4818b5e1f2d9a14116df797714acedcd7f456b29e4b780cb61b085447dd52981017c683070a55a945bbe887c22f7e50626301df61faa8af5b4269b18e03bd668d2a3ff35767ad4dcb8ca64c582b5a1e02e1c138a3853ad31d3c0b6f214622e5ab33757f35f2de36889339952777c0053e91aa16290fece9999f5df123ae1a840df5d2d58a902832`

// T20 (512B)
const goldenT20Hex = `5bc1bcb595b7ee50503eae1088ecd3e8b4a3fc363afc8147cadb42bbfde981b906a249d0ef100c41dd867bfd76ff7136bcfb6343816ec507a7e409251aa905b2b2cb8df00e90962c5b864f3fc21811e766971854727a44fa31bebbe61b3e32f12c498838d7a02677378452b93ab341c59c401d1cc5fc397dc9c928e73430784245ef49d461882d03df95bc57e033f634818f1c17de7efd1dc7b3585955cfe6166d1de03f9f72aa4dba6a268759be668afaad7ee8d41bae654afc2dc68e0e91416735c58b550ee1972803dca6a736e448cc0f65d1942f967c47ec56fd3681d1cdcc1ccf305b910c6ebcc2e2e2b952b057fd6d74768bf2ab2fefab4b1acaf4d78a8cdb8add2c7b2a7d02550453a2f5a4f374237225d483d285faadfcab5a0d5c0b2770217687d081d6a9feaff8095e0f58df88d98e7f28792e51065700f1a6f7a03c6b3a6d9ccb9acdb2e5b4e312451443c493c295643362354a1d4c1beabdecbb97c091c637603166194e1f48b9eebfe86f38693ecf98c99ee1b6e7b041164710f0a7f6a1500756017e29782fde89d88f085f0e59a8ffaef986d180d7267120775b0c5d0afbacfdaad582d38475227324a3f4a5f2035405522d7a2b7c8dda8bdc40174611e0b7e6b1ce99c89f6e39683fb8efbee9184f1e493661306796c190c7ebbcedba4b1c4d1a65326334c592c39413441542b3e4b5e29dca9bcc3d6a3b6c`

// T21 (512B)
const goldenT21Hex = `021e077eed3669798c75c757b8332d13cb399369171c49bb9c716e1a1c4d72b041100e9b81bfe474fea04f3b0567e901073ad42e69d1cb0d22eb3ec689cd8423f7c474dd4799449161b540ff132548e664489981cc515f7f59487c6d5a888971fa398509d2af410fd462a96cb8c0a111bba1f1c18cc0c67cb55fa9e614b1c883060a4c29fb79c1d6eda4e1b9dc845d796bfe0d5ec2fb525a389135611e77cdd46996dcbd50596d1ae226c5894ad67cc5b29b1df9e93b7e4c13bdede6a56bd7df8ee75e7d30e1b487595fea1dcfb0e1af06334808eca08827cfba9b2faac93a41cbfe32d3eba3606e42aa1dffbfc24381f6ccec09289a686450e83db990bdd125686ac15e2e2f3fcb0000000000000000b443dbf173d737f8d47083390dd11faf0623ae65f92ba9c0d5b89b2598df50f4ebab1ef3708587a514c1c45daa1d41563ab4975ca693d4c225182be26d484343caf5bccb97b0d90f28014c5c1384a07a9abc971b3ed5df21dab1272002eca0193a5fb942e68d5629855116c4e972c1611fb557aa48ffd4e2ee626909572bace2f8bb30429a04c036dd38b70f83f21bf45ff8a6bf1e562e3118a7a120ba373c36b001317600e69f84e9b13e67e29d9a95bcd387709e77ec249ba67742a2b0c0dc5cd035959cb1b286cbb0da889a585b9812fa374465285ccbe2b21d9257995f0724654c0338b19d931ffe0366d70a2a14`
