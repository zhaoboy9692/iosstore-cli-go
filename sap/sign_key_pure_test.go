package sap

import (
	"encoding/hex"
	"testing"
)

func TestDeriveSAPKey16Sessions(t *testing.T) {
	wantHex := [3]string{
		"d5a9eaac82c5cdafcc50e72a5b8df068",
		"16c7234450cae946eac77f6885df38b1",
		"c401919ea0f8721fb9566eaa5d6e83dd",
	}
	for i, o := range fullDynSessionOracles {
		v, rep := fullDynBuildSetupReply(t, o)
		ss, err := NewPureSAPSession(v.r1, v.r2, v.r3, v.tvSec, v.tvUsec, rep)
		if err != nil {
			t.Fatalf("%s: NewPureSAPSession: %v", o.name, err)
		}
		got := deriveSAPKey16(ss.Handshake.PostPass.E30)
		if hex.EncodeToString(got[:]) != wantHex[i] {
			t.Fatalf("%s: got K0=%x, want %s", o.name, got, wantHex[i])
		}
		if ss.Tables == nil || !ss.Tables.hasKey16 || ss.Tables.key16 != got {
			t.Fatalf("%s: SAPSessionTables key16 mismatch", o.name)
		}
	}
}

func TestSolveGF2Basis8(t *testing.T) {
	basis := [8]uint32{
		0xfbadf84c & 0xfdfedffd,
		0x64b45e40 & 0xfdfedffd,
		0x72c61b94 & 0xfdfedffd,
		0x7d31beec & 0xfdfedffd,
		0x4edb4027 & 0xfdfedffd,
		0x1041384d & 0xfdfedffd,
		0x48a4dd6d & 0xfdfedffd,
		0x2a3f220c & 0xfdfedffd,
	}
	for x := 0; x < 256; x++ {
		var target uint32
		for b := 0; b < 8; b++ {
			if (x>>uint(b))&1 != 0 {
				target ^= basis[b]
			}
		}
		got := solveGF2Basis8(basis, target)
		if got != byte(x) {
			t.Fatalf("solveGF2Basis8(%d): got %d", x, got)
		}
	}
}
