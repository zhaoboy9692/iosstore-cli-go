package adi

import (
	"encoding/hex"
	"sync"
	"testing"
)

// Golden vectors captured from libCoreADI.so (tools/adi_t16_pure.py REFERENCE).
var t16Golden = []struct {
	name   string
	length int
	mul    int
	add    int
	square bool
	f48Hex string
	tagHex string
}{
	{"len27", 27, 29, 11, false, "22298ae90b7e07cbfe3a17e7aaf3b2860f34da6b", "f66bd6a7fafb48088e1619122164867f0f34da6b"},
	{"len37", 37, 29, 11, false, "fdbc03ecd8d6cd332e0ebb047555aadc9b644cae", "c8ac2f4bdd3e2df9062e60c47bb76c689b644cae"},
	{"len53", 53, 7, 3, false, "a97984db177660175eea1dbe18dbc376808b5ee3", "a3f35c747408fe90d3522233a677d983808b5ee3"},
	{"len64", 64, 13, 5, false, "4190bef58076fcc07212a8f28ce9a9a89bc6b4a1", "febf9ea48913b166d159570294637bf09bc6b4a1"},
	{"len100", 100, 29, 11, false, "af90f1051bfed36e4fa98ccca583877d6a3adf0b", "8342d36d330896918fd020763e737c676a3adf0b"},
	{"len256", 256, 0, 7, true, "2074c308bbfeafdd8e6ff3eaba2cbfe063af0ba7", "1e3cd47988ad261b690ac14695728a9f63af0ba7"},
}

func t16Body(g struct {
	name   string
	length int
	mul    int
	add    int
	square bool
	f48Hex string
	tagHex string
}) []byte {
	b := make([]byte, g.length)
	for i := range b {
		if g.square {
			b[i] = byte(i*i + g.add)
		} else {
			b[i] = byte(i*g.mul + g.add)
		}
	}
	return b
}

func TestT16Pure(t *testing.T) {
	for _, g := range t16Golden {
		g := g
		t.Run(g.name, func(t *testing.T) {
			body := t16Body(g)
			want, err := hex.DecodeString(g.tagHex)
			if err != nil {
				t.Fatal(err)
			}
			got, err := ComputeSPIMTag(body)
			if err != nil {
				t.Fatalf("ComputeSPIMTag: %v", err)
			}
			diff := 0
			for i := 0; i < 20; i++ {
				if got[i] != want[i] {
					diff++
				}
			}
			if diff != 0 {
				t.Fatalf("%s: %d/20 bytes differ\n got %x\nwant %x", g.name, diff, got, want)
			}
			t.Logf("%s: 20/20 bytes 0-diff", g.name)
		})
	}
}

func TestT16PureConcurrent(t *testing.T) {
	want := make([][20]byte, len(t16Golden))
	for i, g := range t16Golden {
		tag, err := ComputeSPIMTag(t16Body(g))
		if err != nil {
			t.Fatal(err)
		}
		want[i] = tag
	}
	var wg sync.WaitGroup
	for w := 0; w < 4; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for r := 0; r < 3; r++ {
				for i, g := range t16Golden {
					got, err := ComputeSPIMTag(t16Body(g))
					if err != nil {
						t.Errorf("worker %d %s: %v", w, g.name, err)
						return
					}
					if got != want[i] {
						t.Errorf("worker %d %s: mismatch got %x want %x", w, g.name, got, want[i])
						return
					}
				}
			}
		}(w)
	}
	wg.Wait()
}

func TestT16PureTooShort(t *testing.T) {
	if _, err := ComputeSPIMTag(make([]byte, 26)); err == nil {
		t.Fatal("expected error for short body")
	}
}
