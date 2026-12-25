package fairplay

import "testing"

func TestMachOArchitectureNames(t *testing.T) {
	if got := MachOArchitecture(0x0100000c, 2); got != "arm64e" {
		t.Fatalf("got %q, want arm64e", got)
	}
	if got := MachOArchitecture(0x0100000c, 0); got != "arm64" {
		t.Fatalf("got %q, want arm64", got)
	}
	if got := MachOArchitecture(7, 3); got != "cpu-0x7" {
		t.Fatalf("got %q, want cpu-0x7", got)
	}
}
