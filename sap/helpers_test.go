package sap

import (
	"os"
	"path/filepath"
	"testing"
)

func fixturePath(parts ...string) string {
	all := append([]string{"..", "..", "analysis", "samples"}, parts...)
	return filepath.Join(all...)
}

func readFixture(t *testing.T, parts ...string) []byte {
	t.Helper()
	p := fixturePath(parts...)
	b, err := os.ReadFile(p)
	if err != nil {
		t.Skipf("optional read fixture %s: %v", p, err)
	}
	return b
}
