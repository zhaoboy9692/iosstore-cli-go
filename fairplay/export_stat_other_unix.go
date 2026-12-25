//go:build unix && !darwin

package fairplay

import "syscall"

func statTimestampsEqual(before, after *syscall.Stat_t) bool {
	return before.Mtim == after.Mtim && before.Ctim == after.Ctim
}
