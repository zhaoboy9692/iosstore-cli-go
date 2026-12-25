//go:build darwin

package fairplay

import "syscall"

func statTimestampsEqual(before, after *syscall.Stat_t) bool {
	return before.Mtimespec == after.Mtimespec && before.Ctimespec == after.Ctimespec
}
