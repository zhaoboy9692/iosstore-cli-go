//go:build !darwin && !linux

package main

// disableEcho is a no-op on platforms without termios support here.
func disableEcho(fd int) func() { return nil }
