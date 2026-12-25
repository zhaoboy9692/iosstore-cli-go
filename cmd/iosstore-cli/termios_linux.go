//go:build linux

package main

import (
	"syscall"
	"unsafe"
)

// disableEcho turns terminal echo off for fd and returns a restore function.
func disableEcho(fd int) func() {
	var saved syscall.Termios
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), uintptr(syscall.TCGETS), uintptr(unsafe.Pointer(&saved)))
	if errno != 0 {
		return nil
	}
	hidden := saved
	hidden.Lflag &^= syscall.ECHO
	_, _, errno = syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), uintptr(syscall.TCSETS), uintptr(unsafe.Pointer(&hidden)))
	if errno != 0 {
		return nil
	}
	return func() {
		_, _, _ = syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), uintptr(syscall.TCSETS), uintptr(unsafe.Pointer(&saved)))
	}
}
