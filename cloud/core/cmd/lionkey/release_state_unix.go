//go:build !windows

package main

import (
	"os"
	"syscall"
)

func lockReleaseFile(f *os.File) error { return syscall.Flock(int(f.Fd()), syscall.LOCK_EX) }
func unlockReleaseFile(f *os.File)     { _ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN) }
