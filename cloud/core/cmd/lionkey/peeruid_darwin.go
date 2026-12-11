//go:build darwin

package main

import (
	"net"
	"os"
	"syscall"

	"golang.org/x/sys/unix"
)

// socketPeerUID returns the uid of the process on the other end of c.
func socketPeerUID(c *net.UnixConn) (int, error) {
	var cred *unix.Xucred
	var err error
	raw, _ := c.SyscallConn()
	cerr := raw.Control(func(fd uintptr) {
		cred, err = unix.GetsockoptXucred(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERCRED)
	})
	if err != nil {
		return 0, err
	}
	if cerr != nil {
		return 0, cerr
	}
	if cred == nil {
		return 0, syscall.EINVAL
	}
	return int(cred.Uid), nil
}

// fileOwner returns the uid of the file's owner, if it can be determined.
func fileOwner(fi os.FileInfo) (int, bool) {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, false
	}
	return int(st.Uid), true
}
