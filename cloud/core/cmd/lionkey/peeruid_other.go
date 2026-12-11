//go:build !darwin && !linux

package main

import (
	"errors"
	"net"
	"os"
)

// socketPeerUID reports that peer credentials are unavailable on this platform.
func socketPeerUID(c *net.UnixConn) (int, error) {
	return 0, errors.New("peer credentials are not supported on this platform")
}

// fileOwner reports that the file owner cannot be determined on this platform.
func fileOwner(fi os.FileInfo) (int, bool) {
	return 0, false
}
