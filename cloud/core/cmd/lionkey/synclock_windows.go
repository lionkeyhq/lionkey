//go:build windows

package main

import (
	"errors"
	"fmt"

	"lionkey.com.tw/core/client"
)

// lionkey sync writes into the Linux systemd credential store; it is not
// supported on Windows, so the lock is never taken there.
func acquireSyncStateLock(dir string) (*syncStateLock, error) {
	return nil, fmt.Errorf("%w: %v", client.ErrInvalidState, errors.New("lionkey sync is not supported on Windows"))
}

func (l *syncStateLock) Close() error { return nil }
