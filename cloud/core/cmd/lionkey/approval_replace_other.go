//go:build !windows

package main

import "os"

func replaceLocalApprovalFile(src, dst string) error { return os.Rename(src, dst) }
