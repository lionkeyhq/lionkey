//go:build !darwin

package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestMenubarUnsupportedOutsideDarwin(t *testing.T) {
	err := runMenubar(nil, &bytes.Buffer{}, &bytes.Buffer{})
	if err == nil || classifyError(err) != exitUsage || !strings.Contains(err.Error(), "macOS") {
		t.Fatalf("expected macOS usage error, got %v", err)
	}
}
