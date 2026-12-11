package main

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestX1OwnerCommandsRemoved: the v2 owner-device commands are gone (X1, E2E-7).
func TestX1OwnerCommandsRemoved(t *testing.T) {
	t.Setenv("LIONKEY_HOME", filepath.Join(t.TempDir(), "lionkey"))
	for _, cmd := range []string{"init", "countersign", "grant", "fulfill", "revoke-grant", "passkeys", "approver"} {
		var out, errOut bytes.Buffer
		if code := Run([]string{cmd}, strings.NewReader(""), &out, &errOut); code != exitUsage || !strings.Contains(errOut.String(), "unknown command") {
			t.Errorf("%s: exit %d, stderr %q; want unknown command", cmd, code, errOut.String())
		}
	}
	var out, errOut bytes.Buffer
	Run([]string{"help"}, strings.NewReader(""), &out, &errOut)
	for _, gone := range []string{"countersign", "fulfill", "approver", "passkeys"} {
		if strings.Contains(errOut.String(), gone) {
			t.Errorf("usage still lists %q: %q", gone, errOut.String())
		}
	}
}

// TestX1EnrollRefusesOwnerKind: `enroll --kind owner` is a usage error.
func TestX1EnrollRefusesOwnerKind(t *testing.T) {
	t.Setenv("LIONKEY_HOME", filepath.Join(t.TempDir(), "lionkey"))
	var out, errOut bytes.Buffer
	if code := Run([]string{"enroll", "--kind", "owner", "--name", "Mac", "--api", "http://127.0.0.1:1"}, strings.NewReader(""), &out, &errOut); code != exitUsage {
		t.Fatalf("enroll --kind owner: exit %d, want usage", code)
	}
}

// TestX1AddWithoutSetupAsksForSetup: without lk3 setup, `add` no longer falls back to the owner path.
func TestX1AddWithoutSetupAsksForSetup(t *testing.T) {
	t.Setenv("LIONKEY_HOME", filepath.Join(t.TempDir(), "lionkey"))
	var out, errOut bytes.Buffer
	if code := Run([]string{"add", "openai:api"}, strings.NewReader("sk-x\n"), &out, &errOut); code != exitUsage || !strings.Contains(errOut.String(), "lionkey setup") {
		t.Fatalf("add without setup: exit %d, stderr %q", code, errOut.String())
	}
}

// TestGetCommandRemoved rejects get for both buffered and file output.
func TestGetCommandRemoved(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("LIONKEY_HOME", dir)
	if err := os.WriteFile(filepath.Join(dir, "device.json"), nil, 0600); err != nil {
		t.Fatal(err)
	}

	check := func(out io.Writer) {
		t.Helper()
		var errOut bytes.Buffer
		code := Run([]string{"get", "--reveal", "openai:api"}, strings.NewReader(""), out, &errOut)
		if code != exitUsage || !strings.Contains(errOut.String(), "unknown command") || !strings.Contains(errOut.String(), "lionkey 不會把金鑰值顯示出來；需要時請到供應商重新產生。") {
			t.Fatalf("get: exit %d, stderr %q", code, errOut.String())
		}
	}

	var apiOut, apiErr bytes.Buffer
	if code := Run([]string{"get", "--api", "http://127.0.0.1:1", "--reveal", "openai:api"}, strings.NewReader(""), &apiOut, &apiErr); code != exitUsage || !strings.Contains(apiErr.String(), "unknown command") || apiOut.Len() != 0 {
		t.Fatalf("get with API override: exit %d, stdout %q, stderr %q", code, apiOut.String(), apiErr.String())
	}

	var out bytes.Buffer
	check(&out)
	if out.Len() != 0 {
		t.Fatalf("buffer stdout = %q, want empty", out.String())
	}
	file, err := os.CreateTemp(t.TempDir(), "stdout")
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	check(file)
	info, err := file.Stat()
	if err != nil || info.Size() != 0 {
		t.Fatalf("file stdout: info = %v, err = %v; want empty", info, err)
	}

	for _, args := range [][]string{nil, {"help"}} {
		var stdout, stderr bytes.Buffer
		if code := Run(args, strings.NewReader(""), &stdout, &stderr); code != exitUsage {
			t.Errorf("%v: exit %d, want usage", args, code)
		}
		usage := stderr.String()
		if !strings.Contains(usage, "usage: lionkey <") || strings.Contains(usage, "|get|") {
			t.Errorf("%v: unexpected usage %q", args, usage)
		}
	}
}
