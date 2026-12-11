package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	core "lionkey.com.tw/core"
)

func TestUnprotectedRefusesInterpreters(t *testing.T) {
	cases := []struct {
		name      string
		cmdName   string
		symlinkTo string
	}{
		{name: "sh", cmdName: "sh"},
		{name: "bash_upper", cmdName: "BASH"},
		{name: "zsh", cmdName: "zsh"},
		{name: "python_version", cmdName: "python3.12"},
		{name: "node_version", cmdName: "node20"},
		{name: "php_version", cmdName: "php8.3"},
		{name: "env", cmdName: "env"},
		{name: "sudo", cmdName: "sudo"},
		{name: "make", cmdName: "make"},
		{name: "xargs", cmdName: "xargs"},
		{name: "symlink_to_sh", cmdName: "tool", symlinkTo: "/bin/sh"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			binDir := t.TempDir()
			target := filepath.Join(binDir, tc.cmdName)
			if tc.symlinkTo != "" {
				if err := os.Symlink(tc.symlinkTo, target); err != nil {
					t.Fatalf("symlink %s -> %s: %v", target, tc.symlinkTo, err)
				}
			} else {
				if err := os.WriteFile(target, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
					t.Fatalf("write fake interpreter: %v", err)
				}
			}
			t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))

			approvalCalled := false
			prevSetup := unprotectedApprovalSetup
			unprotectedApprovalSetup = func(ctx context.Context, api string, labels []string, tell io.Writer) (func(ctx context.Context, text string) error, map[string]string, core.TrustState, string, error) {
				approvalCalled = true
				return nil, nil, core.TrustState{}, "", errors.New("approval setup must not be called")
			}
			t.Cleanup(func() {
				unprotectedApprovalSetup = prevSetup
			})

			loadCalled := false
			withStubProxyLoadValues(t, func(api string, labels []string) (map[string][]byte, error) {
				loadCalled = true
				return nil, errors.New("load values must not be called")
			})

			var out, errOut bytes.Buffer
			err := runCommand([]string{"--unprotected", "--item", "gh-pat=GH_TOKEN", "--", tc.cmdName}, strings.NewReader(""), &out, &errOut)
			if err == nil {
				t.Fatalf("expected error for interpreter %q, got nil", tc.cmdName)
			}
			if approvalCalled {
				t.Fatalf("unprotectedApprovalSetup was called for refused command %q", tc.cmdName)
			}
			if loadCalled {
				t.Fatalf("proxyLoadValues was called for refused command %q", tc.cmdName)
			}
			if !strings.Contains(err.Error(), "不保護模式不能直接執行腳本直譯器或 shell") {
				t.Fatalf("err = %q, want Traditional Chinese interpreter refusal", err.Error())
			}
		})
	}
}

func TestUnprotectedWaitErrorWrapped(t *testing.T) {
	t.Run("helper_wraps_wait_error", func(t *testing.T) {
		sentinel := errors.New("waitpid failed")
		err := classifyUnprotectedWaitError(sentinel)
		if err == nil {
			t.Fatal("expected non-nil error")
		}
		if !errors.Is(err, sentinel) {
			t.Fatalf("err = %v, want errors.Is(sentinel)", err)
		}
		if !strings.Contains(err.Error(), "client: wait for command:") {
			t.Fatalf("err = %q, want wait prefix", err.Error())
		}
		if strings.Contains(err.Error(), "<nil>") {
			t.Fatalf("err = %q, must not contain <nil>", err.Error())
		}
	})

	t.Run("sigkill_child", func(t *testing.T) {
		scriptPath := filepath.Join(t.TempDir(), "kill-self")
		if err := os.WriteFile(scriptPath, []byte("#!/bin/sh\nkill -9 $$\n"), 0o755); err != nil {
			t.Fatalf("write kill-self script: %v", err)
		}

		prevSetup := unprotectedApprovalSetup
		unprotectedApprovalSetup = func(ctx context.Context, api string, labels []string, tell io.Writer) (func(ctx context.Context, text string) error, map[string]string, core.TrustState, string, error) {
			return func(ctx context.Context, text string) error {
				return nil
			}, map[string]string{"gh-pat": "item-1"}, core.TrustState{VaultID: strings.Repeat("a", 64), RPID: "app.example.com"}, "mach-1", nil
		}
		t.Cleanup(func() {
			unprotectedApprovalSetup = prevSetup
		})

		withStubProxyLoadValues(t, func(api string, labels []string) (map[string][]byte, error) {
			return map[string][]byte{"gh-pat": []byte("secret")}, nil
		})

		var out, errOut bytes.Buffer
		err := runCommand([]string{"--unprotected", "--item", "gh-pat=GH_TOKEN", "--", scriptPath}, strings.NewReader(""), &out, &errOut)
		if err == nil {
			t.Fatal("expected error from killed child, got nil")
		}
		var exitErr *childExitError
		if !errors.As(err, &exitErr) {
			t.Fatalf("err = %T (%v), want *childExitError", err, err)
		}
		if strings.Contains(err.Error(), "<nil>") {
			t.Fatalf("err = %q, must not contain <nil>", err.Error())
		}
	})
}

func TestUnprotectedRotateHint(t *testing.T) {
	marker := filepath.Join(t.TempDir(), "ran")
	script := writeMarkerScript(t, marker, "0")

	prevSetup := unprotectedApprovalSetup
	unprotectedApprovalSetup = func(ctx context.Context, api string, labels []string, tell io.Writer) (func(ctx context.Context, text string) error, map[string]string, core.TrustState, string, error) {
		return func(ctx context.Context, text string) error {
			return nil
		}, map[string]string{"gh-pat": "item-1"}, core.TrustState{VaultID: strings.Repeat("a", 64), RPID: "app.example.com"}, "mach-1", nil
	}
	t.Cleanup(func() {
		unprotectedApprovalSetup = prevSetup
	})

	withStubProxyLoadValues(t, func(api string, labels []string) (map[string][]byte, error) {
		return map[string][]byte{"gh-pat": []byte("secret")}, nil
	})

	var out, errOut bytes.Buffer
	err := runCommand([]string{"--unprotected", "--item", "gh-pat=GH_TOKEN", "--", script}, strings.NewReader(""), &out, &errOut)
	if err != nil {
		t.Fatalf("runCommand failed: %v (stderr: %s)", err, errOut.String())
	}
	if !strings.Contains(errOut.String(), "換一把新的") {
		t.Fatalf("stderr %q does not contain rotate hint", errOut.String())
	}
}
