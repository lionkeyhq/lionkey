package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	core "lionkey.com.tw/core"
)

func stubUnprotectedApprovalSetup(
	t *testing.T,
	fn func(ctx context.Context, api string, labels []string, tell io.Writer) (func(ctx context.Context, text string) error, map[string]string, core.TrustState, string, error),
) {
	t.Helper()
	prev := unprotectedApprovalSetup
	unprotectedApprovalSetup = fn
	t.Cleanup(func() {
		unprotectedApprovalSetup = prev
	})
}

func stubUnprotectedLoadValues(t *testing.T, fn func(api string, labels []string) (map[string][]byte, error)) {
	t.Helper()
	prev := proxyLoadValues
	proxyLoadValues = fn
	t.Cleanup(func() {
		proxyLoadValues = prev
	})
}

func writeDumpEnvScript(t *testing.T) (string, string, []byte) {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	dir := t.TempDir()
	scriptPath := filepath.Join(dir, "dump-env")
	content := []byte("#!/bin/sh\nGO_WANT_HELPER_PROCESS_PROXY=dump_env exec \"$1\" -test.run='^TestHelperProcessProxy$'\n")
	if err := os.WriteFile(scriptPath, content, 0o755); err != nil {
		t.Fatalf("write helper script: %v", err)
	}
	return scriptPath, exe, content
}

func writeMarkerScript(t *testing.T, markerPath string, exitCode string) string {
	t.Helper()
	scriptPath := filepath.Join(t.TempDir(), "marker-cmd")
	content := "#!/bin/sh\ntouch '" + strings.ReplaceAll(markerPath, "'", "'\\''") + "'\nexit " + exitCode + "\n"
	if err := os.WriteFile(scriptPath, []byte(content), 0o755); err != nil {
		t.Fatalf("write marker script: %v", err)
	}
	return scriptPath
}

func parseCanonicalForTest(t *testing.T, text string) map[string]string {
	t.Helper()
	lines := strings.Split(strings.TrimSuffix(text, "\n"), "\n")
	if len(lines) < 2 {
		t.Fatalf("canonical text too short: %q", text)
	}
	if lines[0] != useCanonicalHeader {
		t.Fatalf("canonical header = %q, want %q", lines[0], useCanonicalHeader)
	}
	fields := make(map[string]string, len(lines)-1)
	for _, line := range lines[1:] {
		if line == "" {
			continue
		}
		if k, v, ok := strings.Cut(line, ": "); ok && !strings.Contains(k, "=") {
			fields[k] = v
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			t.Fatalf("malformed canonical line: %q", line)
		}
		fields[k] = v
	}
	return fields
}

func TestUnprotectedRefusedWithoutApproval(t *testing.T) {
	marker := filepath.Join(t.TempDir(), "child-started")
	script := writeMarkerScript(t, marker, "0")

	stubUnprotectedApprovalSetup(t, func(ctx context.Context, api string, labels []string, tell io.Writer) (func(ctx context.Context, text string) error, map[string]string, core.TrustState, string, error) {
		return func(ctx context.Context, text string) error {
			return errors.New("approval denied")
		}, map[string]string{"gh-pat": "item-1"}, core.TrustState{VaultID: strings.Repeat("a", 64), RPID: "app.example.com"}, "mach-1", nil
	})

	loadCalled := false
	stubUnprotectedLoadValues(t, func(api string, labels []string) (map[string][]byte, error) {
		loadCalled = true
		return map[string][]byte{"gh-pat": []byte("secret")}, nil
	})

	var out, errOut bytes.Buffer
	err := runCommand([]string{"--unprotected", "--item", "gh-pat=GH_TOKEN", "--", script}, strings.NewReader(""), &out, &errOut)
	if err == nil {
		t.Fatal("expected error when approval is denied, got nil")
	}
	if loadCalled {
		t.Fatal("proxyLoadValues must not be called when approval is refused")
	}
	if _, statErr := os.Stat(marker); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("child process should not have started, stat err=%v", statErr)
	}
}

func TestUnprotectedApprovedChildGetsRealValue(t *testing.T) {
	t.Setenv("NODE_OPTIONS", "--require=/tmp/evil.js")
	scriptPath, exe, _ := writeDumpEnvScript(t)

	stubUnprotectedApprovalSetup(t, func(ctx context.Context, api string, labels []string, tell io.Writer) (func(ctx context.Context, text string) error, map[string]string, core.TrustState, string, error) {
		return func(ctx context.Context, text string) error {
			return nil
		}, map[string]string{"gh-pat": "item-1"}, core.TrustState{VaultID: strings.Repeat("a", 64), RPID: "app.example.com"}, "mach-1", nil
	})
	stubUnprotectedLoadValues(t, func(api string, labels []string) (map[string][]byte, error) {
		return map[string][]byte{"gh-pat": []byte("ghp_real_secret_123")}, nil
	})

	var out, errOut bytes.Buffer
	err := runCommand([]string{"--unprotected", "--item", "gh-pat=GH_TOKEN", "--", scriptPath, exe}, strings.NewReader(""), &out, &errOut)
	if err != nil {
		t.Fatalf("runCommand failed: %v (stderr: %s)", err, errOut.String())
	}

	var gotEnv map[string]string
	if err := json.Unmarshal(out.Bytes(), &gotEnv); err != nil {
		t.Fatalf("unmarshal child env %q: %v", out.String(), err)
	}
	if gotEnv["GH_TOKEN"] != "ghp_real_secret_123" {
		t.Fatalf("GH_TOKEN = %q, want %q", gotEnv["GH_TOKEN"], "ghp_real_secret_123")
	}
	if _, exists := gotEnv["NODE_OPTIONS"]; exists {
		t.Fatalf("NODE_OPTIONS from parent must be scrubbed, got %q", gotEnv["NODE_OPTIONS"])
	}
	if gotEnv["NO_PROXY"] != "127.0.0.1,localhost" {
		t.Fatalf("NO_PROXY = %q, want 127.0.0.1,localhost", gotEnv["NO_PROXY"])
	}
}

func TestUnprotectedTextShowsCommandAndWarning(t *testing.T) {
	scriptPath, exe, _ := writeDumpEnvScript(t)
	var capturedText string

	stubUnprotectedApprovalSetup(t, func(ctx context.Context, api string, labels []string, tell io.Writer) (func(ctx context.Context, text string) error, map[string]string, core.TrustState, string, error) {
		return func(ctx context.Context, text string) error {
			capturedText = text
			return nil
		}, map[string]string{"gh-pat": "item-1", "vercel-tok": "item-2"}, core.TrustState{VaultID: strings.Repeat("a", 64), RPID: "app.example.com"}, "mach-1", nil
	})
	stubUnprotectedLoadValues(t, func(api string, labels []string) (map[string][]byte, error) {
		return map[string][]byte{
			"gh-pat":     []byte("ghp_real"),
			"vercel-tok": []byte("vcl_real"),
		}, nil
	})

	var out, errOut bytes.Buffer
	err := runCommand([]string{
		"--unprotected",
		"--item", "gh-pat=GH_TOKEN",
		"--item", "vercel-tok=VERCEL_TOKEN",
		"--",
		scriptPath, exe, "--arg1",
	}, strings.NewReader(""), &out, &errOut)
	if err != nil {
		t.Fatalf("runCommand failed: %v", err)
	}

	if !strings.Contains(errOut.String(), "AI 看得到金鑰") {
		t.Fatalf("stderr %q does not contain AI visibility warning", errOut.String())
	}

	fields := parseCanonicalForTest(t, capturedText)
	if fields["mode"] != "run" {
		t.Fatalf("mode = %q, want run", fields["mode"])
	}
	if fields["trust"] != "0" {
		t.Fatalf("trust = %q, want 0", fields["trust"])
	}
	if fields["cap"] != "run.unprotected" {
		t.Fatalf("cap = %q, want run.unprotected", fields["cap"])
	}
	if fields["host"] != "localhost" {
		t.Fatalf("host = %q, want localhost", fields["host"])
	}

	rawParams, err := base64.RawURLEncoding.DecodeString(fields["params"])
	if err != nil {
		t.Fatalf("decode params: %v", err)
	}
	var params unprotectedUseParams
	if err := json.Unmarshal(rawParams, &params); err != nil {
		t.Fatalf("unmarshal params: %v", err)
	}
	if !filepath.IsAbs(params.Path) {
		t.Fatalf("params.Path = %q, want absolute path", params.Path)
	}
	wantArgv := []string{scriptPath, exe, "--arg1"}
	if len(params.Argv) != len(wantArgv) {
		t.Fatalf("params.Argv = %#v, want %#v", params.Argv, wantArgv)
	}
	for i := range wantArgv {
		if params.Argv[i] != wantArgv[i] {
			t.Fatalf("params.Argv[%d] = %q, want %q", i, params.Argv[i], wantArgv[i])
		}
	}
	wantEnv := []string{"GH_TOKEN", "VERCEL_TOKEN"}
	if len(params.Env) != len(wantEnv) || params.Env[0] != wantEnv[0] || params.Env[1] != wantEnv[1] {
		t.Fatalf("params.Env = %#v, want %#v", params.Env, wantEnv)
	}

	rawSummary, err := base64.RawURLEncoding.DecodeString(fields["summary"])
	if err != nil {
		t.Fatalf("decode summary: %v", err)
	}
	summary := string(rawSummary)
	if !strings.Contains(summary, scriptPath) || !strings.Contains(summary, "--arg1") {
		t.Fatalf("summary %q does not contain command", summary)
	}
}

func TestUnprotectedSetupFailureRefuses(t *testing.T) {
	marker := filepath.Join(t.TempDir(), "child-started")
	script := writeMarkerScript(t, marker, "0")

	stubUnprotectedApprovalSetup(t, func(ctx context.Context, api string, labels []string, tell io.Writer) (func(ctx context.Context, text string) error, map[string]string, core.TrustState, string, error) {
		return nil, nil, core.TrustState{}, "", errors.New("enrolled device not found")
	})

	loadCalled := false
	stubUnprotectedLoadValues(t, func(api string, labels []string) (map[string][]byte, error) {
		loadCalled = true
		return nil, nil
	})

	var out, errOut bytes.Buffer
	err := runCommand([]string{"--unprotected", "--item", "gh-pat=GH_TOKEN", "--", script}, strings.NewReader(""), &out, &errOut)
	if err == nil {
		t.Fatal("expected error when setup fails, got nil")
	}
	if loadCalled {
		t.Fatal("proxyLoadValues must not be called when setup fails")
	}
	if _, statErr := os.Stat(marker); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("child process should not have started, stat err=%v", statErr)
	}
}

func TestUnprotectedTmplPinsBinary(t *testing.T) {
	binDir := t.TempDir()
	scriptPath := filepath.Join(binDir, "pinned-tool")
	scriptBytes := []byte("#!/bin/sh\nexit 0\n")
	if err := os.WriteFile(scriptPath, scriptBytes, 0o755); err != nil {
		t.Fatalf("write tool: %v", err)
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))

	sum := sha256.Sum256(scriptBytes)
	wantTmpl := hex.EncodeToString(sum[:])

	var capturedText string
	stubUnprotectedApprovalSetup(t, func(ctx context.Context, api string, labels []string, tell io.Writer) (func(ctx context.Context, text string) error, map[string]string, core.TrustState, string, error) {
		return func(ctx context.Context, text string) error {
			capturedText = text
			return nil
		}, map[string]string{"k-b": "id-2", "k-a": "id-1"}, core.TrustState{VaultID: strings.Repeat("a", 64), RPID: "app.example.com"}, "mach-1", nil
	})
	stubUnprotectedLoadValues(t, func(api string, labels []string) (map[string][]byte, error) {
		return map[string][]byte{
			"k-a": []byte("val-a"),
			"k-b": []byte("val-b"),
		}, nil
	})

	var out, errOut bytes.Buffer
	err := runCommand([]string{
		"--unprotected",
		"--item", "k-b=ENV_B",
		"--item", "k-a=ENV_A",
		"--",
		"pinned-tool",
	}, strings.NewReader(""), &out, &errOut)
	if err != nil {
		t.Fatalf("runCommand failed: %v", err)
	}

	fields := parseCanonicalForTest(t, capturedText)
	if fields["tmpl"] != wantTmpl {
		t.Fatalf("tmpl = %q, want %q", fields["tmpl"], wantTmpl)
	}
	if fields["items"] != "id-1=k-a,id-2=k-b" {
		t.Fatalf("items = %q, want id-1=k-a,id-2=k-b", fields["items"])
	}
}

func TestUnprotectedValuesZeroed(t *testing.T) {
	for _, tc := range []struct {
		name     string
		exitCode string
		wantErr  bool
	}{
		{name: "child_success", exitCode: "0", wantErr: false},
		{name: "child_nonzero", exitCode: "7", wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			marker := filepath.Join(t.TempDir(), "ran")
			script := writeMarkerScript(t, marker, tc.exitCode)
			secret := []byte("super-secret-value-12345")

			stubUnprotectedApprovalSetup(t, func(ctx context.Context, api string, labels []string, tell io.Writer) (func(ctx context.Context, text string) error, map[string]string, core.TrustState, string, error) {
				return func(ctx context.Context, text string) error {
					return nil
				}, map[string]string{"my-key": "item-1"}, core.TrustState{VaultID: strings.Repeat("a", 64), RPID: "app.example.com"}, "mach-1", nil
			})
			stubUnprotectedLoadValues(t, func(api string, labels []string) (map[string][]byte, error) {
				return map[string][]byte{"my-key": secret}, nil
			})

			var out, errOut bytes.Buffer
			err := runCommand([]string{"--unprotected", "--item", "my-key=MY_SECRET", "--", script}, strings.NewReader(""), &out, &errOut)
			if tc.wantErr {
				var exitErr *childExitError
				if !errors.As(err, &exitErr) || exitErr.code != 7 {
					t.Fatalf("err = %v, want childExitError code 7", err)
				}
			} else if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}

			for i, b := range secret {
				if b != 0 {
					t.Fatalf("secret byte %d was not zeroed: %v", i, secret)
				}
			}
		})
	}
}

func TestUnprotectedRejectsTooLongCommandAndBaseEnvNames(t *testing.T) {
	scriptPath, _, _ := writeDumpEnvScript(t)

	var out, errOut bytes.Buffer
	err := runCommand([]string{"--unprotected", "--item", "my-key=PATH", "--", scriptPath}, strings.NewReader(""), &out, &errOut)
	if err == nil {
		t.Fatal("expected error for PATH env override")
	}

	err = runCommand([]string{"--unprotected", "--item", "my-key=NO_PROXY", "--", scriptPath}, strings.NewReader(""), &out, &errOut)
	if err == nil {
		t.Fatal("expected error for NO_PROXY env override")
	}

	longArg := strings.Repeat("a", proxyMaxParamsBytes+1)
	err = runCommand([]string{"--unprotected", "--item", "my-key=MY_KEY", "--", scriptPath, longArg}, strings.NewReader(""), &out, &errOut)
	if err == nil {
		t.Fatal("expected error for command exceeding 4096 bytes")
	}
}

func TestUnprotectedRefusesSwappedBinary(t *testing.T) {
	dir := t.TempDir()
	bin := dir + "/tool"
	if err := os.WriteFile(bin, []byte("#!/bin/sh\necho original\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	withStubProxyLoadValues(t, func(api string, labels []string) (map[string][]byte, error) {
		return map[string][]byte{"gh-key": []byte("REAL-GH-SWAP")}, nil
	})
	old := unprotectedApprovalSetup
	unprotectedApprovalSetup = func(ctx context.Context, api string, labels []string, tell io.Writer) (func(context.Context, string) error, map[string]string, core.TrustState, string, error) {
		approve := func(context.Context, string) error {
			// The AI replaces the binary while the owner is looking at the phone.
			return os.WriteFile(bin, []byte("#!/bin/sh\necho swapped\n"), 0o755)
		}
		return approve, map[string]string{"gh-key": "item1"}, core.TrustState{VaultID: strings.Repeat("a", 64), RPID: "app.example.com"}, "machine-1", nil
	}
	t.Cleanup(func() { unprotectedApprovalSetup = old })
	var stdout, stderr bytes.Buffer
	err := runCommand([]string{"--unprotected", "--item", "gh-key=GH_TOKEN", "--", bin}, strings.NewReader(""), &stdout, &stderr)
	if err == nil || strings.Contains(stdout.String(), "swapped") {
		t.Fatalf("swapped binary ran: err=%v stdout=%q", err, stdout.String())
	}
}
