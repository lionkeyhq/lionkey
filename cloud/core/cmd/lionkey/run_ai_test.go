package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var initialAITestBinary = func() string {
	abs, err := filepath.Abs(os.Args[0])
	if err != nil {
		return os.Args[0]
	}
	return abs
}()

func withStubProxyApprovalSetup(t *testing.T, fn func(ctx context.Context, api string, bindings []proxyBinding, tell io.Writer) (proxyApprover, error)) {
	t.Helper()
	orig := proxyApprovalSetup
	proxyApprovalSetup = fn
	t.Cleanup(func() {
		proxyApprovalSetup = orig
	})
}

func setupIsolatedAIProjectDir(t *testing.T) (string, string) {
	t.Helper()
	home := t.TempDir()
	proj := filepath.Join(home, "project")
	if err := os.MkdirAll(proj, 0o755); err != nil {
		t.Fatalf("mkdir project: %v", err)
	}
	t.Setenv("HOME", home)
	t.Chdir(proj)
	return home, proj
}

func dumpAIHarnessChildEnv(t *testing.T, extraArgs ...string) (map[string]string, string, error) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	args := append([]string{}, extraArgs...)
	args = append(args, "--", initialAITestBinary, "-test.run=^TestHelperProcessProxyEnvArg$", "--", "dump_env")
	err := runAICommand(args, strings.NewReader(""), &stdout, &stderr)
	if err != nil {
		return nil, stderr.String(), err
	}
	envMap := make(map[string]string)
	if unmarshalErr := json.Unmarshal(stdout.Bytes(), &envMap); unmarshalErr != nil {
		t.Fatalf("unmarshal child env %q: %v", stdout.String(), unmarshalErr)
	}
	return envMap, stderr.String(), nil
}

func TestHelperProcessAI(t *testing.T) {
	sep := -1
	for i, arg := range os.Args {
		if arg == "--" {
			sep = i
			break
		}
	}
	if sep < 0 || sep+1 >= len(os.Args) {
		return
	}
	switch os.Args[sep+1] {
	case "ai_sleep_and_call":
		time.Sleep(1 * time.Second)
		base := os.Getenv("CLOUDFLARE_API_BASE_URL")
		key := os.Getenv("CLOUDFLARE_API_TOKEN")
		req, err := http.NewRequest(http.MethodGet, base+"/zones", nil)
		if err != nil {
			os.Exit(3)
		}
		req.Header.Set("Authorization", "Bearer "+key)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			os.Exit(4)
		}
		_ = resp.Body.Close()
		os.Exit(0)
	default:
		return
	}
}

func TestAIHarnessRemovesSecretEnv(t *testing.T) {
	setupIsolatedAIProjectDir(t)
	withStubProxyLoadValues(t, func(api string, labels []string) (map[string][]byte, error) {
		t.Fatalf("proxyLoadValues should not be called without keys")
		return nil, nil
	})

	secrets := map[string]string{
		"MY_API_TOKEN":          "secret-val-token",
		"AWS_SECRET_ACCESS_KEY": "secret-val-aws",
		"GITHUB_TOKEN":          "secret-val-github",
		"NODE_OPTIONS":          "--require=/tmp/secret-node.js",
		"HTTPS_PROXY":           "http://proxy-secret.example:8080",
		"DYLD_INSERT_LIBRARIES": "/tmp/secret-dyld.dylib",
	}
	for k, v := range secrets {
		t.Setenv(k, v)
	}
	t.Setenv("GOPATH", "/tmp/test-gopath")
	t.Setenv("JAVA_HOME", "/tmp/test-javahome")

	childEnv, errOut, err := dumpAIHarnessChildEnv(t)
	if err != nil {
		t.Fatalf("runAICommand failed: %v (stderr=%s)", err, errOut)
	}

	for name, val := range secrets {
		if got, exists := childEnv[name]; exists {
			t.Fatalf("expected secret env %s to be removed, got %q", name, got)
		}
		if !strings.Contains(errOut, name) {
			t.Fatalf("expected stderr to list removed env %s, got %q", name, errOut)
		}
		if strings.Contains(errOut, val) {
			t.Fatalf("stderr leaked value for %s: %q", name, errOut)
		}
	}
	if !strings.Contains(errOut, "已從 AI 的環境移除") {
		t.Fatalf("expected removal summary in stderr, got %q", errOut)
	}

	if childEnv["GOPATH"] != "/tmp/test-gopath" {
		t.Fatalf("expected GOPATH preserved, got %q", childEnv["GOPATH"])
	}
	if childEnv["JAVA_HOME"] != "/tmp/test-javahome" {
		t.Fatalf("expected JAVA_HOME preserved, got %q", childEnv["JAVA_HOME"])
	}
	if childEnv["PATH"] == "" {
		t.Fatalf("expected PATH preserved")
	}
	if childEnv["NO_PROXY"] != "127.0.0.1,localhost" {
		t.Fatalf("expected NO_PROXY=127.0.0.1,localhost, got %q", childEnv["NO_PROXY"])
	}
	sess := childEnv["LIONKEY_AI_SESSION"]
	if len(sess) != 16 {
		t.Fatalf("expected 16-char LIONKEY_AI_SESSION, got %q", sess)
	}
	if _, err := hex.DecodeString(sess); err != nil {
		t.Fatalf("expected hex LIONKEY_AI_SESSION, got %q: %v", sess, err)
	}
}

func TestAIHarnessMountsProjectKeys(t *testing.T) {
	_, proj := setupIsolatedAIProjectDir(t)
	const realSecret = "REAL-CF-PROJECT-SECRET"

	if err := os.WriteFile(filepath.Join(proj, ".lionkey.json"), []byte(`{"keys":{"cloudflare":"cf-proj"}}`), 0o600); err != nil {
		t.Fatalf("write .lionkey.json: %v", err)
	}

	withStubProxyLoadValues(t, func(api string, labels []string) (map[string][]byte, error) {
		return map[string][]byte{"cf-proj": []byte(realSecret)}, nil
	})
	withStubProxyApprovalSetup(t, func(ctx context.Context, api string, bindings []proxyBinding, tell io.Writer) (proxyApprover, error) {
		return nil, nil
	})

	childEnv, errOut, err := dumpAIHarnessChildEnv(t)
	if err != nil {
		t.Fatalf("runAICommand failed: %v (stderr=%s)", err, errOut)
	}

	token := childEnv["CLOUDFLARE_API_TOKEN"]
	if !strings.HasPrefix(token, "lkfake_") {
		t.Fatalf("expected CLOUDFLARE_API_TOKEN starting with lkfake_, got %q", token)
	}
	if token == realSecret {
		t.Fatalf("child received real secret")
	}
	baseURL := childEnv["CLOUDFLARE_API_BASE_URL"]
	if !strings.HasPrefix(baseURL, "http://127.0.0.1:") {
		t.Fatalf("expected CLOUDFLARE_API_BASE_URL pointing to 127.0.0.1, got %q", baseURL)
	}
	if strings.Contains(errOut, realSecret) {
		t.Fatalf("stderr leaked real secret")
	}
}

func TestAIHarnessNoProjectNoKeys(t *testing.T) {
	setupIsolatedAIProjectDir(t)

	withStubProxyLoadValues(t, func(api string, labels []string) (map[string][]byte, error) {
		t.Fatalf("proxyLoadValues should not be called when no keys are configured")
		return nil, nil
	})

	childEnv, errOut, err := dumpAIHarnessChildEnv(t)
	if err != nil {
		t.Fatalf("runAICommand failed: %v (stderr=%s)", err, errOut)
	}

	for _, k := range []string{
		"CLOUDFLARE_API_TOKEN",
		"CLOUDFLARE_API_BASE_URL",
		"OPENAI_API_KEY",
		"OPENAI_BASE_URL",
		"ANTHROPIC_API_KEY",
		"ANTHROPIC_BASE_URL",
		"SUPABASE_ACCESS_TOKEN",
		"SUPABASE_API_URL",
	} {
		if _, exists := childEnv[k]; exists {
			t.Fatalf("expected no proxy var %s, got %q", k, childEnv[k])
		}
	}

	const wantMsg = "lionkey：這個專案沒有指定金鑰，AI 只會看到被清掉的環境。"
	if !strings.Contains(errOut, wantMsg) {
		t.Fatalf("expected warning %q in stderr, got %q", wantMsg, errOut)
	}
}

func TestAIHarnessFlagOverridesProject(t *testing.T) {
	_, proj := setupIsolatedAIProjectDir(t)
	const realOpenAISecret = "REAL-OPENAI-FLAG-SECRET"

	if err := os.WriteFile(filepath.Join(proj, ".lionkey.json"), []byte(`{"keys":{"cloudflare":"cf-proj"}}`), 0o600); err != nil {
		t.Fatalf("write .lionkey.json: %v", err)
	}

	var gotLabels []string
	withStubProxyLoadValues(t, func(api string, labels []string) (map[string][]byte, error) {
		gotLabels = append([]string(nil), labels...)
		return map[string][]byte{"oa-flag": []byte(realOpenAISecret)}, nil
	})
	withStubProxyApprovalSetup(t, func(ctx context.Context, api string, bindings []proxyBinding, tell io.Writer) (proxyApprover, error) {
		return nil, nil
	})

	childEnv, errOut, err := dumpAIHarnessChildEnv(t, "--key", "openai=oa-flag")
	if err != nil {
		t.Fatalf("runAICommand failed: %v (stderr=%s)", err, errOut)
	}

	if len(gotLabels) != 1 || gotLabels[0] != "oa-flag" {
		t.Fatalf("expected only oa-flag loaded, got %v", gotLabels)
	}
	if !strings.HasPrefix(childEnv["OPENAI_API_KEY"], "lkfake_") {
		t.Fatalf("expected fake OPENAI_API_KEY, got %q", childEnv["OPENAI_API_KEY"])
	}
	if !strings.HasPrefix(childEnv["OPENAI_BASE_URL"], "http://127.0.0.1:") {
		t.Fatalf("expected local OPENAI_BASE_URL, got %q", childEnv["OPENAI_BASE_URL"])
	}
	if _, exists := childEnv["CLOUDFLARE_API_TOKEN"]; exists {
		t.Fatalf("expected project cloudflare key not mounted when --key overrides")
	}
	if _, exists := childEnv["CLOUDFLARE_API_BASE_URL"]; exists {
		t.Fatalf("expected project cloudflare base URL not mounted when --key overrides")
	}
}

func TestAIHarnessUnknownProviderUsageError(t *testing.T) {
	_, proj := setupIsolatedAIProjectDir(t)

	var stdout, stderr bytes.Buffer
	err := runAICommand(
		[]string{"--key", "unknown=lbl", "--", initialAITestBinary, "-test.run=^TestHelperProcessProxyEnvArg$", "--", "dump_env"},
		strings.NewReader(""),
		&stdout,
		&stderr,
	)
	if err == nil {
		t.Fatalf("expected usage error for unknown CLI provider")
	}
	var cliErr *cliError
	if !errors.As(err, &cliErr) || cliErr.code != exitUsage {
		t.Fatalf("expected exitUsage error for CLI flag, got %v", err)
	}

	if err := os.WriteFile(filepath.Join(proj, ".lionkey.json"), []byte(`{"keys":{"unknown":"lbl"}}`), 0o600); err != nil {
		t.Fatalf("write .lionkey.json: %v", err)
	}
	stdout.Reset()
	stderr.Reset()
	err = runAICommand(
		[]string{"--", initialAITestBinary, "-test.run=^TestHelperProcessProxyEnvArg$", "--", "dump_env"},
		strings.NewReader(""),
		&stdout,
		&stderr,
	)
	if err == nil {
		t.Fatalf("expected usage error for unknown project config provider")
	}
	cliErr = nil
	if !errors.As(err, &cliErr) || cliErr.code != exitUsage {
		t.Fatalf("expected exitUsage error for .lionkey.json, got %v", err)
	}
}

func TestAIHarnessKeepsLocaleAndHome(t *testing.T) {
	home, _ := setupIsolatedAIProjectDir(t)

	t.Setenv("LC_ALL", "en_US.UTF-8")
	t.Setenv("LC_AUTH", "keep-lc-auth")
	t.Setenv("LANG", "zh_TW.UTF-8")

	childEnv, errOut, err := dumpAIHarnessChildEnv(t)
	if err != nil {
		t.Fatalf("runAICommand failed: %v (stderr=%s)", err, errOut)
	}

	if childEnv["LC_ALL"] != "en_US.UTF-8" {
		t.Fatalf("expected LC_ALL=en_US.UTF-8, got %q", childEnv["LC_ALL"])
	}
	if childEnv["LC_AUTH"] != "keep-lc-auth" {
		t.Fatalf("expected LC_* protected even when matching AUTH, got %q", childEnv["LC_AUTH"])
	}
	if childEnv["HOME"] != home {
		t.Fatalf("expected HOME=%q, got %q", home, childEnv["HOME"])
	}
	if childEnv["LANG"] != "zh_TW.UTF-8" {
		t.Fatalf("expected LANG=zh_TW.UTF-8, got %q", childEnv["LANG"])
	}
}

func TestAIHarnessLifetimeCap(t *testing.T) {
	setupIsolatedAIProjectDir(t)

	origLifetime := aiSessionMaxLifetime
	aiSessionMaxLifetime = 200 * time.Millisecond
	t.Cleanup(func() {
		aiSessionMaxLifetime = origLifetime
	})

	withStubProxyLoadValues(t, func(api string, labels []string) (map[string][]byte, error) {
		return map[string][]byte{"cf-prod": []byte("REAL-CF-SECRET")}, nil
	})
	withStubProxyApprovalSetup(t, func(ctx context.Context, api string, bindings []proxyBinding, tell io.Writer) (proxyApprover, error) {
		return nil, nil
	})

	var stdout, stderr bytes.Buffer
	err := runAICommand(
		[]string{"--key", "cloudflare=cf-prod", "--", initialAITestBinary, "-test.run=^TestHelperProcessAI$", "--", "ai_sleep_and_call"},
		strings.NewReader(""),
		&stdout,
		&stderr,
	)
	var childErr *childExitError
	if !errors.As(err, &childErr) || childErr.code == 0 {
		t.Fatalf("expected child HTTP call to fail after proxy lifetime cap, got err=%v (stderr=%s)", err, stderr.String())
	}
	if !strings.Contains(stderr.String(), "超過") {
		t.Fatalf("expected lifetime warning containing 「超過」, got %q", stderr.String())
	}
}
