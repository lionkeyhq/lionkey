package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"testing"
)

func TestHelperProcessProxy(t *testing.T) {
	mode := os.Getenv("GO_WANT_HELPER_PROCESS_PROXY")
	if mode == "" {
		return
	}
	switch mode {
	case "noop":
		os.Exit(0)
	case "dump_env":
		envMap := make(map[string]string)
		for _, entry := range os.Environ() {
			k, v, ok := strings.Cut(entry, "=")
			if ok {
				envMap[k] = v
			}
		}
		data, err := json.Marshal(envMap)
		if err != nil {
			os.Exit(2)
		}
		_, _ = os.Stdout.Write(data)
		os.Exit(0)
	case "call_openai":
		base := os.Getenv("OPENAI_BASE_URL")
		key := os.Getenv("OPENAI_API_KEY")
		req, err := http.NewRequest(http.MethodGet, base+"/models", nil)
		if err != nil {
			_, _ = io.WriteString(os.Stderr, err.Error())
			os.Exit(3)
		}
		req.Header.Set("Authorization", "Bearer "+key)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			_, _ = io.WriteString(os.Stderr, err.Error())
			os.Exit(4)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			_, _ = os.Stderr.Write(body)
			os.Exit(5)
		}
		_, _ = os.Stdout.Write(body)
		os.Exit(0)
	case "call_openai_files":
		req, err := http.NewRequest(http.MethodGet, os.Getenv("OPENAI_BASE_URL")+"/files", nil)
		if err != nil {
			os.Exit(3)
		}
		req.Header.Set("Authorization", "Bearer "+os.Getenv("OPENAI_API_KEY"))
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			os.Exit(4)
		}
		_ = resp.Body.Close()
		_, _ = io.WriteString(os.Stdout, "status="+strconv.Itoa(resp.StatusCode))
		os.Exit(0)
	default:
		os.Exit(99)
	}
}

func withStubProxyLoadValues(t *testing.T, fn func(api string, labels []string) (map[string][]byte, error)) {
	t.Helper()
	orig := proxyLoadValues
	proxyLoadValues = fn
	t.Cleanup(func() {
		proxyLoadValues = orig
	})
}

func TestRunProxyChildGetsFakeKeyNotReal(t *testing.T) {
	const realSecret = "REAL-CF-123"
	withStubProxyLoadValues(t, func(api string, labels []string) (map[string][]byte, error) {
		return map[string][]byte{
			"cf-prod": []byte(realSecret),
		}, nil
	})
	t.Setenv("GO_WANT_HELPER_PROCESS_PROXY", "dump_env")

	// Wait: GO_WANT_HELPER_PROCESS_PROXY is not in proxyAllowedParentEnv so it gets scrubbed!
	// Instead, pass mode via command args or evaluate via command-line flag after --.
	var stdout, stderr bytes.Buffer
	args := []string{
		"--proxy",
		"--key", "cloudflare=cf-prod",
		"--",
		os.Args[0], "-test.run=^TestHelperProcessProxyEnvArg$", "--", "dump_env",
	}
	if err := runCommand(args, strings.NewReader(""), &stdout, &stderr); err != nil {
		t.Fatalf("runCommand failed: %v (stderr=%s)", err, stderr.String())
	}

	rawOut := stdout.String()
	if strings.Contains(rawOut, realSecret) {
		t.Fatalf("real secret leaked into child stdout/env: %s", rawOut)
	}

	var childEnv map[string]string
	if err := json.Unmarshal(extractJSONLine(t, rawOut), &childEnv); err != nil {
		t.Fatalf("unmarshal child env: %v (raw=%q)", err, rawOut)
	}

	token := childEnv["CLOUDFLARE_API_TOKEN"]
	if !strings.HasPrefix(token, "lkfake_") {
		t.Fatalf("CLOUDFLARE_API_TOKEN = %q, want lkfake_ prefix", token)
	}
	baseURL := childEnv["CLOUDFLARE_API_BASE_URL"]
	if !strings.HasPrefix(baseURL, "http://127.0.0.1:") || !strings.HasSuffix(baseURL, "/p/cloudflare/client/v4") {
		t.Fatalf("CLOUDFLARE_API_BASE_URL = %q, want http://127.0.0.1:<port>/p/cloudflare/client/v4", baseURL)
	}
	for k, v := range childEnv {
		if strings.Contains(k, realSecret) || strings.Contains(v, realSecret) {
			t.Fatalf("real secret found in child env %s=%s", k, v)
		}
	}
}

func TestRunProxyScrubsEnv(t *testing.T) {
	withStubProxyLoadValues(t, func(api string, labels []string) (map[string][]byte, error) {
		return map[string][]byte{
			"cf-prod": []byte("REAL-CF-123"),
		}, nil
	})

	t.Setenv("NODE_OPTIONS", "--require /tmp/evil.js")
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:9999")
	t.Setenv("SSL_CERT_FILE", "/tmp/evil.pem")
	t.Setenv("MY_SECRET_TOKEN", "top-secret-parent-token")

	var stdout, stderr bytes.Buffer
	args := []string{
		"--proxy",
		"--key", "cloudflare=cf-prod",
		"--",
		os.Args[0], "-test.run=^TestHelperProcessProxyEnvArg$", "--", "dump_env",
	}
	if err := runCommand(args, strings.NewReader(""), &stdout, &stderr); err != nil {
		t.Fatalf("runCommand failed: %v (stderr=%s)", err, stderr.String())
	}

	var childEnv map[string]string
	if err := json.Unmarshal(extractJSONLine(t, stdout.String()), &childEnv); err != nil {
		t.Fatalf("unmarshal child env: %v", err)
	}

	for _, forbidden := range []string{"NODE_OPTIONS", "HTTPS_PROXY", "SSL_CERT_FILE", "MY_SECRET_TOKEN"} {
		if val, exists := childEnv[forbidden]; exists {
			t.Fatalf("expected %s to be scrubbed from child env, but got %q", forbidden, val)
		}
	}
	if childEnv["PATH"] == "" {
		t.Fatalf("expected PATH to be preserved in child env")
	}
	if !strings.Contains(childEnv["NO_PROXY"], "127.0.0.1") {
		t.Fatalf("NO_PROXY = %q, want it to contain 127.0.0.1", childEnv["NO_PROXY"])
	}
}

func TestRunProxyChildCanCallThroughProxy(t *testing.T) {
	const realKey = "REAL-OPENAI-1"
	withStubProxyLoadValues(t, func(api string, labels []string) (map[string][]byte, error) {
		return map[string][]byte{
			"oa-key": []byte(realKey),
		}, nil
	})

	var seenAuth, seenPath string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenAuth = r.Header.Get("Authorization")
		seenPath = r.URL.Path
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"object":"list","data":[{"id":"gpt-test"}]}`)
	}))
	defer upstream.Close()

	runProxyUpstreamOverride = map[string]string{
		"openai": upstream.URL,
	}
	t.Cleanup(func() {
		runProxyUpstreamOverride = nil
	})

	var stdout, stderr bytes.Buffer
	args := []string{
		"--proxy",
		"--key", "openai=oa-key",
		"--",
		os.Args[0], "-test.run=^TestHelperProcessProxyEnvArg$", "--", "call_openai",
	}
	if err := runCommand(args, strings.NewReader(""), &stdout, &stderr); err != nil {
		t.Fatalf("runCommand failed: %v (stderr=%s)", err, stderr.String())
	}

	if seenAuth != "Bearer "+realKey {
		t.Fatalf("upstream saw Authorization %q, want %q", seenAuth, "Bearer "+realKey)
	}
	if seenPath != "/v1/models" {
		t.Fatalf("upstream saw path %q, want /v1/models", seenPath)
	}
	if !strings.Contains(stdout.String(), `{"object":"list","data":[{"id":"gpt-test"}]}`) {
		t.Fatalf("child stdout = %q, want upstream body", stdout.String())
	}
}

func TestRunProxyValuesZeroed(t *testing.T) {
	buf1 := []byte("REAL-CF-SECRET-VALUE")
	buf2 := []byte("REAL-ANTHROPIC-SECRET")
	withStubProxyLoadValues(t, func(api string, labels []string) (map[string][]byte, error) {
		return map[string][]byte{
			"cf-prod":   buf1,
			"anth-prod": buf2,
		}, nil
	})

	var stdout, stderr bytes.Buffer
	args := []string{
		"--proxy",
		"--key", "cloudflare=cf-prod",
		"--key", "anthropic=anth-prod",
		"--",
		os.Args[0], "-test.run=^TestHelperProcessProxyEnvArg$", "--", "noop",
	}
	if err := runCommand(args, strings.NewReader(""), &stdout, &stderr); err != nil {
		t.Fatalf("runCommand failed: %v", err)
	}

	for i, b := range buf1 {
		if b != 0 {
			t.Fatalf("buf1[%d] = %d, want 0", i, b)
		}
	}
	for i, b := range buf2 {
		if b != 0 {
			t.Fatalf("buf2[%d] = %d, want 0", i, b)
		}
	}
}

func TestRunProxyUsageErrors(t *testing.T) {
	withStubProxyLoadValues(t, func(api string, labels []string) (map[string][]byte, error) {
		t.Fatalf("proxyLoadValues should not be called on usage error")
		return nil, nil
	})

	cases := []struct {
		name string
		args []string
	}{
		{
			name: "unknown provider",
			args: []string{"--proxy", "--key", "unknownprov=my-key", "--", "true"},
		},
		{
			name: "duplicate provider",
			args: []string{"--proxy", "--key", "openai=key1", "--key", "openai=key2", "--", "true"},
		},
		{
			name: "missing separator",
			args: []string{"--proxy", "--key", "openai=key1", "true"},
		},
		{
			name: "empty command after separator",
			args: []string{"--proxy", "--key", "openai=key1", "--"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			err := runCommand(tc.args, strings.NewReader(""), &stdout, &stderr)
			if err == nil {
				t.Fatalf("expected usage error for %s, got nil", tc.name)
			}
			var cErr *cliError
			if !errors.As(err, &cErr) || cErr.code != exitUsage {
				t.Fatalf("expected a usage error, got %T (%v)", err, err)
			}
		})
	}
}

func TestRunWithoutProxyStillDisabled(t *testing.T) {
	var stdout, stderr bytes.Buffer
	err := runCommand([]string{"--item", "A=B", "--", "true"}, strings.NewReader(""), &stdout, &stderr)
	if err == nil {
		t.Fatalf("expected error when running without --proxy")
	}
	if !strings.Contains(err.Error(), runDisabledErrMessage) {
		t.Fatalf("got error %q, want %q", err.Error(), runDisabledErrMessage)
	}
}

func TestHelperProcessProxyEnvArg(t *testing.T) {
	idx := -1
	for i, a := range os.Args {
		if a == "--" {
			idx = i
			break
		}
	}
	if idx < 0 || idx+1 >= len(os.Args) {
		return
	}
	mode := os.Args[idx+1]
	_ = os.Setenv("GO_WANT_HELPER_PROCESS_PROXY", mode)
	TestHelperProcessProxy(t)
}

func extractJSONLine(t *testing.T, out string) []byte {
	t.Helper()
	for _, line := range strings.Split(out, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "{") && strings.HasSuffix(trimmed, "}") {
			return []byte(trimmed)
		}
	}
	t.Fatalf("no JSON object found in output %q", out)
	return nil
}

// Without a working phone approver, `lionkey run --proxy` must refuse content reads (StrictReads),
// not forward them: otherwise any same-user process holding the fake key could read content.
func TestRunProxyContentReadRefusedWithoutApprover(t *testing.T) {
	withStubProxyLoadValues(t, func(api string, labels []string) (map[string][]byte, error) {
		return map[string][]byte{"oa-key": []byte("REAL-OPENAI-STRICT")}, nil
	})
	oldSetup := proxyApprovalSetup
	proxyApprovalSetup = func(context.Context, string, []proxyBinding, io.Writer) (proxyApprover, error) {
		return nil, errors.New("no machine state")
	}
	t.Cleanup(func() { proxyApprovalSetup = oldSetup })
	called := 0
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called++
		_, _ = io.WriteString(w, `{"data":[]}`)
	}))
	defer upstream.Close()
	runProxyUpstreamOverride = map[string]string{"openai": upstream.URL}
	t.Cleanup(func() { runProxyUpstreamOverride = nil })
	var stdout, stderr bytes.Buffer
	args := []string{"--proxy", "--key", "openai=oa-key", "--", os.Args[0], "-test.run=^TestHelperProcessProxyEnvArg$", "--", "call_openai_files"}
	if err := runCommand(args, strings.NewReader(""), &stdout, &stderr); err != nil {
		t.Fatalf("runCommand: %v (stderr=%s)", err, stderr.String())
	}
	if !strings.Contains(stdout.String(), "status=403") || called != 0 {
		t.Fatalf("content read was not refused: stdout=%q upstream calls=%d", stdout.String(), called)
	}
}
