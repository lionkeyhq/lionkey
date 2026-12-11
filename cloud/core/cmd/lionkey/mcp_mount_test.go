package main

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func testValidProxyProvider(t *testing.T) string {
	t.Helper()
	ids := sortedProxyProviderIDs()
	if len(ids) == 0 {
		t.Fatal("proxyProviders is empty")
	}
	return ids[0]
}

func mcpToolCallResult(t *testing.T, resp map[string]any) (string, bool) {
	t.Helper()
	result, ok := resp["result"].(map[string]any)
	if !ok {
		t.Fatalf("missing result in response: %v", resp)
	}
	content, ok := result["content"].([]any)
	if !ok || len(content) != 1 {
		t.Fatalf("unexpected content: %v", result["content"])
	}
	item, ok := content[0].(map[string]any)
	if !ok {
		t.Fatalf("unexpected content item: %v", content[0])
	}
	text, ok := item["text"].(string)
	if !ok {
		t.Fatalf("missing text in content item: %v", item)
	}
	isError, ok := result["isError"].(bool)
	if !ok {
		t.Fatalf("missing isError in result: %v", result)
	}
	return text, isError
}

func mcpMountCallJSON(t *testing.T, args any) string {
	t.Helper()
	req := map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  "tools/call",
		"params": map[string]any{
			"name":      "mount_key",
			"arguments": args,
		},
	}
	b, err := json.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestMCPToolsListIncludesMountKey(t *testing.T) {
	deps := fakeMCPDeps(nil)
	responses := mcpExchange(t, deps, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	if len(responses) != 1 {
		t.Fatalf("got %d responses: %v", len(responses), responses)
	}
	tools := responses[0]["result"].(map[string]any)["tools"].([]any)
	byName := map[string]map[string]any{}
	for _, rawTool := range tools {
		tool := rawTool.(map[string]any)
		byName[tool["name"].(string)] = tool
	}
	for _, name := range []string{"list_keys", "request_key", "mount_key"} {
		if _, ok := byName[name]; !ok {
			t.Fatalf("tools/list missing %q: %v", name, byName)
		}
	}

	mountTool := byName["mount_key"]
	schema := mountTool["inputSchema"].(map[string]any)
	props := schema["properties"].(map[string]any)
	if _, hasReason := props["reason"]; hasReason {
		t.Fatalf("mount_key schema must not include reason property: %v", props)
	}
	providerProp := props["provider"].(map[string]any)
	enumAny := providerProp["enum"].([]any)
	wantProviders := sortedProxyProviderIDs()
	if len(enumAny) != len(wantProviders) {
		t.Fatalf("provider enum len = %d, want %d (%v)", len(enumAny), len(wantProviders), enumAny)
	}
	for i, want := range wantProviders {
		if enumAny[i].(string) != want {
			t.Fatalf("provider enum[%d] = %q, want %q", i, enumAny[i], want)
		}
	}
	if _, ok := props["label"]; !ok {
		t.Fatalf("mount_key schema missing label property: %v", props)
	}

	reqAny := schema["required"].([]any)
	if len(reqAny) != 2 || reqAny[0].(string) != "provider" || reqAny[1].(string) != "label" {
		t.Fatalf("mount_key required = %v, want [provider label]", reqAny)
	}
}

func TestMCPMountKeyValidation(t *testing.T) {
	validProvider := testValidProxyProvider(t)
	cases := []struct {
		name string
		args map[string]any
	}{
		{
			name: "unknown provider",
			args: map[string]any{"provider": "no-such-provider", "label": "prod"},
		},
		{
			name: "bad label",
			args: map[string]any{"provider": validProvider, "label": "bad label!"},
		},
		{
			name: "empty label",
			args: map[string]any{"provider": validProvider, "label": ""},
		},
		{
			name: "extra reason field",
			args: map[string]any{"provider": validProvider, "label": "prod", "reason": "please"},
		},
		{
			name: "extra unknown field",
			args: map[string]any{"provider": validProvider, "label": "prod", "extra": true},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			called := false
			deps := fakeMCPDeps(nil)
			deps.mountKey = func(ctx context.Context, provider, label string) (mountResponse, int, error) {
				called = true
				return mountResponse{}, http.StatusOK, nil
			}
			responses := mcpExchange(t, deps, mcpMountCallJSON(t, tc.args))
			if len(responses) != 1 {
				t.Fatalf("got %d responses: %v", len(responses), responses)
			}
			if called {
				t.Fatalf("mountKey should not be called for %s", tc.name)
			}
			text, isError := mcpToolCallResult(t, responses[0])
			if !isError {
				t.Fatalf("expected isError=true for %s, got false (%q)", tc.name, text)
			}
			if text != "mount_key needs provider and label" {
				t.Fatalf("got text %q, want %q", text, "mount_key needs provider and label")
			}
		})
	}
}

func TestMCPMountKeyNotInSession(t *testing.T) {
	validProvider := testValidProxyProvider(t)
	deps := fakeMCPDeps(nil)
	deps.mountKey = func(ctx context.Context, provider, label string) (mountResponse, int, error) {
		return mountResponse{}, 0, errNotInAISession
	}

	responses := mcpExchange(t, deps, mcpMountCallJSON(t, map[string]any{
		"provider": validProvider,
		"label":    "prod",
	}))
	text, isError := mcpToolCallResult(t, responses[0])
	if !isError {
		t.Fatalf("expected isError=true, got false")
	}
	want := "mount_key only works inside a session started with `lionkey ai -- <your tool>`. Ask the user to restart you that way."
	if text != want {
		t.Fatalf("got %q, want %q", text, want)
	}
}

func TestMCPMountKeyRateLimited(t *testing.T) {
	validProvider := testValidProxyProvider(t)
	deps := fakeMCPDeps(nil)
	deps.mountKey = func(ctx context.Context, provider, label string) (mountResponse, int, error) {
		return mountResponse{}, http.StatusTooManyRequests, errors.New("server rate limit detail")
	}

	responses := mcpExchange(t, deps, mcpMountCallJSON(t, map[string]any{
		"provider": validProvider,
		"label":    "prod",
	}))
	text, isError := mcpToolCallResult(t, responses[0])
	if !isError {
		t.Fatalf("expected isError=true, got false")
	}
	want := "mount_key: too many attempts; wait a minute and try again."
	if text != want {
		t.Fatalf("got %q, want %q", text, want)
	}
}

func TestMCPMountKeyOtherErrorHidesServerText(t *testing.T) {
	validProvider := testValidProxyProvider(t)
	deps := fakeMCPDeps(nil)
	deps.mountKey = func(ctx context.Context, provider, label string) (mountResponse, int, error) {
		return mountResponse{}, http.StatusForbidden, errors.New("SECRET_SERVER_DETAIL_DO_NOT_LEAK")
	}

	responses := mcpExchange(t, deps, mcpMountCallJSON(t, map[string]any{
		"provider": validProvider,
		"label":    "prod",
	}))
	text, isError := mcpToolCallResult(t, responses[0])
	if !isError {
		t.Fatalf("expected isError=true, got false")
	}
	want := "mount_key: could not mount (無法加掛)."
	if text != want {
		t.Fatalf("got %q, want %q", text, want)
	}
	if strings.Contains(text, "SECRET_SERVER_DETAIL_DO_NOT_LEAK") {
		t.Fatalf("response leaked server error text: %q", text)
	}
}

func TestMCPMountKeySuccess(t *testing.T) {
	validProvider := testValidProxyProvider(t)
	deps := fakeMCPDeps(nil)
	var gotProvider, gotLabel string
	var hadDeadline bool
	deps.mountKey = func(ctx context.Context, provider, label string) (mountResponse, int, error) {
		gotProvider = provider
		gotLabel = label
		if dl, ok := ctx.Deadline(); ok {
			rem := time.Until(dl)
			hadDeadline = rem > 5*time.Minute && rem <= aiAddTimeout+time.Second
		}
		return mountResponse{
			OK:       true,
			Provider: provider,
			Tier:     "low",
			BaseURL:  "http://127.0.0.1:45678",
			FakeKey:  "lk-fake-key-123",
			Env: map[string]string{
				"TEST_API_KEY":  "lk-fake-key-123",
				"TEST_BASE_URL": "http://127.0.0.1:45678",
			},
		}, http.StatusOK, nil
	}

	responses := mcpExchange(t, deps, mcpMountCallJSON(t, map[string]any{
		"provider": validProvider,
		"label":    "prod",
	}))
	if gotProvider != validProvider || gotLabel != "prod" {
		t.Fatalf("mountKey called with (%q, %q), want (%q, %q)", gotProvider, gotLabel, validProvider, "prod")
	}
	if !hadDeadline {
		t.Fatalf("expected 6-minute context deadline in mountKey")
	}
	text, isError := mcpToolCallResult(t, responses[0])
	if isError {
		t.Fatalf("expected isError=false, got true (%q)", text)
	}

	lines := strings.Split(text, "\n")
	if len(lines) != 2 {
		t.Fatalf("expected 2 lines in response text, got %d: %q", len(lines), text)
	}
	var parsed struct {
		Provider string            `json:"provider"`
		Tier     string            `json:"tier"`
		BaseURL  string            `json:"base_url"`
		FakeKey  string            `json:"fake_key"`
		Env      map[string]string `json:"env"`
	}
	if err := json.Unmarshal([]byte(lines[0]), &parsed); err != nil {
		t.Fatalf("first line is not valid JSON (%q): %v", lines[0], err)
	}
	if parsed.Provider != validProvider || parsed.Tier != "low" || parsed.BaseURL != "http://127.0.0.1:45678" || parsed.FakeKey != "lk-fake-key-123" {
		t.Fatalf("unexpected parsed payload: %+v", parsed)
	}
	if parsed.Env["TEST_API_KEY"] != "lk-fake-key-123" || parsed.Env["TEST_BASE_URL"] != "http://127.0.0.1:45678" {
		t.Fatalf("unexpected env map: %+v", parsed.Env)
	}
	wantNote := "Use these environment variables for the commands that need this service (e.g. prefix the command with them). The fake key only works through lionkey."
	if lines[1] != wantNote {
		t.Fatalf("second line = %q, want %q", lines[1], wantNote)
	}
}

func TestAIMountRequestSendsPassHeader(t *testing.T) {
	validProvider := testValidProxyProvider(t)
	var gotPass string
	var gotPath string
	var gotReq mountRequest

	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPass = r.Header.Get(mountPassHeader)
		gotPath = r.URL.Path
		if r.Method != http.MethodPost {
			t.Errorf("method = %s, want POST", r.Method)
		}
		if err := json.NewDecoder(r.Body).Decode(&gotReq); err != nil {
			t.Errorf("decode request: %v", err)
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(mountResponse{
			OK:       true,
			Provider: gotReq.Provider,
			Tier:     "low",
			BaseURL:  "http://127.0.0.1:45678",
			FakeKey:  "lk-fake-999",
			Env: map[string]string{
				"TEST_API_KEY": "lk-fake-999",
			},
		})
	}))
	srv.Listener = ln
	srv.Start()
	defer srv.Close()

	t.Setenv("LIONKEY_AI_CONTROL", srv.URL)
	t.Setenv("LIONKEY_AI_PASS", "test-session-pass")

	resp, status, err := aiMountRequest(context.Background(), validProvider, "my-key")
	if err != nil {
		t.Fatalf("aiMountRequest error: %v", err)
	}
	if status != http.StatusOK {
		t.Fatalf("status = %d, want 200", status)
	}
	if gotPass != "test-session-pass" {
		t.Fatalf("pass header = %q, want %q", gotPass, "test-session-pass")
	}
	if gotPath != mountEndpointPath {
		t.Fatalf("path = %q, want %q", gotPath, mountEndpointPath)
	}
	if gotReq.Provider != validProvider || gotReq.Label != "my-key" {
		t.Fatalf("request body = %+v, want provider=%q label=%q", gotReq, validProvider, "my-key")
	}
	if resp.FakeKey != "lk-fake-999" || resp.Env["TEST_API_KEY"] != "lk-fake-999" {
		t.Fatalf("unexpected response: %+v", resp)
	}

	t.Setenv("LIONKEY_AI_CONTROL", "")
	t.Setenv("LIONKEY_AI_PASS", "")
	_, _, err = aiMountRequest(context.Background(), validProvider, "my-key")
	if !errors.Is(err, errNotInAISession) {
		t.Fatalf("missing env error = %v, want errNotInAISession", err)
	}
}
