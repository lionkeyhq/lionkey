package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
)

func TestRunAIAddMissingEnv(t *testing.T) {
	cases := []struct {
		name    string
		control string
		pass    string
	}{
		{"both_missing", "", ""},
		{"missing_pass", "http://127.0.0.1:12345", ""},
		{"missing_control", "", "secretpass"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("LIONKEY_AI_CONTROL", tc.control)
			t.Setenv("LIONKEY_AI_PASS", tc.pass)
			var out, errOut bytes.Buffer
			err := runAIAdd([]string{"openai=oa-prod"}, &out, &errOut)
			if err == nil {
				t.Fatalf("expected error, got nil")
			}
			if !strings.Contains(err.Error(), "這個指令只能在 lionkey ai 啟動的 AI 工作階段裡使用。") {
				t.Fatalf("unexpected error: %v", err)
			}
		})
	}
}

func TestRunAIAddRefusesNonLoopbackControl(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatalf("parse srv.URL: %v", err)
	}
	port := u.Port()

	badURLs := []string{
		"http://localhost:" + port,
		"http://evil.example.com:8080",
		"https://127.0.0.1:" + port,
		"http://127.0.0.1:" + port + "/extra",
		"http://127.0.0.1:" + port + "/",
		"http://127.0.0.1",
		"http://[::1]:" + port,
		"http://user@127.0.0.1:" + port,
		"http://127.0.0.1:0",
	}

	for _, bad := range badURLs {
		t.Run(bad, func(t *testing.T) {
			t.Setenv("LIONKEY_AI_CONTROL", bad)
			t.Setenv("LIONKEY_AI_PASS", "pass123")
			var out, errOut bytes.Buffer
			if err := runAIAdd([]string{"openai=oa-prod"}, &out, &errOut); err == nil {
				t.Fatalf("expected error for control URL %q, got nil", bad)
			}
			if hits.Load() != 0 {
				t.Fatalf("server was contacted for refused control URL %q", bad)
			}
		})
	}
}

func TestRunAIAddExportSortingAndJSON(t *testing.T) {
	const wantPass = "abcdef0123456789pass"
	var gotPass string
	var gotReq mountRequest

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != mountEndpointPath {
			t.Errorf("unexpected request: %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
			return
		}
		gotPass = r.Header.Get(mountPassHeader)
		if err := json.NewDecoder(r.Body).Decode(&gotReq); err != nil {
			t.Errorf("decode body: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(mountResponse{
			OK:       true,
			Provider: gotReq.Provider,
			Tier:     "normal",
			BaseURL:  "http://127.0.0.1:9999/p/openai",
			FakeKey:  "lkfake_0123456789abcdef0123456789abcdef",
			Env: map[string]string{
				"OPENAI_BASE_URL": "http://127.0.0.1:9999/p/openai/v1",
				"OPENAI_API_KEY":  "lkfake_0123456789abcdef0123456789abcdef",
				"OPENAI_API_BASE": "http://127.0.0.1:9999/p/openai/v1",
			},
		})
	}))
	defer srv.Close()

	t.Setenv("LIONKEY_AI_CONTROL", srv.URL)
	t.Setenv("LIONKEY_AI_PASS", wantPass)

	// Default export mode
	var out, errOut bytes.Buffer
	if err := runAIAdd([]string{"openai=my-openai"}, &out, &errOut); err != nil {
		t.Fatalf("runAIAdd: %v", err)
	}
	if gotPass != wantPass {
		t.Fatalf("pass header = %q, want %q", gotPass, wantPass)
	}
	if gotReq.Provider != "openai" || gotReq.Label != "my-openai" {
		t.Fatalf("req = %+v", gotReq)
	}

	wantOut := strings.Join([]string{
		"export OPENAI_API_BASE='http://127.0.0.1:9999/p/openai/v1'",
		"export OPENAI_API_KEY='lkfake_0123456789abcdef0123456789abcdef'",
		"export OPENAI_BASE_URL='http://127.0.0.1:9999/p/openai/v1'",
		"",
	}, "\n")
	if out.String() != wantOut {
		t.Fatalf("stdout =\n%s\nwant:\n%s", out.String(), wantOut)
	}
	wantErr := "已加掛「my-openai」。之後的指令請帶上上面這些變數（例如在同一行前面加上）。\n"
	if errOut.String() != wantErr {
		t.Fatalf("stderr = %q, want %q", errOut.String(), wantErr)
	}

	// --json mode
	out.Reset()
	errOut.Reset()
	if err := runAIAdd([]string{"openai=my-openai", "--json"}, &out, &errOut); err != nil {
		t.Fatalf("runAIAdd --json: %v", err)
	}
	var parsed mountResponse
	if err := json.Unmarshal(out.Bytes(), &parsed); err != nil {
		t.Fatalf("unmarshal --json output %q: %v", out.String(), err)
	}
	if !parsed.OK || parsed.Provider != "openai" || parsed.FakeKey != "lkfake_0123456789abcdef0123456789abcdef" {
		t.Fatalf("unexpected parsed json: %+v", parsed)
	}
	if errOut.Len() != 0 {
		t.Fatalf("expected empty stderr for --json, got %q", errOut.String())
	}
}

func TestRunAIAddErrorMessages(t *testing.T) {
	cases := []struct {
		name    string
		status  int
		wantMsg string
	}{
		{"rate_limited_429", http.StatusTooManyRequests, "無法加掛（太頻繁，請一分鐘後再試）"},
		{"mount_failed_403", http.StatusForbidden, "無法加掛（無法加掛）"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(`{"error":"mount_failed"}`))
			}))
			defer srv.Close()

			t.Setenv("LIONKEY_AI_CONTROL", srv.URL)
			t.Setenv("LIONKEY_AI_PASS", "pass123")
			var out, errOut bytes.Buffer
			err := runAIAdd([]string{"openai=oa"}, &out, &errOut)
			if err == nil {
				t.Fatalf("expected error for status %d", tc.status)
			}
			if !strings.Contains(errOut.String(), tc.wantMsg) {
				t.Fatalf("stderr = %q, want substring %q", errOut.String(), tc.wantMsg)
			}
		})
	}
}

func TestRunAIAddRefusesUnsafeEnvValue(t *testing.T) {
	badValues := []struct {
		name string
		val  string
	}{
		{"single_quote", "lkfake_abc'def"},
		{"newline", "lkfake_abc\ndef"},
		{"shell_semicolon", "lkfake_abc;echo"},
	}

	for _, tc := range badValues {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusOK)
				_ = json.NewEncoder(w).Encode(mountResponse{
					OK:       true,
					Provider: "openai",
					Tier:     "normal",
					BaseURL:  "http://127.0.0.1:9999/p/openai",
					FakeKey:  "lkfake_ok",
					Env: map[string]string{
						"OPENAI_API_KEY": tc.val,
					},
				})
			}))
			defer srv.Close()

			t.Setenv("LIONKEY_AI_CONTROL", srv.URL)
			t.Setenv("LIONKEY_AI_PASS", "pass123")
			var out, errOut bytes.Buffer
			if err := runAIAdd([]string{"openai=oa"}, &out, &errOut); err == nil {
				t.Fatalf("expected error for unsafe value %q", tc.val)
			}
			if out.Len() != 0 {
				t.Fatalf("expected nothing printed to stdout, got %q", out.String())
			}
		})
	}
}
