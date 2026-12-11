package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"lionkey.com.tw/core/client"
)

func extractCanonicalField(text, key string) (string, bool) {
	for _, line := range strings.Split(text, "\n") {
		if k, v, ok := strings.Cut(line, "="); ok && strings.TrimSpace(k) == key {
			return strings.TrimSpace(v), true
		}
		if k, v, ok := strings.Cut(line, ":"); ok && strings.TrimSpace(k) == key {
			return strings.TrimSpace(v), true
		}
	}
	return "", false
}

func newCapturingPhoneApprover(t *testing.T, provider, itemID, label string, capturedText *string) proxyApprover {
	t.Helper()
	ts, cose, credID := newTestPhoneApproverFixture(t)
	now := time.UnixMilli(fxNowMS)

	return newPhoneApprover(phoneApproverDeps{
		Trust:     ts,
		MachineID: "machine-1",
		ItemIDs:   map[string]string{provider: itemID},
		Labels:    map[string]string{provider: label},
		RequestUse: func(ctx context.Context, text string) (client.ApprovalRequestResponseV3, error) {
			*capturedText = text
			return client.ApprovalRequestResponseV3{
				ApprovalID: "appr-x4d",
				URL:        "https://approve.lionkey.example/appr-x4d",
			}, nil
		},
		UseStatus: func(ctx context.Context, id string) (client.UseStatusV3, error) {
			return client.UseStatusV3{
				State:             "approved",
				CredentialID:      credID,
				AuthenticatorData: "auth",
				ClientDataJSON:    "client",
				Signature:         fakeSig(cose, ts.RPID, ts.Origin, *capturedText),
			}, nil
		},
		ClaimUse: func(ctx context.Context, id string) error {
			return nil
		},
		Now: func() time.Time { return now },
		Sleep: func(ctx context.Context, d time.Duration) error {
			now = now.Add(d)
			return nil
		},
		Rand: bytes.NewReader(bytes.Repeat([]byte{9}, 64)),
	})
}

func TestProxyRejectsNonStandardMethods(t *testing.T) {
	var approverCalls atomic.Int32
	var upstreamCalls atomic.Int32

	p, hc := newReadTestProxy(
		t,
		[]string{"openai"},
		proxyOptions{
			Approver: func(ctx context.Context, w proxyWrite, trustable bool) error {
				approverCalls.Add(1)
				return nil
			},
		},
		func(w http.ResponseWriter, r *http.Request) {
			upstreamCalls.Add(1)
			w.WriteHeader(http.StatusOK)
		},
	)

	for _, method := range []string{"delete", "Post", "OPTIONS", "TRACE", "CONNECT"} {
		status, body := doReadTestReq(t, hc, p, "openai", method, "/v1/models", nil)
		if status != http.StatusMethodNotAllowed {
			t.Fatalf("method %q: got status %d, want 405 (body=%s)", method, status, body)
		}
		if !strings.Contains(body, `"method_not_allowed"`) {
			t.Fatalf("method %q: unexpected error body %q", method, body)
		}
	}

	if got := approverCalls.Load(); got != 0 {
		t.Fatalf("approver called %d times, want 0", got)
	}
	if got := upstreamCalls.Load(); got != 0 {
		t.Fatalf("upstream called %d times, want 0", got)
	}
}

func TestAlwaysAskNeverTrusted(t *testing.T) {
	var approverCalls int
	var trustables []bool

	p, hc := newReadTestProxy(
		t,
		[]string{"supabase"},
		proxyOptions{
			StrictReads: true,
			Approver: func(ctx context.Context, w proxyWrite, trustable bool) error {
				approverCalls++
				trustables = append(trustables, trustable)
				return nil
			},
		},
		func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"ok":true}`))
		},
	)

	// Warm the normal READ trust window first to ensure AlwaysAsk is still never covered by it.
	status, _ := doReadTestReq(t, hc, p, "supabase", http.MethodGet, "/v1/projects/abcdefghijklmnopqrst/functions", nil)
	if status != http.StatusOK {
		t.Fatalf("warm read status = %d, want 200", status)
	}
	if approverCalls != 1 || !trustables[0] {
		t.Fatalf("warm read calls=%d trustables=%v, want 1 call with true", approverCalls, trustables)
	}

	for i := 0; i < 2; i++ {
		status, body := doReadTestReq(t, hc, p, "supabase", http.MethodGet, "/v1/projects/abcdefghijklmnopqrst/api-keys", nil)
		if status != http.StatusOK {
			t.Fatalf("api-keys GET #%d status = %d, body=%s", i+1, status, body)
		}
	}
	for i := 0; i < 2; i++ {
		status, body := doReadTestReq(
			t,
			hc,
			p,
			"supabase",
			http.MethodPost,
			"/v1/projects/abcdefghijklmnopqrst/database/query",
			strings.NewReader(`{"query":"select 1"}`),
		)
		if status != http.StatusOK {
			t.Fatalf("database/query POST #%d status = %d, body=%s", i+1, status, body)
		}
	}

	if approverCalls != 5 {
		t.Fatalf("total approver calls = %d, want 5", approverCalls)
	}
	for i := 1; i < len(trustables); i++ {
		if trustables[i] {
			t.Fatalf("call #%d had trustable=true, want false (trustables=%v)", i, trustables)
		}
	}
}

func TestAlwaysAskOverridesReadAuto(t *testing.T) {
	var upstreamCalls atomic.Int32

	// No real path is in both lists today, so make /client/v4/zones (ReadAuto) also AlwaysAsk for this test.
	orig := proxyProviders["cloudflare"]
	patched := orig
	patched.AlwaysAsk = append(append([]*regexp.Regexp{}, orig.AlwaysAsk...), regexp.MustCompile(`^/client/v4/zones$`))
	proxyProviders["cloudflare"] = patched
	t.Cleanup(func() { proxyProviders["cloudflare"] = orig })
	pStrict, hcStrict := newReadTestProxy(
		t,
		[]string{"cloudflare"},
		proxyOptions{
			StrictReads: true,
			Approver:    nil,
		},
		func(w http.ResponseWriter, r *http.Request) {
			upstreamCalls.Add(1)
			w.WriteHeader(http.StatusOK)
		},
	)
	status, body := doReadTestReq(t, hcStrict, pStrict, "cloudflare", http.MethodGet, "/client/v4/zones", nil)
	if status != http.StatusForbidden || !strings.Contains(body, `"needs_approval"`) {
		t.Fatalf("strict no-approver status=%d body=%s, want 403 needs_approval", status, body)
	}
	if upstreamCalls.Load() != 0 {
		t.Fatalf("upstream called without approval")
	}

	var approverCalls int
	var trustables []bool
	p, hc := newReadTestProxy(
		t,
		[]string{"cloudflare"},
		proxyOptions{
			StrictReads: true,
			Approver: func(ctx context.Context, w proxyWrite, trustable bool) error {
				approverCalls++
				trustables = append(trustables, trustable)
				return nil
			},
		},
		func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"success":true}`))
		},
	)
	for i := 0; i < 2; i++ {
		status, _ := doReadTestReq(t, hc, p, "cloudflare", http.MethodGet, "/client/v4/zones", nil)
		if status != http.StatusOK {
			t.Fatalf("GET #%d status = %d, want 200", i+1, status)
		}
	}
	if approverCalls != 2 {
		t.Fatalf("approverCalls = %d, want 2", approverCalls)
	}
	if trustables[0] || trustables[1] {
		t.Fatalf("expected trustable=false for AlwaysAsk path overriding ReadAuto, got %v", trustables)
	}
}

func TestEncodedWriteBodyRefused(t *testing.T) {
	var approverCalls atomic.Int32
	var upstreamCalls atomic.Int32
	var gotCT, gotCE string

	p, hc := newReadTestProxy(
		t,
		[]string{"openai"},
		proxyOptions{
			Approver: func(ctx context.Context, w proxyWrite, trustable bool) error {
				approverCalls.Add(1)
				gotCT = w.ContentType
				gotCE = w.ContentEncoding
				return nil
			},
		},
		func(w http.ResponseWriter, r *http.Request) {
			upstreamCalls.Add(1)
			w.WriteHeader(http.StatusOK)
		},
	)

	req, err := http.NewRequest(http.MethodPost, p.BaseURL("openai")+"/v1/chat/completions", strings.NewReader("compressed"))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+p.FakeKey("openai"))
	req.Header.Set("Content-Encoding", "gzip")
	req.Header.Set("Content-Type", "application/json")
	resp, err := hc.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()

	var buf bytes.Buffer
	_, _ = buf.ReadFrom(resp.Body)
	if resp.StatusCode != http.StatusUnsupportedMediaType {
		t.Fatalf("status = %d, want 415 (body=%s)", resp.StatusCode, buf.String())
	}
	if !strings.Contains(buf.String(), `"encoded_body"`) {
		t.Fatalf("unexpected body %q", buf.String())
	}
	if approverCalls.Load() != 0 || upstreamCalls.Load() != 0 {
		t.Fatalf("expected no approver/upstream calls, got approver=%d upstream=%d", approverCalls.Load(), upstreamCalls.Load())
	}

	reqID, err := http.NewRequest(http.MethodPost, p.BaseURL("openai")+"/v1/chat/completions", strings.NewReader(`{"a":1}`))
	if err != nil {
		t.Fatal(err)
	}
	reqID.Header.Set("Authorization", "Bearer "+p.FakeKey("openai"))
	reqID.Header.Set("Content-Encoding", "identity")
	reqID.Header.Set("Content-Type", "application/json")
	respID, err := hc.Do(reqID)
	if err != nil {
		t.Fatal(err)
	}
	respID.Body.Close()
	if respID.StatusCode != http.StatusOK {
		t.Fatalf("identity Content-Encoding status = %d, want 200", respID.StatusCode)
	}
	if gotCT != "application/json" || gotCE != "identity" {
		t.Fatalf("proxyWrite headers = (%q, %q), want (application/json, identity)", gotCT, gotCE)
	}
}

func TestParamsNonUTF8BodyShownAsBase64(t *testing.T) {
	var capturedText string
	approver := newCapturingPhoneApprover(t, "openai", "item-oa", "oa-prod", &capturedText)

	rawBody := []byte{0x00, 0x01, 0xff, 0xfe, 0x42}
	err := approver(context.Background(), proxyWrite{
		Provider:    "openai",
		Method:      http.MethodPost,
		Path:        "/v1/files",
		ContentType: "application/octet-stream",
		Body:        rawBody,
	}, true)
	if err != nil {
		t.Fatalf("approver failed: %v", err)
	}

	paramsB64, ok := extractCanonicalField(capturedText, "params")
	if !ok {
		t.Fatalf("params field missing from canonical text:\n%s", capturedText)
	}
	paramsBytes, err := base64.RawURLEncoding.DecodeString(paramsB64)
	if err != nil {
		t.Fatalf("decode params: %v", err)
	}

	var params map[string]any
	if err := json.Unmarshal(paramsBytes, &params); err != nil {
		t.Fatalf("unmarshal params: %v", err)
	}

	if got, _ := params["content_type"].(string); got != "application/octet-stream" {
		t.Fatalf("content_type = %q, want application/octet-stream", got)
	}
	if _, hasBody := params["body"]; hasBody {
		t.Fatalf("expected no body field for non-UTF8 payload, got %v", params["body"])
	}
	wantB64 := base64.StdEncoding.EncodeToString(rawBody)
	if got, _ := params["body_base64"].(string); got != wantB64 {
		t.Fatalf("body_base64 = %q, want %q", got, wantB64)
	}
	if trunc, _ := params["body_truncated"].(bool); trunc {
		t.Fatalf("body_truncated = true, want false")
	}
}

func TestParamsHugeBodyTruncatedFlag(t *testing.T) {
	for _, tc := range []struct {
		name string
		body []byte
	}{
		{name: "utf8", body: bytes.Repeat([]byte("a"), 5000)},
		{name: "binary", body: bytes.Repeat([]byte{0xff}, 5000)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var capturedText string
			approver := newCapturingPhoneApprover(t, "openai", "item-oa", "oa-prod", &capturedText)

			err := approver(context.Background(), proxyWrite{
				Provider:    "openai",
				Method:      http.MethodPost,
				Path:        "/v1/files",
				ContentType: "application/octet-stream",
				Body:        tc.body,
			}, true)
			if err != nil {
				t.Fatalf("approver failed: %v", err)
			}

			paramsB64, ok := extractCanonicalField(capturedText, "params")
			if !ok {
				t.Fatalf("params field missing")
			}
			paramsBytes, err := base64.RawURLEncoding.DecodeString(paramsB64)
			if err != nil {
				t.Fatalf("decode params: %v", err)
			}
			if len(paramsBytes) > proxyMaxParamsBytes {
				t.Fatalf("params JSON length %d exceeds %d", len(paramsBytes), proxyMaxParamsBytes)
			}

			var params map[string]any
			if err := json.Unmarshal(paramsBytes, &params); err != nil {
				t.Fatalf("unmarshal params: %v", err)
			}
			if _, hasBody := params["body"]; hasBody {
				t.Fatalf("expected body omitted when truncated")
			}
			if _, hasB64 := params["body_base64"]; hasB64 {
				t.Fatalf("expected body_base64 omitted when truncated")
			}
			if trunc, _ := params["body_truncated"].(bool); !trunc {
				t.Fatalf("expected body_truncated=true, got %v", params["body_truncated"])
			}
			sum := sha256.Sum256(tc.body)
			if got, _ := params["body_sha256"].(string); got != hex.EncodeToString(sum[:]) {
				t.Fatalf("body_sha256 mismatch: got %q", got)
			}
		})
	}
}

func TestApprovedPathIsEscapedPath(t *testing.T) {
	var capturedText string
	phoneAppr := newCapturingPhoneApprover(t, "supabase", "item-sb", "sb-prod", &capturedText)

	var approvedWrite proxyWrite
	var approverCalls int
	var upstreamEscapedPath, upstreamRawQuery string

	p, hc := newReadTestProxy(
		t,
		[]string{"supabase"},
		proxyOptions{
			Approver: func(ctx context.Context, w proxyWrite, trustable bool) error {
				approverCalls++
				approvedWrite = w
				return phoneAppr(ctx, w, trustable)
			},
		},
		func(w http.ResponseWriter, r *http.Request) {
			upstreamEscapedPath = r.URL.EscapedPath()
			upstreamRawQuery = r.URL.RawQuery
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"ok":true}`))
		},
	)

	req, err := http.NewRequest(
		http.MethodPost,
		p.BaseURL("supabase")+"/v1/projects/abcdefghijklmnopqrst/items/hello%20world?foo=bar&x=1",
		strings.NewReader(`{"k":"v"}`),
	)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+p.FakeKey("supabase"))
	req.Header.Set("Content-Type", "application/json")
	resp, err := hc.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}

	wantPath := "/v1/projects/abcdefghijklmnopqrst/items/hello%20world"
	wantQuery := "foo=bar&x=1"
	if approvedWrite.Path != wantPath {
		t.Fatalf("approver Path = %q, want %q", approvedWrite.Path, wantPath)
	}
	if approvedWrite.RawQuery != wantQuery {
		t.Fatalf("approver RawQuery = %q, want %q", approvedWrite.RawQuery, wantQuery)
	}
	if upstreamEscapedPath != wantPath {
		t.Fatalf("upstream EscapedPath = %q, want %q", upstreamEscapedPath, wantPath)
	}
	if upstreamRawQuery != wantQuery {
		t.Fatalf("upstream RawQuery = %q, want %q", upstreamRawQuery, wantQuery)
	}

	summaryB64, ok := extractCanonicalField(capturedText, "summary")
	if !ok {
		t.Fatalf("summary field missing")
	}
	summaryBytes, err := base64.RawURLEncoding.DecodeString(summaryB64)
	if err != nil {
		t.Fatalf("decode summary: %v", err)
	}
	wantSummarySub := "POST " + wantPath + "?" + wantQuery
	if !strings.Contains(string(summaryBytes), wantSummarySub) {
		t.Fatalf("summary %q does not contain %q", string(summaryBytes), wantSummarySub)
	}

	paramsB64, ok := extractCanonicalField(capturedText, "params")
	if !ok {
		t.Fatalf("params field missing")
	}
	paramsBytes, err := base64.RawURLEncoding.DecodeString(paramsB64)
	if err != nil {
		t.Fatalf("decode params: %v", err)
	}
	var params map[string]any
	if err := json.Unmarshal(paramsBytes, &params); err != nil {
		t.Fatalf("unmarshal params: %v", err)
	}
	if got, _ := params["path"].(string); got != wantPath {
		t.Fatalf("params path = %q, want %q", got, wantPath)
	}
	if got, _ := params["query"].(string); got != wantQuery {
		t.Fatalf("params query = %q, want %q", got, wantQuery)
	}
	if got, _ := params["content_type"].(string); got != "application/json" {
		t.Fatalf("params content_type = %q, want application/json", got)
	}

	// Second POST to the same escaped path should hit the trust cache (approverCalls remains 1).
	req2, err := http.NewRequest(
		http.MethodPost,
		p.BaseURL("supabase")+"/v1/projects/abcdefghijklmnopqrst/items/hello%20world?foo=bar&x=1",
		strings.NewReader(`{"k":"v2"}`),
	)
	if err != nil {
		t.Fatal(err)
	}
	req2.Header.Set("Authorization", "Bearer "+p.FakeKey("supabase"))
	// Content-Type is part of the X4e trust key (forwarded headers are signed), so keep it identical.
	req2.Header.Set("Content-Type", "application/json")
	resp2, err := hc.Do(req2)
	if err != nil {
		t.Fatal(err)
	}
	resp2.Body.Close()
	if resp2.StatusCode != http.StatusOK || approverCalls != 1 {
		t.Fatalf("second request status=%d approverCalls=%d, want 200 and 1", resp2.StatusCode, approverCalls)
	}
}
