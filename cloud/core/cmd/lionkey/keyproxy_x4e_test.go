package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"unicode/utf8"

	core "lionkey.com.tw/core"
	"lionkey.com.tw/core/client"
)

type x4eRoundTripFunc func(*http.Request) (*http.Response, error)

func (f x4eRoundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func newX4eTestProxy(t *testing.T, opts proxyOptions) (*keyProxy, string) {
	t.Helper()
	if opts.Transport == nil {
		opts.Transport = x4eRoundTripFunc(func(r *http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     make(http.Header),
				Body:       io.NopCloser(strings.NewReader(`{"ok":true}`)),
			}, nil
		})
	}
	p, err := newKeyProxy(
		[]proxyBinding{{Provider: "openai", Label: "test-openai"}},
		func(label string) ([]byte, error) {
			return []byte("sk-real-secret-key-12345"), nil
		},
		opts,
	)
	if err != nil {
		t.Fatalf("newKeyProxy: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	if _, err := p.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}
	t.Cleanup(func() { _ = p.Close() })
	return p, p.BaseURL("openai")
}

func doX4eRequest(t *testing.T, method, targetURL string, fakeKey string, headers http.Header, body []byte) *http.Response {
	t.Helper()
	var r io.Reader
	if body != nil {
		r = bytes.NewReader(body)
	}
	req, err := http.NewRequest(method, targetURL, r)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	for k, vv := range headers {
		for _, v := range vv {
			req.Header.Add(k, v)
		}
	}
	req.Header.Set("Authorization", "Bearer "+fakeKey)

	resp, err := (&http.Client{}).Do(req)
	if err != nil {
		t.Fatalf("Do %s %s: %v", method, targetURL, err)
	}
	return resp
}

func decodeX4eParams(t *testing.T, canonicalText string) proxyUseParams {
	t.Helper()
	raw, ok := extractCanonicalField(canonicalText, "params")
	if !ok {
		t.Fatalf("missing params field in canonical text:\n%s", canonicalText)
	}
	decoded, err := base64.RawURLEncoding.DecodeString(raw)
	if err != nil {
		t.Fatalf("decode params base64: %v", err)
	}
	var p proxyUseParams
	if err := json.Unmarshal(decoded, &p); err != nil {
		t.Fatalf("unmarshal params json: %v (raw=%s)", err, string(decoded))
	}
	return p
}

func TestBigBodyNotTrustedAndPreviewed(t *testing.T) {
	var calls atomic.Int32
	var capturedText string
	var gotTrustable []bool

	baseApprover := newCapturingPhoneApprover(t, "openai", "item-1", "test-openai", &capturedText)
	p, baseURL := newX4eTestProxy(t, proxyOptions{
		Approver: func(ctx context.Context, w proxyWrite, trustable bool) error {
			calls.Add(1)
			gotTrustable = append(gotTrustable, trustable)
			return baseApprover(ctx, w, trustable)
		},
	})

	// Multi-byte UTF-8 rune ("中", 3 bytes) spans byte 1500 so rune-boundary truncation must stop at 1499.
	utf8Body := []byte(strings.Repeat("a", 1499) + "中" + strings.Repeat("b", 3500))
	resp := doX4eRequest(t, http.MethodPost, baseURL+"/v1/responses", p.FakeKey("openai"), nil, utf8Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("first utf8 POST status = %d, want 200", resp.StatusCode)
	}

	if len(gotTrustable) != 1 || gotTrustable[0] {
		t.Fatalf("first big UTF-8 write trustable = %v, want [false]", gotTrustable)
	}
	if trustField, _ := extractCanonicalField(capturedText, "trust"); trustField != "0" {
		t.Fatalf("trust field = %q, want 0", trustField)
	}
	params := decodeX4eParams(t, capturedText)
	if !params.BodyTruncated {
		t.Fatalf("expected body_truncated=true")
	}
	if params.Body != nil || params.BodyBase64 != nil {
		t.Fatalf("expected full body fields to be nil when truncated")
	}
	if params.BodyPreview == nil {
		t.Fatalf("expected body_preview to be set for UTF-8 body")
	}
	if params.BodyPreviewBase64 != nil {
		t.Fatalf("expected body_preview_base64 to be nil for UTF-8 body")
	}
	if !utf8.ValidString(*params.BodyPreview) || *params.BodyPreview != strings.Repeat("a", 1499) {
		t.Fatalf("unexpected body_preview len=%d valid=%v", len(*params.BodyPreview), utf8.ValidString(*params.BodyPreview))
	}
	if params.TrustScope != "只有這一次" {
		t.Fatalf("trust_scope = %q, want 只有這一次", params.TrustScope)
	}

	// Second identical big request must ask the approver again (never trusted).
	resp2 := doX4eRequest(t, http.MethodPost, baseURL+"/v1/responses", p.FakeKey("openai"), nil, utf8Body)
	resp2.Body.Close()
	if resp2.StatusCode != http.StatusOK {
		t.Fatalf("second utf8 POST status = %d, want 200", resp2.StatusCode)
	}
	if calls.Load() != 2 {
		t.Fatalf("approver calls = %d, want 2 (big body must not be trusted)", calls.Load())
	}

	// Binary (invalid UTF-8) big body must include body_preview_base64 of first 1000 bytes.
	binBody := append([]byte{0xff, 0xfe, 0xfd}, bytes.Repeat([]byte{0x80, 0x41}, 2500)...)
	resp3 := doX4eRequest(t, http.MethodPost, baseURL+"/v1/responses", p.FakeKey("openai"), nil, binBody)
	resp3.Body.Close()
	if resp3.StatusCode != http.StatusOK {
		t.Fatalf("binary POST status = %d, want 200", resp3.StatusCode)
	}
	if len(gotTrustable) != 3 || gotTrustable[2] {
		t.Fatalf("binary big write trustable = %v, want false", gotTrustable)
	}
	binParams := decodeX4eParams(t, capturedText)
	if !binParams.BodyTruncated || binParams.BodyPreview != nil || binParams.BodyPreviewBase64 == nil {
		t.Fatalf("expected body_truncated=true and body_preview_base64 only, got %+v", binParams)
	}
	rawPreview, err := base64.StdEncoding.DecodeString(*binParams.BodyPreviewBase64)
	if err != nil {
		t.Fatalf("decode body_preview_base64: %v", err)
	}
	if !bytes.Equal(rawPreview, binBody[:1000]) {
		t.Fatalf("decoded binary preview len=%d mismatch with binBody[:1000]", len(rawPreview))
	}
}

func TestAlwaysAskRefusedWithoutApproverNonStrict(t *testing.T) {
	var upstreamCalled atomic.Bool
	p, baseURL := newX4eTestProxy(t, proxyOptions{
		Approver:    nil,
		StrictReads: false,
		Transport: x4eRoundTripFunc(func(r *http.Request) (*http.Response, error) {
			upstreamCalled.Store(true)
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     make(http.Header),
				Body:       io.NopCloser(strings.NewReader(`{"ok":true}`)),
			}, nil
		}),
	})

	resp := doX4eRequest(t, http.MethodGet, baseURL+"/v1/organization/api_keys", p.FakeKey("openai"), nil, nil)
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()

	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("status = %d, want 403 (body=%s)", resp.StatusCode, body)
	}
	if !strings.Contains(string(body), "needs_approval") {
		t.Fatalf("body = %s, want needs_approval", body)
	}
	if upstreamCalled.Load() {
		t.Fatalf("upstream should not be called for AlwaysAsk path with no approver")
	}

	// Non-AlwaysAsk non-ReadAuto GET should still work when StrictReads is false.
	resp2 := doX4eRequest(t, http.MethodGet, baseURL+"/v1/assistants", p.FakeKey("openai"), nil, nil)
	resp2.Body.Close()
	if resp2.StatusCode != http.StatusOK {
		t.Fatalf("non-AlwaysAsk non-strict GET status = %d, want 200", resp2.StatusCode)
	}
}

func TestWriteTrustKeyIncludesQuery(t *testing.T) {
	var calls atomic.Int32
	p, baseURL := newX4eTestProxy(t, proxyOptions{
		Approver: func(ctx context.Context, w proxyWrite, trustable bool) error {
			calls.Add(1)
			return nil
		},
	})

	resp1 := doX4eRequest(t, http.MethodPost, baseURL+"/v1/responses?foo=1", p.FakeKey("openai"), nil, []byte(`{}`))
	resp1.Body.Close()
	if resp1.StatusCode != http.StatusOK {
		t.Fatalf("status 1 = %d", resp1.StatusCode)
	}
	if calls.Load() != 1 {
		t.Fatalf("calls after first = %d, want 1", calls.Load())
	}

	// Same path and query hits trust cache.
	resp2 := doX4eRequest(t, http.MethodPost, baseURL+"/v1/responses?foo=1", p.FakeKey("openai"), nil, []byte(`{}`))
	resp2.Body.Close()
	if calls.Load() != 1 {
		t.Fatalf("calls after repeat = %d, want 1", calls.Load())
	}

	// Same path with different query must re-prompt approver.
	resp3 := doX4eRequest(t, http.MethodPost, baseURL+"/v1/responses?foo=2", p.FakeKey("openai"), nil, []byte(`{}`))
	resp3.Body.Close()
	if resp3.StatusCode != http.StatusOK {
		t.Fatalf("status 3 = %d", resp3.StatusCode)
	}
	if calls.Load() != 2 {
		t.Fatalf("calls after different query = %d, want 2", calls.Load())
	}

	// Same path with empty query must also miss ?foo=1 and ?foo=2.
	resp4 := doX4eRequest(t, http.MethodPost, baseURL+"/v1/responses", p.FakeKey("openai"), nil, []byte(`{}`))
	resp4.Body.Close()
	if calls.Load() != 3 {
		t.Fatalf("calls after empty query = %d, want 3", calls.Load())
	}
}

func TestPutNeverTrusted(t *testing.T) {
	var calls atomic.Int32
	var gotTrustable []bool
	p, baseURL := newX4eTestProxy(t, proxyOptions{
		Approver: func(ctx context.Context, w proxyWrite, trustable bool) error {
			calls.Add(1)
			gotTrustable = append(gotTrustable, trustable)
			return nil
		},
	})

	for i := 0; i < 2; i++ {
		resp := doX4eRequest(t, http.MethodPut, baseURL+"/v1/files/f1", p.FakeKey("openai"), nil, []byte(`{"a":1}`))
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("PUT %d status = %d, want 200", i+1, resp.StatusCode)
		}
	}
	if calls.Load() != 2 {
		t.Fatalf("PUT approver calls = %d, want 2", calls.Load())
	}
	for i, tr := range gotTrustable {
		if tr {
			t.Fatalf("PUT call %d trustable = true, want false", i+1)
		}
	}

	// PATCH remains trustable.
	var patchCalls atomic.Int32
	var patchTrustable bool
	p2, baseURL2 := newX4eTestProxy(t, proxyOptions{
		Approver: func(ctx context.Context, w proxyWrite, trustable bool) error {
			patchCalls.Add(1)
			patchTrustable = trustable
			return nil
		},
	})
	for i := 0; i < 2; i++ {
		resp := doX4eRequest(t, http.MethodPatch, baseURL2+"/v1/files/f1", p2.FakeKey("openai"), nil, []byte(`{"a":1}`))
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("PATCH %d status = %d, want 200", i+1, resp.StatusCode)
		}
	}
	if !patchTrustable || patchCalls.Load() != 1 {
		t.Fatalf("PATCH trustable=%v calls=%d, want true and 1", patchTrustable, patchCalls.Load())
	}
}

func TestOnlyAllowlistedHeadersForwarded(t *testing.T) {
	var gotUpstreamHeaders http.Header
	var gotPW proxyWrite
	var capturedText string

	baseApprover := newCapturingPhoneApprover(t, "openai", "item-1", "test-openai", &capturedText)
	p, baseURL := newX4eTestProxy(t, proxyOptions{
		Approver: func(ctx context.Context, w proxyWrite, trustable bool) error {
			gotPW = w
			return baseApprover(ctx, w, trustable)
		},
		Transport: x4eRoundTripFunc(func(r *http.Request) (*http.Response, error) {
			gotUpstreamHeaders = r.Header.Clone()
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     make(http.Header),
				Body:       io.NopCloser(strings.NewReader(`{"ok":true}`)),
			}, nil
		}),
	})

	hdrs := make(http.Header)
	hdrs.Set("Accept", "application/json")
	hdrs.Set("Accept-Language", "en-US")
	hdrs.Set("Content-Type", "application/json")
	hdrs.Set("User-Agent", "openai-go/1.0")
	hdrs.Set("Idempotency-Key", "idem-123")
	hdrs.Set("Anthropic-Version", "2023-06-01")
	hdrs.Set("Anthropic-Beta", "prompt-caching")
	hdrs.Set("OpenAI-Organization", "org-1")
	hdrs.Set("OpenAI-Project", "proj-1")
	hdrs.Set("OpenAI-Beta", "assistants=v2")
	hdrs.Set("X-Stainless-Lang", "go")
	hdrs["x-stainless-os"] = []string{"linux"}

	// Disallowed headers that must be dropped.
	hdrs.Set("X-Custom", "leak")
	hdrs.Set("Cookie", "session=secret")
	hdrs.Set("X-Session-Cookie", "secret-cookie")
	hdrs.Set("X-Forwarded-For", "1.2.3.4")
	hdrs.Set("Referer", "https://evil.example")

	resp := doX4eRequest(t, http.MethodPost, baseURL+"/v1/responses", p.FakeKey("openai"), hdrs, []byte(`{}`))
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}

	if gotUpstreamHeaders.Get("Authorization") != "Bearer sk-real-secret-key-12345" {
		t.Fatalf("upstream auth header = %q", gotUpstreamHeaders.Get("Authorization"))
	}
	wantForwarded := map[string]string{
		"Accept":              "application/json",
		"Accept-Language":     "en-US",
		"Content-Type":        "application/json",
		"User-Agent":          "openai-go/1.0",
		"Idempotency-Key":     "idem-123",
		"Anthropic-Version":   "2023-06-01",
		"Anthropic-Beta":      "prompt-caching",
		"OpenAI-Organization": "org-1",
		"OpenAI-Project":      "proj-1",
		"OpenAI-Beta":         "assistants=v2",
		"X-Stainless-Lang":    "go",
		"X-Stainless-Os":      "linux",
	}
	for k, v := range wantForwarded {
		if got := gotUpstreamHeaders.Get(k); got != v {
			t.Fatalf("upstream header %q = %q, want %q", k, got, v)
		}
	}
	for _, dropped := range []string{"X-Custom", "Cookie", "X-Session-Cookie", "X-Forwarded-For", "Referer"} {
		if got := gotUpstreamHeaders.Get(dropped); got != "" {
			t.Fatalf("dropped header %q was forwarded as %q", dropped, got)
		}
	}

	projKey := http.CanonicalHeaderKey("OpenAI-Project")
	if gotPW.Headers[projKey] != "proj-1" {
		t.Fatalf("proxyWrite.Headers[%q] = %q, want proj-1 (all=%v)", projKey, gotPW.Headers[projKey], gotPW.Headers)
	}
	for _, excluded := range []string{
		"User-Agent",
		"Accept",
		"Accept-Language",
		"X-Stainless-Lang",
		"X-Stainless-Os",
		"X-Custom",
		"Cookie",
		"X-Session-Cookie",
		"Authorization",
	} {
		if _, ok := gotPW.Headers[http.CanonicalHeaderKey(excluded)]; ok {
			t.Fatalf("header %q must not appear in proxyWrite.Headers", excluded)
		}
	}

	params := decodeX4eParams(t, capturedText)
	if params.Headers[projKey] != "proj-1" {
		t.Fatalf("params.Headers[%q] = %q, want proj-1", projKey, params.Headers[projKey])
	}
}

func TestHeaderChangeBreaksTrust(t *testing.T) {
	var calls atomic.Int32
	p, baseURL := newX4eTestProxy(t, proxyOptions{
		Approver: func(ctx context.Context, w proxyWrite, trustable bool) error {
			calls.Add(1)
			return nil
		},
	})

	h1 := make(http.Header)
	h1.Set("OpenAI-Project", "proj-a")
	h1.Set("User-Agent", "sdk/1")
	h1.Set("X-Stainless-Lang", "go")
	resp1 := doX4eRequest(t, http.MethodPost, baseURL+"/v1/responses", p.FakeKey("openai"), h1, []byte(`{}`))
	resp1.Body.Close()
	if calls.Load() != 1 {
		t.Fatalf("calls 1 = %d, want 1", calls.Load())
	}

	// Changing telemetry/negotiation headers only must still hit trust cache.
	h1b := make(http.Header)
	h1b.Set("OpenAI-Project", "proj-a")
	h1b.Set("User-Agent", "sdk/2")
	h1b.Set("X-Stainless-Lang", "python")
	resp1b := doX4eRequest(t, http.MethodPost, baseURL+"/v1/responses", p.FakeKey("openai"), h1b, []byte(`{}`))
	resp1b.Body.Close()
	if calls.Load() != 1 {
		t.Fatalf("calls after telemetry-only change = %d, want 1", calls.Load())
	}

	// Changing OpenAI-Project must break trust and ask approver again.
	h2 := make(http.Header)
	h2.Set("OpenAI-Project", "proj-b")
	resp2 := doX4eRequest(t, http.MethodPost, baseURL+"/v1/responses", p.FakeKey("openai"), h2, []byte(`{}`))
	resp2.Body.Close()
	if calls.Load() != 2 {
		t.Fatalf("calls after OpenAI-Project change = %d, want 2", calls.Load())
	}

	// Removing OpenAI-Project must also miss.
	resp3 := doX4eRequest(t, http.MethodPost, baseURL+"/v1/responses", p.FakeKey("openai"), nil, []byte(`{}`))
	resp3.Body.Close()
	if calls.Load() != 3 {
		t.Fatalf("calls after removing OpenAI-Project = %d, want 3", calls.Load())
	}
}

func TestParamsTrustScopeAndReadWording(t *testing.T) {
	cases := []struct {
		name           string
		write          proxyWrite
		trustable      bool
		wantTrustScope string
		wantTellSubstr string
		wantNoSubstr   string
		wantSummaryPfx string
	}{
		{
			name: "trustable write",
			write: proxyWrite{
				Provider: "openai",
				Method:   http.MethodPost,
				Path:     "/v1/responses",
				RawQuery: "x=1",
				Body:     []byte(`{"hi":1}`),
			},
			trustable:      true,
			wantTrustScope: "同一服務、同一動作、同一網址（含查詢）15 分鐘內最多 20 次",
			wantTellSubstr: "AI 要求寫入 api.openai.com（POST /v1/responses）",
			wantNoSubstr:   "AI 要求讀取",
			wantSummaryPfx: "AI 想透過 lionkey 代理對 ",
		},
		{
			name: "non-trustable write",
			write: proxyWrite{
				Provider: "openai",
				Method:   http.MethodPut,
				Path:     "/v1/files/f1",
				Body:     []byte(`{}`),
			},
			trustable:      false,
			wantTrustScope: "只有這一次",
			wantTellSubstr: "AI 要求寫入 api.openai.com（PUT /v1/files/f1）",
			wantNoSubstr:   "AI 要求讀取",
			wantSummaryPfx: "AI 想透過 lionkey 代理對 ",
		},
		{
			name: "trustable GET read",
			write: proxyWrite{
				Provider: "openai",
				Method:   http.MethodGet,
				Path:     "/v1/assistants",
			},
			trustable:      true,
			wantTrustScope: "這個服務的所有讀取 15 分鐘內最多 200 次",
			wantTellSubstr: "AI 要求讀取 api.openai.com（GET /v1/assistants）",
			wantNoSubstr:   "要求寫入",
			wantSummaryPfx: "AI 想透過 lionkey 代理讀取",
		},
		{
			name: "non-trustable HEAD read",
			write: proxyWrite{
				Provider: "openai",
				Method:   http.MethodHead,
				Path:     "/v1/organization/api_keys",
			},
			trustable:      false,
			wantTrustScope: "只有這一次",
			wantTellSubstr: "AI 要求讀取 api.openai.com（HEAD /v1/organization/api_keys）",
			wantNoSubstr:   "要求寫入",
			wantSummaryPfx: "AI 想透過 lionkey 代理讀取",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var capturedText string
			var tellBuf bytes.Buffer

			approver := newPhoneApprover(phoneApproverDeps{
				Trust:     core.TrustState{VaultID: strings.Repeat("a", 64), RPID: "app.example.com"},
				MachineID: "machine-1",
				ItemIDs:   map[string]string{"openai": "item-1"},
				Labels:    map[string]string{"openai": "test-openai"},
				RequestUse: func(ctx context.Context, text string) (client.ApprovalRequestResponseV3, error) {
					capturedText = text
					return client.ApprovalRequestResponseV3{
						ApprovalID: "appr-1",
						URL:        "https://approve.lionkey.example/appr-1",
					}, nil
				},
				UseStatus: func(ctx context.Context, id string) (client.UseStatusV3, error) {
					return client.UseStatusV3{State: "expired"}, nil
				},
				ClaimUse: func(ctx context.Context, id string) error {
					return nil
				},
				Rand: bytes.NewReader(bytes.Repeat([]byte{7}, 32)),
				Tell: &tellBuf,
			})

			_ = approver(context.Background(), tc.write, tc.trustable)

			params := decodeX4eParams(t, capturedText)
			if params.TrustScope != tc.wantTrustScope {
				t.Fatalf("trust_scope = %q, want %q", params.TrustScope, tc.wantTrustScope)
			}

			rawSummary, ok := extractCanonicalField(capturedText, "summary")
			if !ok {
				t.Fatalf("missing summary in canonical text")
			}
			summaryBytes, err := base64.RawURLEncoding.DecodeString(rawSummary)
			if err != nil {
				t.Fatalf("decode summary: %v", err)
			}
			if !strings.HasPrefix(string(summaryBytes), tc.wantSummaryPfx) {
				t.Fatalf("summary = %q, want prefix %q", string(summaryBytes), tc.wantSummaryPfx)
			}

			tellStr := tellBuf.String()
			if !strings.Contains(tellStr, tc.wantTellSubstr) {
				t.Fatalf("tell = %q, want substring %q", tellStr, tc.wantTellSubstr)
			}
			if tc.wantNoSubstr != "" && strings.Contains(tellStr, tc.wantNoSubstr) {
				t.Fatalf("tell = %q, must not contain %q", tellStr, tc.wantNoSubstr)
			}
		})
	}
}
