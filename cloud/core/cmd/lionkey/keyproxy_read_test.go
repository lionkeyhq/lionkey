package main

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func newReadTestProxy(t *testing.T, providers []string, opts proxyOptions, upstream http.HandlerFunc) (*keyProxy, *http.Client) {
	t.Helper()
	up := httptest.NewServer(upstream)
	t.Cleanup(up.Close)

	bindings := make([]proxyBinding, 0, len(providers))
	overrides := make(map[string]string, len(providers))
	for _, prov := range providers {
		bindings = append(bindings, proxyBinding{Provider: prov, Label: prov + ":test"})
		overrides[prov] = up.URL
	}
	opts.upstreamOverride = overrides

	p, err := newKeyProxy(
		bindings,
		func(label string) ([]byte, error) {
			return []byte("real-secret-" + label), nil
		},
		opts,
	)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = p.Close() })

	client := &http.Client{
		Transport: &http.Transport{Proxy: nil, DisableCompression: true},
	}
	return p, client
}

func doReadTestReq(t *testing.T, client *http.Client, p *keyProxy, provider, method, pathAndQuery string, body io.Reader) (int, string) {
	t.Helper()
	req, err := http.NewRequest(method, p.BaseURL(provider)+pathAndQuery, body)
	if err != nil {
		t.Fatal(err)
	}
	tpl := proxyProviders[provider]
	req.Header.Set(tpl.AuthHeader, tpl.AuthPrefix+p.FakeKey(provider))
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, string(b)
}

func TestReadAutoForwardedWithoutApprover(t *testing.T) {
	var upstreamHits atomic.Int32
	approver := func(ctx context.Context, w proxyWrite, trustable bool) error {
		t.Errorf("approver should not be called for auto read %s %s %s", w.Provider, w.Method, w.Path)
		return errors.New("unexpected approver call")
	}

	p, client := newReadTestProxy(
		t,
		[]string{"cloudflare", "openai", "anthropic", "supabase"},
		proxyOptions{Approver: approver, StrictReads: true},
		func(w http.ResponseWriter, r *http.Request) {
			upstreamHits.Add(1)
			w.WriteHeader(http.StatusOK)
			if r.Method != http.MethodHead {
				_, _ = io.WriteString(w, `{"ok":true}`)
			}
		},
	)

	cases := []struct {
		provider string
		method   string
		path     string
	}{
		{"cloudflare", http.MethodGet, "/client/v4/zones"},
		{"cloudflare", http.MethodHead, "/client/v4/zones"},
		{"cloudflare", http.MethodGet, "/client/v4/user/tokens/verify"},
		{"cloudflare", http.MethodGet, "/client/v4/user"},
		{"cloudflare", http.MethodGet, "/client/v4/memberships"},
		{"cloudflare", http.MethodGet, "/client/v4/accounts"},
		{"cloudflare", http.MethodGet, "/client/v4/accounts/0123456789abcdef0123456789abcdef"},
		{"cloudflare", http.MethodGet, "/client/v4/zones/0123456789abcdef0123456789abcdef"},
		{"cloudflare", http.MethodGet, "/client/v4/accounts/0123456789abcdef0123456789abcdef/workers/scripts"},
		{"openai", http.MethodGet, "/v1/models"},
		{"openai", http.MethodGet, "/v1/models/gpt-4o-mini:2024"},
		{"anthropic", http.MethodGet, "/v1/models"},
		{"anthropic", http.MethodGet, "/v1/models/claude-sonnet-4-6"},
		{"supabase", http.MethodGet, "/v1/projects"},
		{"supabase", http.MethodGet, "/v1/organizations"},
		{"supabase", http.MethodGet, "/v1/projects/abcdefghijklmnopqrst"},
	}

	for _, tc := range cases {
		code, _ := doReadTestReq(t, client, p, tc.provider, tc.method, tc.path, nil)
		if code != http.StatusOK {
			t.Fatalf("%s %s %s: got status %d, want 200", tc.provider, tc.method, tc.path, code)
		}
	}
	if int(upstreamHits.Load()) != len(cases) {
		t.Fatalf("upstreamHits = %d, want %d", upstreamHits.Load(), len(cases))
	}
}

func TestReadContentNeedsApproval(t *testing.T) {
	const scriptPath = "/client/v4/accounts/0123456789abcdef0123456789abcdef/workers/scripts/myscript"

	t.Run("rejected", func(t *testing.T) {
		var upstreamCalled atomic.Bool
		var gotWrite proxyWrite
		var gotTrustable bool
		var called atomic.Bool

		approver := func(ctx context.Context, w proxyWrite, trustable bool) error {
			called.Store(true)
			gotWrite = w
			gotTrustable = trustable
			return errors.New("user denied")
		}

		p, client := newReadTestProxy(
			t,
			[]string{"cloudflare"},
			proxyOptions{Approver: approver},
			func(w http.ResponseWriter, r *http.Request) {
				upstreamCalled.Store(true)
				w.WriteHeader(http.StatusOK)
			},
		)

		code, body := doReadTestReq(t, client, p, "cloudflare", http.MethodGet, scriptPath+"?raw=1", nil)
		if code != http.StatusForbidden {
			t.Fatalf("got status %d, want 403 (body=%s)", code, body)
		}
		if !strings.Contains(body, `"not_approved"`) {
			t.Fatalf("got body %s, want not_approved", body)
		}
		if !called.Load() {
			t.Fatal("expected approver to be called")
		}
		if upstreamCalled.Load() {
			t.Fatal("upstream must not be called when read is rejected")
		}
		if gotWrite.Provider != "cloudflare" || gotWrite.Method != http.MethodGet || gotWrite.Path != scriptPath || gotWrite.RawQuery != "raw=1" {
			t.Fatalf("unexpected proxyWrite: %+v", gotWrite)
		}
		if gotWrite.Body != nil {
			t.Fatalf("expected nil Body for GET, got %v", gotWrite.Body)
		}
		if !gotTrustable {
			t.Fatal("expected trustable=true for content GET")
		}
	})

	t.Run("approved", func(t *testing.T) {
		var upstreamCalled atomic.Bool
		approver := func(ctx context.Context, w proxyWrite, trustable bool) error {
			if w.Method != http.MethodGet || !trustable {
				return errors.New("unexpected args")
			}
			return nil
		}

		p, client := newReadTestProxy(
			t,
			[]string{"cloudflare"},
			proxyOptions{Approver: approver},
			func(w http.ResponseWriter, r *http.Request) {
				upstreamCalled.Store(true)
				w.WriteHeader(http.StatusOK)
				_, _ = io.WriteString(w, "worker-code")
			},
		)

		code, body := doReadTestReq(t, client, p, "cloudflare", http.MethodGet, scriptPath, nil)
		if code != http.StatusOK || body != "worker-code" {
			t.Fatalf("got %d %q, want 200 worker-code", code, body)
		}
		if !upstreamCalled.Load() {
			t.Fatal("expected upstream to be called")
		}
	})
}

func TestReadTrustCoversProvider(t *testing.T) {
	var mu sync.Mutex
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	var approvedProviders []string

	approver := func(ctx context.Context, w proxyWrite, trustable bool) error {
		mu.Lock()
		approvedProviders = append(approvedProviders, w.Provider)
		mu.Unlock()
		if !trustable {
			return errors.New("expected trustable=true")
		}
		return nil
	}

	p, client := newReadTestProxy(
		t,
		[]string{"cloudflare", "openai"},
		proxyOptions{Approver: approver},
		func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, "ok")
		},
	)
	p.now = func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	}

	cfScript := "/client/v4/accounts/0123456789abcdef0123456789abcdef/workers/scripts/myscript"
	cfDNS := "/client/v4/zones/0123456789abcdef0123456789abcdef/dns_records"
	openaiFile := "/v1/files/file-abc123/content"

	// 1. First cloudflare content read asks approver.
	if code, _ := doReadTestReq(t, client, p, "cloudflare", http.MethodGet, cfScript, nil); code != http.StatusOK {
		t.Fatalf("cf 1st read: got %d", code)
	}
	// 2. Different cloudflare content path within 15 min reuses provider read trust.
	if code, _ := doReadTestReq(t, client, p, "cloudflare", http.MethodGet, cfDNS, nil); code != http.StatusOK {
		t.Fatalf("cf 2nd read: got %d", code)
	}
	// 3. Exceeding writeTrustLimit (20) still reuses read trust (limit is 200).
	for i := 0; i < 25; i++ {
		if code, _ := doReadTestReq(t, client, p, "cloudflare", http.MethodGet, cfDNS, nil); code != http.StatusOK {
			t.Fatalf("cf cached read %d: got %d", i, code)
		}
	}

	mu.Lock()
	if len(approvedProviders) != 1 || approvedProviders[0] != "cloudflare" {
		mu.Unlock()
		t.Fatalf("approvedProviders = %v, want [cloudflare]", approvedProviders)
	}
	mu.Unlock()

	// 4. Another provider must ask approver independently.
	if code, _ := doReadTestReq(t, client, p, "openai", http.MethodGet, openaiFile, nil); code != http.StatusOK {
		t.Fatalf("openai 1st read: got %d", code)
	}
	mu.Lock()
	if len(approvedProviders) != 2 || approvedProviders[1] != "openai" {
		mu.Unlock()
		t.Fatalf("approvedProviders = %v, want [cloudflare openai]", approvedProviders)
	}
	// 5. Advance 15 minutes: both provider read trusts expire.
	now = now.Add(15 * time.Minute)
	mu.Unlock()

	if code, _ := doReadTestReq(t, client, p, "cloudflare", http.MethodGet, cfScript, nil); code != http.StatusOK {
		t.Fatalf("cf after 15m: got %d", code)
	}
	mu.Lock()
	if len(approvedProviders) != 3 || approvedProviders[2] != "cloudflare" {
		mu.Unlock()
		t.Fatalf("approvedProviders = %v, want 3 entries ending with cloudflare", approvedProviders)
	}
	mu.Unlock()

	// 6. Verify 200-use read limit on openai: 1st use after expiry approves, next 199 use cache, 201st re-asks.
	for i := 0; i < 200; i++ {
		if code, _ := doReadTestReq(t, client, p, "openai", http.MethodGet, openaiFile, nil); code != http.StatusOK {
			t.Fatalf("openai read %d: got %d", i, code)
		}
	}
	mu.Lock()
	countBefore201 := len(approvedProviders)
	mu.Unlock()
	if countBefore201 != 4 {
		t.Fatalf("expected 4 approvals after 200 openai reads, got %d (%v)", countBefore201, approvedProviders)
	}

	if code, _ := doReadTestReq(t, client, p, "openai", http.MethodGet, openaiFile, nil); code != http.StatusOK {
		t.Fatalf("openai 201st read: got %d", code)
	}
	mu.Lock()
	countAfter201 := len(approvedProviders)
	mu.Unlock()
	if countAfter201 != 5 {
		t.Fatalf("expected 5 approvals on 201st openai read, got %d", countAfter201)
	}
}

func TestStrictReadsWithoutApprover(t *testing.T) {
	var upstreamHits atomic.Int32
	p, client := newReadTestProxy(
		t,
		[]string{"cloudflare"},
		proxyOptions{Approver: nil, StrictReads: true},
		func(w http.ResponseWriter, r *http.Request) {
			upstreamHits.Add(1)
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, "ok")
		},
	)

	// Non-auto content GET must fail with 403 needs_approval and not hit upstream.
	code, body := doReadTestReq(t, client, p, "cloudflare", http.MethodGet, "/client/v4/accounts/0123456789abcdef0123456789abcdef/workers/scripts/myscript", nil)
	if code != http.StatusForbidden {
		t.Fatalf("content GET: got %d, want 403 (body=%s)", code, body)
	}
	if !strings.Contains(body, `"needs_approval"`) {
		t.Fatalf("content GET: got body %s, want needs_approval", body)
	}
	if upstreamHits.Load() != 0 {
		t.Fatalf("upstreamHits = %d, want 0", upstreamHits.Load())
	}

	// Auto GET must still be forwarded.
	code, body = doReadTestReq(t, client, p, "cloudflare", http.MethodGet, "/client/v4/zones", nil)
	if code != http.StatusOK || body != "ok" {
		t.Fatalf("auto GET: got %d %q, want 200 ok", code, body)
	}
	if upstreamHits.Load() != 1 {
		t.Fatalf("upstreamHits = %d, want 1", upstreamHits.Load())
	}
}

func TestNonStrictNoApproverForwardsReads(t *testing.T) {
	var upstreamHits atomic.Int32
	p, client := newReadTestProxy(
		t,
		[]string{"cloudflare", "openai"},
		proxyOptions{Approver: nil},
		func(w http.ResponseWriter, r *http.Request) {
			upstreamHits.Add(1)
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, "forwarded")
		},
	)

	code, body := doReadTestReq(t, client, p, "cloudflare", http.MethodGet, "/client/v4/accounts/0123456789abcdef0123456789abcdef/workers/scripts/myscript", nil)
	if code != http.StatusOK || body != "forwarded" {
		t.Fatalf("cloudflare content GET: got %d %q, want 200 forwarded", code, body)
	}

	code, body = doReadTestReq(t, client, p, "openai", http.MethodGet, "/v1/files/file-123/content", nil)
	if code != http.StatusOK || body != "forwarded" {
		t.Fatalf("openai content GET: got %d %q, want 200 forwarded", code, body)
	}

	if upstreamHits.Load() != 2 {
		t.Fatalf("upstreamHits = %d, want 2", upstreamHits.Load())
	}
}

func TestReadAutoAnchored(t *testing.T) {
	var mu sync.Mutex
	var approverCalls []proxyWrite

	// Reject in approver so nothing enters the read trust cache and every non-auto path hits approver.
	approver := func(ctx context.Context, w proxyWrite, trustable bool) error {
		mu.Lock()
		approverCalls = append(approverCalls, w)
		mu.Unlock()
		return errors.New("rejected")
	}

	p, client := newReadTestProxy(
		t,
		[]string{"cloudflare", "openai", "supabase"},
		proxyOptions{Approver: approver},
		func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, r.URL.Path)
		},
	)

	// Auto paths (with and without query strings) must not call approver.
	autoCases := []struct {
		provider string
		pathQ    string
		wantPath string
	}{
		{"cloudflare", "/client/v4/zones?per_page=50&name=example.com", "/client/v4/zones"},
		{"cloudflare", "/client/v4/accounts/0123456789abcdef0123456789abcdef/workers/scripts?include=meta", "/client/v4/accounts/0123456789abcdef0123456789abcdef/workers/scripts"},
		{"openai", "/v1/models/gpt-4o?foo=bar", "/v1/models/gpt-4o"},
		{"supabase", "/v1/projects/abcdefghijklmnopqrst?expand=true", "/v1/projects/abcdefghijklmnopqrst"},
	}
	for _, tc := range autoCases {
		code, body := doReadTestReq(t, client, p, tc.provider, http.MethodGet, tc.pathQ, nil)
		if code != http.StatusOK || body != tc.wantPath {
			t.Fatalf("auto %s %s: got %d %q, want 200 %q", tc.provider, tc.pathQ, code, body, tc.wantPath)
		}
	}
	mu.Lock()
	if len(approverCalls) != 0 {
		mu.Unlock()
		t.Fatalf("expected 0 approver calls for auto paths, got %+v", approverCalls)
	}
	mu.Unlock()

	// Non-auto paths must hit approver (and fail 403 here).
	nonAutoCases := []struct {
		provider  string
		pathQ     string
		wantQuery string
	}{
		{"cloudflare", "/client/v4/zones/0123456789abcdef0123456789abcdef/dns_records", ""},
		{"cloudflare", "/client/v4/zones/0123456789abcdef0123456789abcdef/dns_records?type=A", "type=A"},
		{"cloudflare", "/client/v4/zonesX", ""},
		{"cloudflare", "/client/v4/zones/", ""},
		{"cloudflare", "/client/v4/accounts/0123456789abcdef0123456789abcdef/workers/scripts/myscript", ""},
		{"openai", "/v1/models/gpt-4o/extra", ""},
		{"supabase", "/v1/projects/abcdefghijklmnopqrstu", ""},
		{"supabase", "/v1/projects/abcdefghijklmnopqrst/secrets", ""},
	}
	for _, tc := range nonAutoCases {
		code, _ := doReadTestReq(t, client, p, tc.provider, http.MethodGet, tc.pathQ, nil)
		if code != http.StatusForbidden {
			t.Fatalf("non-auto %s %s: got %d, want 403", tc.provider, tc.pathQ, code)
		}
	}

	mu.Lock()
	defer mu.Unlock()
	if len(approverCalls) != len(nonAutoCases) {
		t.Fatalf("approverCalls = %d, want %d", len(approverCalls), len(nonAutoCases))
	}
	if approverCalls[1].RawQuery != "type=A" {
		t.Fatalf("expected RawQuery type=A, got %q", approverCalls[1].RawQuery)
	}
}

func TestWriteTrustUnchanged(t *testing.T) {
	var approverCalls atomic.Int32
	approver := func(ctx context.Context, w proxyWrite, trustable bool) error {
		approverCalls.Add(1)
		if w.Method == http.MethodDelete && trustable {
			return errors.New("DELETE must not be trustable")
		}
		if w.Method == http.MethodPost && !trustable {
			return errors.New("POST must be trustable")
		}
		return nil
	}

	p, client := newReadTestProxy(
		t,
		[]string{"cloudflare"},
		proxyOptions{Approver: approver},
		func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, "ok")
		},
	)

	// Two POSTs to the same path -> one approval.
	if code, _ := doReadTestReq(t, client, p, "cloudflare", http.MethodPost, "/client/v4/zones", strings.NewReader(`{"name":"a.com"}`)); code != http.StatusOK {
		t.Fatalf("POST 1: got %d", code)
	}
	if code, _ := doReadTestReq(t, client, p, "cloudflare", http.MethodPost, "/client/v4/zones", strings.NewReader(`{"name":"b.com"}`)); code != http.StatusOK {
		t.Fatalf("POST 2: got %d", code)
	}
	if approverCalls.Load() != 1 {
		t.Fatalf("after 2 POSTs same path: approverCalls = %d, want 1", approverCalls.Load())
	}

	// POST to a different path -> asks approver again (per provider+method+path).
	if code, _ := doReadTestReq(t, client, p, "cloudflare", http.MethodPost, "/client/v4/zones/0123456789abcdef0123456789abcdef/dns_records", strings.NewReader(`{}`)); code != http.StatusOK {
		t.Fatalf("POST different path: got %d", code)
	}
	if approverCalls.Load() != 2 {
		t.Fatalf("after POST different path: approverCalls = %d, want 2", approverCalls.Load())
	}

	// DELETE is never trusted: two DELETEs -> two approvals.
	if code, _ := doReadTestReq(t, client, p, "cloudflare", http.MethodDelete, "/client/v4/zones/0123456789abcdef0123456789abcdef", nil); code != http.StatusOK {
		t.Fatalf("DELETE 1: got %d", code)
	}
	if code, _ := doReadTestReq(t, client, p, "cloudflare", http.MethodDelete, "/client/v4/zones/0123456789abcdef0123456789abcdef", nil); code != http.StatusOK {
		t.Fatalf("DELETE 2: got %d", code)
	}
	if approverCalls.Load() != 4 {
		t.Fatalf("after 2 DELETEs: approverCalls = %d, want 4", approverCalls.Load())
	}
}
