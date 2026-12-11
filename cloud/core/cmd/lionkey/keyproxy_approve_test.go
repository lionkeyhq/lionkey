package main

import (
	"bytes"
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

func approveTestProxy(t *testing.T, provider, realKey string, approver proxyApprover, upstream http.HandlerFunc) (*keyProxy, *http.Client) {
	t.Helper()
	up := httptest.NewServer(upstream)
	t.Cleanup(up.Close)

	p, err := newKeyProxy(
		[]proxyBinding{{Provider: provider, Label: provider + ":test"}},
		func(string) ([]byte, error) { return []byte(realKey), nil },
		proxyOptions{
			Approver:         approver,
			upstreamOverride: map[string]string{provider: up.URL},
		},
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

func doApproveReq(t *testing.T, client *http.Client, p *keyProxy, provider, method, pathAndQuery string, body []byte, contentType string) (int, string) {
	t.Helper()
	var rdr io.Reader
	if body != nil {
		rdr = bytes.NewReader(body)
	}
	req, err := http.NewRequest(method, p.BaseURL(provider)+pathAndQuery, rdr)
	if err != nil {
		t.Fatal(err)
	}
	tpl := proxyProviders[provider]
	req.Header.Set(tpl.AuthHeader, tpl.AuthPrefix+p.FakeKey(provider))
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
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

func TestProxyWriteNeedsApproverWhenNil(t *testing.T) {
	var upstreamCalled atomic.Bool
	p, client := approveTestProxy(t, "cloudflare", "cf-real-secret", nil, func(w http.ResponseWriter, r *http.Request) {
		upstreamCalled.Store(true)
		w.WriteHeader(http.StatusOK)
	})

	status, body := doApproveReq(t, client, p, "cloudflare", http.MethodPost, "/client/v4/zones/abc/dns_records", []byte(`{"name":"a"}`), "application/json")
	if status != http.StatusForbidden {
		t.Fatalf("status = %d, want 403; body=%s", status, body)
	}
	if !strings.Contains(body, `"needs_approval"`) {
		t.Fatalf("body = %q, want needs_approval", body)
	}
	if upstreamCalled.Load() {
		t.Fatal("upstream was called when approver was nil")
	}
}

func TestProxyWriteApprovedForwardsBody(t *testing.T) {
	wantBody := []byte(`{"type":"A","name":"example.com","content":"192.0.2.1"}`)

	var approverCalls int
	var seenWrite proxyWrite
	var seenTrustable bool
	approver := func(ctx context.Context, w proxyWrite, trustable bool) error {
		if ctx == nil {
			t.Error("approver received nil context")
		}
		approverCalls++
		seenWrite = w
		seenTrustable = trustable
		return nil
	}

	var upMethod, upPath, upRawQuery, upAuth, upContentType string
	var upContentLength int64
	var upBody []byte
	p, client := approveTestProxy(t, "cloudflare", "cf-real-secret", approver, func(w http.ResponseWriter, r *http.Request) {
		upMethod = r.Method
		upPath = r.URL.Path
		upRawQuery = r.URL.RawQuery
		upAuth = r.Header.Get("Authorization")
		upContentType = r.Header.Get("Content-Type")
		upContentLength = r.ContentLength
		var err error
		upBody, err = io.ReadAll(r.Body)
		if err != nil {
			t.Fatal(err)
		}
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"success":true}`))
	})

	status, respBody := doApproveReq(t, client, p, "cloudflare", http.MethodPost, "/client/v4/zones/abc/dns_records?proxied=true", wantBody, "application/json")
	if status != http.StatusCreated {
		t.Fatalf("status = %d, want 201; body=%s", status, respBody)
	}
	if respBody != `{"success":true}` {
		t.Fatalf("respBody = %q", respBody)
	}
	if approverCalls != 1 {
		t.Fatalf("approverCalls = %d, want 1", approverCalls)
	}
	if !seenTrustable {
		t.Fatal("expected trustable=true for POST")
	}
	if seenWrite.Provider != "cloudflare" || seenWrite.Method != http.MethodPost ||
		seenWrite.Path != "/client/v4/zones/abc/dns_records" || seenWrite.RawQuery != "proxied=true" ||
		!bytes.Equal(seenWrite.Body, wantBody) {
		t.Fatalf("unexpected proxyWrite: %+v", seenWrite)
	}
	if upMethod != http.MethodPost || upPath != "/client/v4/zones/abc/dns_records" || upRawQuery != "proxied=true" {
		t.Fatalf("unexpected upstream request: %s %s?%s", upMethod, upPath, upRawQuery)
	}
	if upAuth != "Bearer cf-real-secret" {
		t.Fatalf("upstream Authorization = %q, want real key", upAuth)
	}
	if upContentType != "application/json" {
		t.Fatalf("upstream Content-Type = %q", upContentType)
	}
	if upContentLength != int64(len(wantBody)) {
		t.Fatalf("upstream ContentLength = %d, want %d", upContentLength, len(wantBody))
	}
	if !bytes.Equal(upBody, wantBody) {
		t.Fatalf("upstream body = %q, want %q", upBody, wantBody)
	}
}

func TestProxyWriteRejected(t *testing.T) {
	var upstreamCalled atomic.Bool
	approver := func(ctx context.Context, w proxyWrite, trustable bool) error {
		return errors.New("user denied")
	}
	p, client := approveTestProxy(t, "openai", "sk-real", approver, func(w http.ResponseWriter, r *http.Request) {
		upstreamCalled.Store(true)
		w.WriteHeader(http.StatusOK)
	})

	status, body := doApproveReq(t, client, p, "openai", http.MethodPost, "/v1/chat/completions", []byte(`{"model":"gpt-4"}`), "application/json")
	if status != http.StatusForbidden {
		t.Fatalf("status = %d, want 403; body=%s", status, body)
	}
	if !strings.Contains(body, `"not_approved"`) {
		t.Fatalf("body = %q, want not_approved", body)
	}
	if upstreamCalled.Load() {
		t.Fatal("upstream was called after approver rejected")
	}
}

func TestProxyWriteTrustWindow(t *testing.T) {
	var clockMu sync.Mutex
	curTime := time.Date(2026, 4, 1, 12, 0, 0, 0, time.UTC)

	var calls atomic.Int32
	approver := func(ctx context.Context, w proxyWrite, trustable bool) error {
		calls.Add(1)
		return nil
	}

	p, client := approveTestProxy(t, "openai", "sk-real", approver, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	p.now = func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return curTime
	}

	advance := func(d time.Duration) {
		clockMu.Lock()
		curTime = curTime.Add(d)
		clockMu.Unlock()
	}

	// 1st POST: calls approver.
	status, _ := doApproveReq(t, client, p, "openai", http.MethodPost, "/v1/responses?a=1", []byte(`{}`), "application/json")
	if status != http.StatusOK || calls.Load() != 1 {
		t.Fatalf("initial POST: status=%d calls=%d", status, calls.Load())
	}

	// 2nd identical POST within 15 min: skips approver.
	advance(14 * time.Minute)
	status, _ = doApproveReq(t, client, p, "openai", http.MethodPost, "/v1/responses?a=1", []byte(`{}`), "application/json")
	if status != http.StatusOK || calls.Load() != 1 {
		t.Fatalf("cached POST: status=%d calls=%d, want 1", status, calls.Load())
	}

	// Different path within 15 min: calls approver.
	status, _ = doApproveReq(t, client, p, "openai", http.MethodPost, "/v1/files", []byte(`{}`), "application/json")
	if status != http.StatusOK || calls.Load() != 2 {
		t.Fatalf("different path POST: status=%d calls=%d, want 2", status, calls.Load())
	}

	// Advance past 15 min from first POST -> calls approver again and resets window.
	advance(1 * time.Minute)
	status, _ = doApproveReq(t, client, p, "openai", http.MethodPost, "/v1/responses?a=1", []byte(`{}`), "application/json")
	if status != http.StatusOK || calls.Load() != 3 {
		t.Fatalf("expired window POST: status=%d calls=%d, want 3", status, calls.Load())
	}

	// Requests 2..20 within the refreshed window skip approver.
	for i := 2; i <= 20; i++ {
		status, _ = doApproveReq(t, client, p, "openai", http.MethodPost, "/v1/responses?a=1", []byte(`{}`), "application/json")
		if status != http.StatusOK {
			t.Fatalf("request %d status=%d", i, status)
		}
		if calls.Load() != 3 {
			t.Fatalf("request %d unexpectedly called approver (calls=%d)", i, calls.Load())
		}
	}

	// 21st request within the window calls approver again.
	status, _ = doApproveReq(t, client, p, "openai", http.MethodPost, "/v1/responses?a=1", []byte(`{}`), "application/json")
	if status != http.StatusOK || calls.Load() != 4 {
		t.Fatalf("21st request: status=%d calls=%d, want 4", status, calls.Load())
	}
}

func TestProxyDeleteNeverTrusted(t *testing.T) {
	var calls int
	var trustables []bool
	approver := func(ctx context.Context, w proxyWrite, trustable bool) error {
		calls++
		trustables = append(trustables, trustable)
		return nil
	}

	p, client := approveTestProxy(t, "cloudflare", "cf-real", approver, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	for i := 0; i < 2; i++ {
		status, body := doApproveReq(t, client, p, "cloudflare", http.MethodDelete, "/client/v4/zones/abc/dns_records/rec1", nil, "")
		if status != http.StatusOK {
			t.Fatalf("delete %d status=%d body=%s", i+1, status, body)
		}
	}

	if calls != 2 {
		t.Fatalf("approver calls = %d, want 2", calls)
	}
	if len(trustables) != 2 || trustables[0] || trustables[1] {
		t.Fatalf("trustables = %v, want [false false]", trustables)
	}
}

func TestProxyWriteBodyCap(t *testing.T) {
	var approverCalled atomic.Bool
	var upstreamCalled atomic.Bool
	approver := func(ctx context.Context, w proxyWrite, trustable bool) error {
		approverCalled.Store(true)
		return nil
	}

	p, client := approveTestProxy(t, "openai", "sk-real", approver, func(w http.ResponseWriter, r *http.Request) {
		upstreamCalled.Store(true)
		w.WriteHeader(http.StatusOK)
	})

	tooBig := bytes.Repeat([]byte("a"), (1<<20)+1)
	status, body := doApproveReq(t, client, p, "openai", http.MethodPost, "/v1/files", tooBig, "application/octet-stream")
	if status != http.StatusRequestEntityTooLarge {
		t.Fatalf("status = %d, want 413; body=%s", status, body)
	}
	if !strings.Contains(body, `"body_too_large"`) {
		t.Fatalf("body = %q, want body_too_large", body)
	}
	if approverCalled.Load() {
		t.Fatal("approver was called for oversized body")
	}
	if upstreamCalled.Load() {
		t.Fatal("upstream was called for oversized body")
	}

	exactCap := bytes.Repeat([]byte("b"), 1<<20)
	status, _ = doApproveReq(t, client, p, "openai", http.MethodPost, "/v1/files", exactCap, "application/octet-stream")
	if status != http.StatusOK {
		t.Fatalf("exact 1 MiB body status = %d, want 200", status)
	}
	if !approverCalled.Load() || !upstreamCalled.Load() {
		t.Fatal("expected exact 1 MiB body to reach approver and upstream")
	}
}

func TestProxyApproverSerialized(t *testing.T) {
	var calls atomic.Int32
	var inFlight atomic.Int32
	var overlap atomic.Bool
	entered := make(chan struct{}, 2)
	release := make(chan struct{})

	approver := func(ctx context.Context, w proxyWrite, trustable bool) error {
		if inFlight.Add(1) > 1 {
			overlap.Store(true)
		}
		calls.Add(1)
		entered <- struct{}{}
		<-release
		inFlight.Add(-1)
		return nil
	}

	p, client := approveTestProxy(t, "cloudflare", "cf-real", approver, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	var wg sync.WaitGroup
	statuses := make([]int, 2)
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			statuses[idx], _ = doApproveReq(t, client, p, "cloudflare", http.MethodPost, "/client/v4/zones/abc/dns_records", []byte(`{"name":"a"}`), "application/json")
		}(i)
	}

	<-entered
	time.Sleep(50 * time.Millisecond)
	close(release)
	wg.Wait()

	for i, s := range statuses {
		if s != http.StatusOK {
			t.Fatalf("request %d status = %d, want 200", i, s)
		}
	}
	if overlap.Load() {
		t.Fatal("approver was invoked concurrently")
	}
	if calls.Load() != 1 {
		t.Fatalf("approver calls = %d, want 1", calls.Load())
	}
}
