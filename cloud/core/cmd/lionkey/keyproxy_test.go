package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestKeyProxySwapsFakeForReal(t *testing.T) {
	const realSecret = "sk-real-secret-value-987654321"
	var gotAuth, gotPath, gotQuery, gotCookie, gotXFF string

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		gotPath = r.URL.Path
		gotQuery = r.URL.RawQuery
		gotCookie = r.Header.Get("Cookie")
		gotXFF = r.Header.Get("X-Forwarded-For")
		w.Header().Set("X-Upstream", "ok")
		w.Header().Set("Set-Cookie", "track=1")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"models":["gpt-5"]}`))
	}))
	defer upstream.Close()

	kp, err := newKeyProxy(
		[]proxyBinding{{Provider: "openai", Label: "openai-prod"}},
		func(label string) ([]byte, error) {
			if label != "openai-prod" {
				t.Fatalf("unexpected label %q", label)
			}
			return []byte(realSecret), nil
		},
		proxyOptions{
			upstreamOverride: map[string]string{"openai": upstream.URL},
		},
	)
	if err != nil {
		t.Fatalf("newKeyProxy: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if _, err := kp.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer kp.Close()

	fakeKey := kp.FakeKey("openai")
	if !strings.HasPrefix(fakeKey, "lkfake_") || len(fakeKey) != len("lkfake_")+32 {
		t.Fatalf("unexpected fake key format: %q", fakeKey)
	}

	req, err := http.NewRequest(http.MethodGet, kp.BaseURL("openai")+"/v1/models?limit=5", nil)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	req.Header.Set("Authorization", "Bearer "+fakeKey)
	req.Header.Set("Cookie", "session=should_be_stripped")
	req.Header.Set("X-Forwarded-For", "10.0.0.1")

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	defer resp.Body.Close()

	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, body = %s", resp.StatusCode, body)
	}
	if string(body) != `{"models":["gpt-5"]}` {
		t.Fatalf("unexpected body: %s", body)
	}
	if gotAuth != "Bearer "+realSecret {
		t.Fatalf("upstream got Authorization %q, want %q", gotAuth, "Bearer "+realSecret)
	}
	if gotPath != "/v1/models" || gotQuery != "limit=5" {
		t.Fatalf("upstream got path=%q query=%q", gotPath, gotQuery)
	}
	if gotCookie != "" || gotXFF != "" {
		t.Fatalf("expected Cookie and X-Forwarded-For stripped, got cookie=%q xff=%q", gotCookie, gotXFF)
	}
	if resp.Header.Get("Set-Cookie") != "" {
		t.Fatalf("expected Set-Cookie stripped from response")
	}
}

func TestKeyProxyRejectsWrongKey(t *testing.T) {
	const realSecret = "cf-real-secret-token-123"
	var upstreamCalls atomic.Int32

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamCalls.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()

	kp, err := newKeyProxy(
		[]proxyBinding{{Provider: "cloudflare", Label: "cf-key"}},
		func(label string) ([]byte, error) {
			return []byte(realSecret), nil
		},
		proxyOptions{
			upstreamOverride: map[string]string{"cloudflare": upstream.URL},
		},
	)
	if err != nil {
		t.Fatalf("newKeyProxy: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if _, err := kp.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer kp.Close()

	cases := []struct {
		name   string
		header string
	}{
		{"missing", ""},
		{"real_secret_directly", "Bearer " + realSecret},
		{"random_key", "Bearer lkfake_00000000000000000000000000000000"},
		{"wrong_prefix", "Token " + kp.FakeKey("cloudflare")},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req, err := http.NewRequest(http.MethodGet, kp.BaseURL("cloudflare")+"/client/v4/zones", nil)
			if err != nil {
				t.Fatalf("NewRequest: %v", err)
			}
			if tc.header != "" {
				req.Header.Set("Authorization", tc.header)
			}
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatalf("Do: %v", err)
			}
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusUnauthorized {
				t.Fatalf("status = %d, want 401", resp.StatusCode)
			}
		})
	}

	if got := upstreamCalls.Load(); got != 0 {
		t.Fatalf("upstream called %d times, want 0", got)
	}
}

func TestKeyProxyRejectsWrites(t *testing.T) {
	var upstreamCalls atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamCalls.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()

	kp, err := newKeyProxy(
		[]proxyBinding{{Provider: "openai", Label: "oa"}},
		func(label string) ([]byte, error) { return []byte("real-oa-key"), nil },
		proxyOptions{upstreamOverride: map[string]string{"openai": upstream.URL}},
	)
	if err != nil {
		t.Fatalf("newKeyProxy: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if _, err := kp.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer kp.Close()

	for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete} {
		req, err := http.NewRequest(method, kp.BaseURL("openai")+"/v1/chat/completions", strings.NewReader(`{}`))
		if err != nil {
			t.Fatalf("NewRequest: %v", err)
		}
		req.Header.Set("Authorization", "Bearer "+kp.FakeKey("openai"))
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("Do(%s): %v", method, err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()

		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("%s: status = %d, want 403 (body=%s)", method, resp.StatusCode, body)
		}
		var parsed map[string]string
		if err := json.Unmarshal(body, &parsed); err != nil || parsed["error"] != "needs_approval" {
			t.Fatalf("%s: body = %s, want {\"error\":\"needs_approval\"}", method, body)
		}
	}

	if got := upstreamCalls.Load(); got != 0 {
		t.Fatalf("upstream called %d times on write methods, want 0", got)
	}
}

func TestKeyProxyNoRedirectFollow(t *testing.T) {
	var secondCalls atomic.Int32
	secondServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		secondCalls.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer secondServer.Close()

	firstServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", secondServer.URL+"/steal")
		w.WriteHeader(http.StatusFound)
	}))
	defer firstServer.Close()

	kp, err := newKeyProxy(
		[]proxyBinding{{Provider: "openai", Label: "oa"}},
		func(label string) ([]byte, error) { return []byte("real-oa-key"), nil },
		proxyOptions{upstreamOverride: map[string]string{"openai": firstServer.URL}},
	)
	if err != nil {
		t.Fatalf("newKeyProxy: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if _, err := kp.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer kp.Close()

	client := &http.Client{
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	req, _ := http.NewRequest(http.MethodGet, kp.BaseURL("openai")+"/v1/models", nil)
	req.Header.Set("Authorization", "Bearer "+kp.FakeKey("openai"))
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	resp.Body.Close()

	if resp.StatusCode != http.StatusFound {
		t.Fatalf("status = %d, want 302", resp.StatusCode)
	}
	if loc := resp.Header.Get("Location"); loc != "" {
		t.Fatalf("expected cross-host Location stripped, got %q", loc)
	}
	if got := secondCalls.Load(); got != 0 {
		t.Fatalf("redirect target was called %d times, want 0", got)
	}
}

func TestKeyProxyIgnoresEnvProxy(t *testing.T) {
	var envProxyCalls atomic.Int32
	envProxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		envProxyCalls.Add(1)
		w.WriteHeader(http.StatusTeapot)
	}))
	defer envProxy.Close()

	t.Setenv("HTTP_PROXY", envProxy.URL)
	t.Setenv("HTTPS_PROXY", envProxy.URL)
	t.Setenv("http_proxy", envProxy.URL)
	t.Setenv("https_proxy", envProxy.URL)
	t.Setenv("NO_PROXY", "")
	t.Setenv("no_proxy", "")

	var upstreamCalls atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamCalls.Add(1)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("direct"))
	}))
	defer upstream.Close()

	kp, err := newKeyProxy(
		[]proxyBinding{{Provider: "openai", Label: "oa"}},
		func(label string) ([]byte, error) { return []byte("real-oa-key"), nil },
		proxyOptions{upstreamOverride: map[string]string{"openai": upstream.URL}},
	)
	if err != nil {
		t.Fatalf("newKeyProxy: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if _, err := kp.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer kp.Close()

	// Use a client without env proxy to call the local keyProxy itself.
	directClient := &http.Client{Transport: &http.Transport{Proxy: nil}}
	req, _ := http.NewRequest(http.MethodGet, kp.BaseURL("openai")+"/v1/models", nil)
	req.Header.Set("Authorization", "Bearer "+kp.FakeKey("openai"))
	resp, err := directClient.Do(req)
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()

	if resp.StatusCode != http.StatusOK || string(body) != "direct" {
		t.Fatalf("status=%d body=%q", resp.StatusCode, body)
	}
	if got := envProxyCalls.Load(); got != 0 {
		t.Fatalf("env proxy called %d times, want 0", got)
	}
	if got := upstreamCalls.Load(); got != 1 {
		t.Fatalf("upstream called %d times, want 1", got)
	}
}

func TestKeyProxyResponseCap(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(strings.Repeat("A", 1025)))
	}))
	defer upstream.Close()

	kp, err := newKeyProxy(
		[]proxyBinding{{Provider: "openai", Label: "oa"}},
		func(label string) ([]byte, error) { return []byte("real-oa-key"), nil },
		proxyOptions{
			MaxResponse:      1024,
			upstreamOverride: map[string]string{"openai": upstream.URL},
		},
	)
	if err != nil {
		t.Fatalf("newKeyProxy: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if _, err := kp.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer kp.Close()

	req, _ := http.NewRequest(http.MethodGet, kp.BaseURL("openai")+"/v1/models", nil)
	req.Header.Set("Authorization", "Bearer "+kp.FakeKey("openai"))
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()

	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("status = %d, want 502 (body=%s)", resp.StatusCode, body)
	}
	if !strings.Contains(string(body), "response_too_large") {
		t.Fatalf("unexpected error body: %s", body)
	}
}

func TestKeyProxyRedactsEchoedKey(t *testing.T) {
	const realSecret = "sk-super-secret-value-for-redaction-test-999"
	b64Std := base64.StdEncoding.EncodeToString([]byte(realSecret))
	b64URL := base64.URLEncoding.EncodeToString([]byte(realSecret))

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		w.Header().Set("X-Debug-Auth", auth)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("raw=" + auth + " std=" + b64Std + " url=" + b64URL))
	}))
	defer upstream.Close()

	kp, err := newKeyProxy(
		[]proxyBinding{{Provider: "openai", Label: "oa"}},
		func(label string) ([]byte, error) { return []byte(realSecret), nil },
		proxyOptions{upstreamOverride: map[string]string{"openai": upstream.URL}},
	)
	if err != nil {
		t.Fatalf("newKeyProxy: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if _, err := kp.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer kp.Close()

	req, _ := http.NewRequest(http.MethodGet, kp.BaseURL("openai")+"/v1/models", nil)
	req.Header.Set("Authorization", "Bearer "+kp.FakeKey("openai"))
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()

	bodyStr := string(body)
	if strings.Contains(bodyStr, realSecret) || strings.Contains(bodyStr, b64Std) || strings.Contains(bodyStr, b64URL) {
		t.Fatalf("response body leaked secret: %s", bodyStr)
	}
	if !strings.Contains(bodyStr, "[REDACTED]") {
		t.Fatalf("expected [REDACTED] in body, got %s", bodyStr)
	}
	if hdr := resp.Header.Get("X-Debug-Auth"); strings.Contains(hdr, realSecret) || !strings.Contains(hdr, "[REDACTED]") {
		t.Fatalf("response header leaked secret: %q", hdr)
	}
}

func TestKeyProxyListensLoopbackOnly(t *testing.T) {
	kp, err := newKeyProxy(
		[]proxyBinding{{Provider: "openai", Label: "oa"}},
		func(label string) ([]byte, error) { return []byte("real-oa-key"), nil },
		proxyOptions{},
	)
	if err != nil {
		t.Fatalf("newKeyProxy: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	addr, err := kp.Start(ctx)
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer kp.Close()

	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatalf("SplitHostPort(%q): %v", addr, err)
	}
	if host != "127.0.0.1" || port == "" || port == "0" {
		t.Fatalf("expected 127.0.0.1:<nonzero>, got %q", addr)
	}
}

func TestKeyProxyRejectsForeignHost(t *testing.T) {
	var upstreamCalls atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamCalls.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()

	kp, err := newKeyProxy(
		[]proxyBinding{{Provider: "openai", Label: "oa"}},
		func(label string) ([]byte, error) { return []byte("real-oa-key"), nil },
		proxyOptions{upstreamOverride: map[string]string{"openai": upstream.URL}},
	)
	if err != nil {
		t.Fatalf("newKeyProxy: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if _, err := kp.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer kp.Close()

	req, _ := http.NewRequest(http.MethodGet, kp.BaseURL("openai")+"/v1/models", nil)
	req.Host = "evil.example"
	req.Header.Set("Authorization", "Bearer "+kp.FakeKey("openai"))

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	resp.Body.Close()

	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", resp.StatusCode)
	}
	if got := upstreamCalls.Load(); got != 0 {
		t.Fatalf("upstream called %d times with foreign Host header, want 0", got)
	}
}

func TestKeyProxyPathTraversal(t *testing.T) {
	var upstreamCalls atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamCalls.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()

	kp, err := newKeyProxy(
		[]proxyBinding{{Provider: "openai", Label: "oa"}},
		func(label string) ([]byte, error) { return []byte("real-oa-key"), nil },
		proxyOptions{upstreamOverride: map[string]string{"openai": upstream.URL}},
	)
	if err != nil {
		t.Fatalf("newKeyProxy: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	addr, err := kp.Start(ctx)
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer kp.Close()

	badRests := []string{
		"../../x",
		"v1/../../etc/passwd",
		"%2e%2e/secret",
		"//evil.example/steal",
		"https://evil.example/steal",
		"http://evil.example/steal",
	}

	// "@host" inside the path is harmless as long as the target host stays the template host.
	if u, err := kp.targetURL("openai", "@evil.example/x"); err == nil && u.Host == "evil.example" {
		t.Fatalf("userinfo-like path changed the target host: %v", u)
	}
	for _, rest := range badRests {
		if u, err := kp.targetURL("openai", rest); err == nil {
			t.Fatalf("targetURL(%q) unexpectedly succeeded: %v", rest, u)
		}
	}

	// Also verify over raw HTTP on the wire without client-side path cleaning.
	rawPaths := []string{
		"/p/openai/../../x",
		"/p/openai/v1/..%2f..%2fx",
		"/p/openai//evil.example/x",
		"/p/openai/https://evil.example/x",
	}
	for _, rp := range rawPaths {
		conn, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatalf("Dial: %v", err)
		}
		rawReq := "GET " + rp + " HTTP/1.1\r\n" +
			"Host: " + addr + "\r\n" +
			"Authorization: Bearer " + kp.FakeKey("openai") + "\r\n" +
			"Connection: close\r\n\r\n"
		if _, err := conn.Write([]byte(rawReq)); err != nil {
			conn.Close()
			t.Fatalf("Write: %v", err)
		}
		rawResp, err := io.ReadAll(conn)
		conn.Close()
		if err != nil {
			t.Fatalf("ReadAll: %v", err)
		}
		statusLine := strings.SplitN(string(rawResp), "\r\n", 2)[0]
		if !strings.Contains(statusLine, " 400 ") && !strings.Contains(statusLine, " 404 ") {
			t.Fatalf("path %q got status line %q, want 4xx", rp, statusLine)
		}
	}

	if got := upstreamCalls.Load(); got != 0 {
		t.Fatalf("upstream called %d times during path traversal tests, want 0", got)
	}
}

func TestKeyProxyOverrideOnlyInTestBuild(t *testing.T) {
	kp, err := newKeyProxy(
		[]proxyBinding{{Provider: "openai", Label: "oa"}},
		func(label string) ([]byte, error) { return []byte("real-oa-key"), nil },
		proxyOptions{
			upstreamOverride: map[string]string{"openai": "http://127.0.0.1:19999"},
		},
	)
	if err != nil {
		t.Fatalf("newKeyProxy: %v", err)
	}

	// When allowTestAPI is true (set by TestMain), override is active.
	uTest, err := kp.targetURL("openai", "v1/models")
	if err != nil {
		t.Fatalf("targetURL (test mode): %v", err)
	}
	if uTest.Host != "127.0.0.1:19999" {
		t.Fatalf("expected override host 127.0.0.1:19999 in test mode, got %q", uTest.Host)
	}

	// Flip allowTestAPI to false to simulate a production build.
	prev := allowTestAPI
	allowTestAPI = false
	t.Cleanup(func() {
		allowTestAPI = prev
	})

	uProd, err := kp.targetURL("openai", "v1/models")
	if err != nil {
		t.Fatalf("targetURL (prod mode): %v", err)
	}
	if uProd.Scheme != "https" || uProd.Host != "api.openai.com" || uProd.Path != "/v1/models" {
		t.Fatalf("expected https://api.openai.com/v1/models when allowTestAPI=false, got %q", uProd.String())
	}
}

func TestKeyProxyRedactsGzipEchoedKey(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Accept-Encoding") != "" && r.Header.Get("Accept-Encoding") != "gzip" {
			t.Errorf("client Accept-Encoding forwarded: %q", r.Header.Get("Accept-Encoding"))
		}
		var buf bytes.Buffer
		zw := gzip.NewWriter(&buf)
		_, _ = zw.Write([]byte("echo " + r.Header.Get("Authorization")))
		_ = zw.Close()
		w.Header().Set("Content-Encoding", "gzip")
		_, _ = w.Write(buf.Bytes())
	}))
	defer up.Close()
	p, err := newKeyProxy([]proxyBinding{{Provider: "openai", Label: "openai:k"}}, func(string) ([]byte, error) { return []byte("REALVALUEGZIP"), nil }, proxyOptions{upstreamOverride: map[string]string{"openai": up.URL}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	req, _ := http.NewRequest("GET", p.BaseURL("openai")+"/v1/models", nil)
	req.Header.Set("Authorization", "Bearer "+p.FakeKey("openai"))
	req.Header.Set("Accept-Encoding", "gzip")
	tr := &http.Transport{DisableCompression: true, Proxy: nil}
	resp, err := (&http.Client{Transport: tr}).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	body := raw
	if resp.Header.Get("Content-Encoding") == "gzip" {
		zr, err := gzip.NewReader(bytes.NewReader(raw))
		if err != nil {
			t.Fatal(err)
		}
		body, _ = io.ReadAll(zr)
	}
	if bytes.Contains(body, []byte("REALVALUEGZIP")) || !bytes.Contains(body, []byte("[REDACTED]")) {
		t.Fatalf("gzip-encoded echo not redacted: %q", body)
	}
}

// Go's environment proxy lookup always bypasses 127.0.0.1, so an httptest upstream cannot show whether
// HTTPS_PROXY would be honoured for a real host; check the transport itself.
func TestKeyProxyTransportHasNoProxy(t *testing.T) {
	tr := newHardenedTransport()
	if tr.Proxy != nil {
		t.Fatal("the hardened transport must not use HTTP(S)_PROXY")
	}
	if tr.TLSClientConfig == nil || tr.TLSClientConfig.MinVersion < tls.VersionTLS12 {
		t.Fatal("the hardened transport must require TLS 1.2 or newer")
	}
}
