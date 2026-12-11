package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode"
)

func FuzzKeyProxyTargetURL(f *testing.F) {
	seeds := []string{
		"v1/models",
		"../x",
		"%2e%2e/x",
		"//evil.example/x",
		"https://evil.example",
		"a%2Fb",
		"@evil.example/x",
		"client/v4/zones?x=1",
		"",
		".",
		"..",
	}
	for _, s := range seeds {
		f.Add(s)
	}

	p, err := newKeyProxy(
		[]proxyBinding{{Provider: "openai", Label: "openai"}},
		func(string) ([]byte, error) { return []byte("dummy"), nil },
		proxyOptions{},
	)
	if err != nil {
		f.Fatalf("newKeyProxy: %v", err)
	}

	f.Fuzz(func(t *testing.T, rest string) {
		u, err := p.targetURL("openai", rest)
		if err != nil {
			return
		}
		if u == nil {
			t.Fatalf("targetURL(%q) returned nil URL with nil error", rest)
		}
		if u.Scheme != "https" {
			t.Fatalf("unexpected scheme %q for rest %q", u.Scheme, rest)
		}
		if u.Host != "api.openai.com" {
			t.Fatalf("unexpected host %q for rest %q", u.Host, rest)
		}
		if u.User != nil {
			t.Fatalf("unexpected userinfo %v for rest %q", u.User, rest)
		}
		assertNoDotSegments(t, u.Path, rest)
		assertNoDotSegments(t, u.EscapedPath(), rest)
	})
}

func assertNoDotSegments(t *testing.T, p, rest string) {
	t.Helper()
	for _, seg := range strings.Split(p, "/") {
		if seg == "." || seg == ".." {
			t.Fatalf("dot segment %q in path %q for rest %q", seg, p, rest)
		}
		if dec, err := url.PathUnescape(seg); err == nil {
			if dec == "." || dec == ".." {
				t.Fatalf("escaped dot segment %q (%q) in path %q for rest %q", seg, dec, p, rest)
			}
		}
	}
}

func FuzzKeyProxyRedaction(f *testing.F) {
	f.Add("sk-test-abcdef123456", []byte(`{"token":"`))
	f.Add("REALKEY12345", []byte("prefix "))
	f.Add("a/b+c=d?e&f", []byte("body:"))
	f.Add("ghp_1234567890abcdef", []byte(nil))
	f.Add("short", []byte("ignored"))
	f.Add("1234567890", []byte("no letters"))

	f.Fuzz(func(t *testing.T, key string, body []byte) {
		if len(key) < 8 || !containsLetter(key) {
			return
		}
		keyBytes := []byte(key)
		// Skip keys that overlap with or contain the "[REDACTED]" placeholder itself.
		if bytes.Contains(redactedPlaceholder, keyBytes) || bytes.Contains(keyBytes, redactedPlaceholder) {
			return
		}

		patterns := buildRedactionPatterns(keyBytes)
		defer zeroPatterns(patterns)

		rawInput := make([]byte, 0, len(body)*2+len(keyBytes))
		rawInput = append(rawInput, body...)
		rawInput = append(rawInput, keyBytes...)
		rawInput = append(rawInput, body...)
		out := redactBytes(rawInput, patterns)
		if bytes.Contains(out, keyBytes) {
			t.Fatalf("raw key %q leaked in redacted output", key)
		}

		b64 := base64.StdEncoding.EncodeToString(keyBytes)
		b64Input := make([]byte, 0, len(body)*2+len(b64))
		b64Input = append(b64Input, body...)
		b64Input = append(b64Input, b64...)
		b64Input = append(b64Input, body...)
		b64Out := redactBytes(b64Input, patterns)
		if bytes.Contains(b64Out, []byte(b64)) {
			t.Fatalf("base64-encoded key leaked in redacted output for key %q", key)
		}

		hx := hex.EncodeToString(keyBytes)
		hexInput := make([]byte, 0, len(body)*2+len(hx))
		hexInput = append(hexInput, body...)
		hexInput = append(hexInput, hx...)
		hexInput = append(hexInput, body...)
		hexOut := redactBytes(hexInput, patterns)
		if bytes.Contains(hexOut, []byte(hx)) {
			t.Fatalf("hex-encoded key leaked in redacted output for key %q", key)
		}
	})
}

func containsLetter(s string) bool {
	for _, r := range s {
		if unicode.IsLetter(r) {
			return true
		}
	}
	return false
}

const fuzzRealKey = "REALFUZZVALUE123456"

var fuzzServeFixture struct {
	once     sync.Once
	upstream *httptest.Server
	proxy    *keyProxy
	baseURL  string
	fakeKey  string
	client   *http.Client
	err      error
}

func initFuzzServeFixture() {
	fuzzServeFixture.once.Do(func() {
		upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			auth := r.Header.Get("Authorization")
			w.Header().Set("Content-Type", "text/plain")
			w.Header().Set("X-Echo-Auth", auth)
			_, _ = io.WriteString(w, r.URL.RequestURI()+"\n"+auth)
		}))

		p, err := newKeyProxy(
			[]proxyBinding{{Provider: "openai", Label: "fuzz-openai"}},
			func(string) ([]byte, error) {
				return []byte(fuzzRealKey), nil
			},
			proxyOptions{
				Approver:         func(context.Context, proxyWrite, bool) error { return nil },
				upstreamOverride: map[string]string{"openai": upstream.URL},
			},
		)
		if err != nil {
			upstream.Close()
			fuzzServeFixture.err = err
			return
		}

		if _, err := p.Start(context.Background()); err != nil {
			upstream.Close()
			fuzzServeFixture.err = err
			return
		}

		fuzzServeFixture.upstream = upstream
		fuzzServeFixture.proxy = p
		fuzzServeFixture.baseURL = p.BaseURL("openai")
		fuzzServeFixture.fakeKey = p.FakeKey("openai")
		fuzzServeFixture.client = &http.Client{
			Timeout:       5 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		}
	})
}

func FuzzKeyProxyServeNoLeak(f *testing.F) {
	f.Add("GET", "v1/models", "X-Test", "value")
	f.Add("POST", "v1/responses", "Accept-Encoding", "gzip")
	f.Add("GET", "v1/models", "Range", "bytes=0-5")
	f.Add("GET", "../x", "X-Test", "1")
	f.Add("GET", "//evil.example/x", "X-Test", "1")
	f.Add("TRACE", "v1/models", "X-Test", "1")
	f.Add("GET", "v1/models", "Authorization", "Bearer override")

	initFuzzServeFixture()
	if fuzzServeFixture.err != nil {
		f.Fatalf("init fuzz serve fixture: %v", fuzzServeFixture.err)
	}

	f.Fuzz(func(t *testing.T, method, path, hdrName, hdrValue string) {
		if !isValidHeaderName(hdrName) || !isValidHeaderValue(hdrValue) {
			return
		}
		if strings.EqualFold(hdrName, "Content-Length") || strings.EqualFold(hdrName, "Transfer-Encoding") {
			return
		}

		reqURL := fuzzServeFixture.baseURL
		if !strings.HasPrefix(path, "/") && !strings.HasPrefix(path, "?") && !strings.HasPrefix(path, "#") {
			reqURL += "/"
		}
		reqURL += path

		req, err := http.NewRequest(method, reqURL, nil)
		if err != nil {
			return
		}
		req.Header.Set("Authorization", "Bearer "+fuzzServeFixture.fakeKey)
		req.Header.Set(hdrName, hdrValue)

		resp, err := fuzzServeFixture.client.Do(req)
		if err != nil {
			t.Fatalf("proxy request failed (%s %q): %v", method, path, err)
		}
		body, readErr := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if readErr != nil {
			t.Fatalf("reading response body: %v", readErr)
		}

		if bytes.Contains(body, []byte(fuzzRealKey)) {
			t.Fatalf("response body leaked real key: %q", body)
		}
		for k, vv := range resp.Header {
			if strings.Contains(k, fuzzRealKey) {
				t.Fatalf("response header name leaked real key: %q", k)
			}
			for _, v := range vv {
				if strings.Contains(v, fuzzRealKey) {
					t.Fatalf("response header %q leaked real key: %q", k, v)
				}
			}
		}
	})
}

func isValidHeaderName(s string) bool {
	if len(s) == 0 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if !isHTTPTokenByte(s[i]) {
			return false
		}
	}
	return true
}

func isHTTPTokenByte(c byte) bool {
	if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') {
		return true
	}
	switch c {
	case '!', '#', '$', '%', '&', '\'', '*', '+', '-', '.', '^', '_', '`', '|', '~':
		return true
	default:
		return false
	}
}

func isValidHeaderValue(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < ' ' && c != '\t') || c == 0x7f {
			return false
		}
	}
	return true
}
