package main

import (
	"context"
	"encoding/hex"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

// neonProxy starts a proxy for openai in front of upstream and returns a GET helper.
func neonProxy(t *testing.T, real string, upstream http.HandlerFunc) func(hdr map[string]string) (*http.Response, string) {
	t.Helper()
	up := httptest.NewServer(upstream)
	t.Cleanup(up.Close)
	p, err := newKeyProxy([]proxyBinding{{Provider: "openai", Label: "openai:k"}}, func(string) ([]byte, error) { return []byte(real), nil }, proxyOptions{upstreamOverride: map[string]string{"openai": up.URL}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = p.Close() })
	return func(hdr map[string]string) (*http.Response, string) {
		req, _ := http.NewRequest("GET", p.BaseURL("openai")+"/v1/models", nil)
		req.Header.Set("Authorization", "Bearer "+p.FakeKey("openai"))
		for k, v := range hdr {
			req.Header.Set(k, v)
		}
		resp, err := (&http.Client{Transport: &http.Transport{Proxy: nil, DisableCompression: true}}).Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp, string(b)
	}
}

func TestKeyProxyStripsRangeAndMethodOverride(t *testing.T) {
	var seen http.Header
	get := neonProxy(t, "REALRANGE1", func(w http.ResponseWriter, r *http.Request) {
		seen = r.Header.Clone()
		_, _ = io.WriteString(w, "ok")
	})
	get(map[string]string{"Range": "bytes=0-3", "If-Range": "x", "X-HTTP-Method-Override": "DELETE", "X-HTTP-Method": "DELETE", "X-Method-Override": "DELETE"})
	for _, h := range []string{"Range", "If-Range", "X-Http-Method-Override", "X-Http-Method", "X-Method-Override"} {
		if seen.Get(h) != "" {
			t.Errorf("%s forwarded upstream: %q", h, seen.Get(h))
		}
	}
}

func TestKeyProxyRefusesUninspectableBodies(t *testing.T) {
	get := neonProxy(t, "REALBROTLI", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Encoding", "br")
		_, _ = io.WriteString(w, "compressed REALBROTLI")
	})
	if resp, body := get(nil); resp.StatusCode != http.StatusBadGateway || strings.Contains(body, "REALBROTLI") {
		t.Fatalf("br body passed through: %d %q", resp.StatusCode, body)
	}
	get206 := neonProxy(t, "REALPARTIAL", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusPartialContent)
		_, _ = io.WriteString(w, "REALP")
	})
	if resp, _ := get206(nil); resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("206 passed through: %d", resp.StatusCode)
	}
}

func TestKeyProxyRedactsHexPercentAndJSONEscapes(t *testing.T) {
	real := "sk-a/b+c=d"
	get := neonProxy(t, real, func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, hex.EncodeToString([]byte(real))+" "+strings.ToUpper(hex.EncodeToString([]byte(real)))+" "+url.QueryEscape(real)+` "sk-a\/b+c=d"`)
	})
	_, body := get(nil)
	for _, leak := range []string{hex.EncodeToString([]byte(real)), strings.ToUpper(hex.EncodeToString([]byte(real))), url.QueryEscape(real), `sk-a\/b+c=d`} {
		if strings.Contains(body, leak) {
			t.Errorf("encoded key leaked (%q) in %q", leak, body)
		}
	}
}
