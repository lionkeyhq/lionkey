package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func postMount(t *testing.T, addr, pass, rawBody string) (*http.Response, []byte) {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, "http://"+addr+mountEndpointPath, strings.NewReader(rawBody))
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	if pass != "" {
		req.Header.Set(mountPassHeader, pass)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	return resp, body
}

func assertMountFailed(t *testing.T, resp *http.Response, body []byte) {
	t.Helper()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("status = %d, want 403; body = %s", resp.StatusCode, body)
	}
	var got map[string]string
	if err := json.Unmarshal(body, &got); err != nil {
		t.Fatalf("unmarshal body %q: %v", body, err)
	}
	if got["error"] != "mount_failed" || got["message"] != "無法加掛" {
		t.Fatalf("got %v, want error=mount_failed message=無法加掛", got)
	}
}

func TestProxyMountAuthMethodHostAndDisabled(t *testing.T) {
	const pass = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	var calls atomic.Int32

	kp, err := newKeyProxy(
		nil,
		func(label string) ([]byte, error) { return []byte("unused"), nil },
		proxyOptions{
			MountPass: pass,
			Mount: func(_ context.Context, provider, label string) (proxyBinding, error) {
				calls.Add(1)
				return proxyBinding{Provider: provider, Label: label, Tier: tierNormal}, nil
			},
		},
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

	// Missing pass => 403 forbidden
	resp, body := postMount(t, addr, "", `{"provider":"openai","label":"oa"}`)
	if resp.StatusCode != http.StatusForbidden || !strings.Contains(string(body), `"forbidden"`) {
		t.Fatalf("missing pass: status=%d body=%s", resp.StatusCode, body)
	}

	// Wrong pass => 403 forbidden
	resp, body = postMount(t, addr, "wrong-pass", `{"provider":"openai","label":"oa"}`)
	if resp.StatusCode != http.StatusForbidden || !strings.Contains(string(body), `"forbidden"`) {
		t.Fatalf("wrong pass: status=%d body=%s", resp.StatusCode, body)
	}

	// GET => 405
	getReq, err := http.NewRequest(http.MethodGet, "http://"+addr+mountEndpointPath, nil)
	if err != nil {
		t.Fatalf("NewRequest GET: %v", err)
	}
	getReq.Header.Set(mountPassHeader, pass)
	getResp, err := http.DefaultClient.Do(getReq)
	if err != nil {
		t.Fatalf("Do GET: %v", err)
	}
	getBody, _ := io.ReadAll(getResp.Body)
	getResp.Body.Close()
	if getResp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("GET status = %d, want 405; body = %s", getResp.StatusCode, getBody)
	}

	// Foreign Host => 403 forbidden_host
	hostReq, err := http.NewRequest(http.MethodPost, "http://"+addr+mountEndpointPath, strings.NewReader(`{"provider":"openai","label":"oa"}`))
	if err != nil {
		t.Fatalf("NewRequest host: %v", err)
	}
	hostReq.Host = "evil.example.com"
	hostReq.Header.Set(mountPassHeader, pass)
	hostResp, err := http.DefaultClient.Do(hostReq)
	if err != nil {
		t.Fatalf("Do host: %v", err)
	}
	hostBody, _ := io.ReadAll(hostResp.Body)
	hostResp.Body.Close()
	if hostResp.StatusCode != http.StatusForbidden || !strings.Contains(string(hostBody), `"forbidden_host"`) {
		t.Fatalf("foreign host: status=%d body=%s", hostResp.StatusCode, hostBody)
	}

	if calls.Load() != 0 {
		t.Fatalf("Mount callback called %d times, want 0", calls.Load())
	}

	// MountPass empty => 404
	var disabledCalls atomic.Int32
	kpDisabled, err := newKeyProxy(
		[]proxyBinding{{Provider: "openai", Label: "oa"}},
		func(label string) ([]byte, error) { return []byte("unused"), nil },
		proxyOptions{
			Mount: func(_ context.Context, provider, label string) (proxyBinding, error) {
				disabledCalls.Add(1)
				return proxyBinding{Provider: provider, Label: label}, nil
			},
		},
	)
	if err != nil {
		t.Fatalf("newKeyProxy disabled: %v", err)
	}
	disabledAddr, err := kpDisabled.Start(ctx)
	if err != nil {
		t.Fatalf("Start disabled: %v", err)
	}
	defer kpDisabled.Close()

	resp, body = postMount(t, disabledAddr, pass, `{"provider":"anthropic","label":"ant"}`)
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("disabled status = %d, want 404; body = %s", resp.StatusCode, body)
	}
	if disabledCalls.Load() != 0 {
		t.Fatalf("disabled Mount callback called %d times, want 0", disabledCalls.Load())
	}
}

func TestProxyMountRateLimit(t *testing.T) {
	const pass = "pass-rate-limit-test"
	var calls atomic.Int32

	cur := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	var clockMu sync.Mutex

	kp, err := newKeyProxy(
		nil,
		func(label string) ([]byte, error) { return []byte("val"), nil },
		proxyOptions{
			MountPass: pass,
			Mount: func(_ context.Context, provider, label string) (proxyBinding, error) {
				calls.Add(1)
				return proxyBinding{}, errors.New("boom")
			},
		},
	)
	if err != nil {
		t.Fatalf("newKeyProxy: %v", err)
	}
	kp.now = func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return cur
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	addr, err := kp.Start(ctx)
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer kp.Close()

	// 5 attempts within 1 minute (all fail in callback or unknown provider, all counted)
	for i := 0; i < 5; i++ {
		resp, body := postMount(t, addr, pass, `{"provider":"openai","label":"oa"}`)
		assertMountFailed(t, resp, body)
	}
	if calls.Load() != 5 {
		t.Fatalf("calls after 5 attempts = %d, want 5", calls.Load())
	}

	// 6th attempt 30s later => 429 and callback NOT called
	clockMu.Lock()
	cur = cur.Add(30 * time.Second)
	clockMu.Unlock()

	resp, body := postMount(t, addr, pass, `{"provider":"openai","label":"oa"}`)
	if resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("6th attempt status = %d, want 429; body = %s", resp.StatusCode, body)
	}
	if calls.Load() != 5 {
		t.Fatalf("calls after 429 = %d, want 5", calls.Load())
	}

	// Advance past 1 minute from the first 5 attempts => allowed again
	clockMu.Lock()
	cur = cur.Add(31 * time.Second)
	clockMu.Unlock()

	resp, body = postMount(t, addr, pass, `{"provider":"openai","label":"oa"}`)
	assertMountFailed(t, resp, body)
	if calls.Load() != 6 {
		t.Fatalf("calls after window reset = %d, want 6", calls.Load())
	}
}

func TestProxyMountFailuresUnknownProviderUnknownFieldsAndCallbackError(t *testing.T) {
	const pass = "pass-failures-test"
	const secretErr = "vault-internal-error-do-not-leak-98765"
	var calls atomic.Int32

	kp, err := newKeyProxy(
		nil,
		func(label string) ([]byte, error) { return []byte("val"), nil },
		proxyOptions{
			MountPass: pass,
			Mount: func(_ context.Context, provider, label string) (proxyBinding, error) {
				calls.Add(1)
				return proxyBinding{}, errors.New(secretErr)
			},
		},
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

	// Unknown provider => 403 mount_failed, Mount not called
	resp, body := postMount(t, addr, pass, `{"provider":"no_such_provider","label":"lbl"}`)
	assertMountFailed(t, resp, body)
	if calls.Load() != 0 {
		t.Fatalf("unknown provider called Mount %d times", calls.Load())
	}

	// Unknown JSON field => 403 mount_failed, Mount not called
	resp, body = postMount(t, addr, pass, `{"provider":"openai","label":"oa","extra":"nope"}`)
	assertMountFailed(t, resp, body)
	if calls.Load() != 0 {
		t.Fatalf("unknown field called Mount %d times", calls.Load())
	}

	// Oversized body (> 4096 bytes) => 403 mount_failed, Mount not called
	bigBody := `{"provider":"openai","label":"` + strings.Repeat("a", 4100) + `"}`
	resp, body = postMount(t, addr, pass, bigBody)
	assertMountFailed(t, resp, body)
	if calls.Load() != 0 {
		t.Fatalf("oversized body called Mount %d times", calls.Load())
	}

	// Callback error => 403 mount_failed, error text NOT leaked
	resp, body = postMount(t, addr, pass, `{"provider":"openai","label":"oa"}`)
	assertMountFailed(t, resp, body)
	if calls.Load() != 1 {
		t.Fatalf("callback error calls = %d, want 1", calls.Load())
	}
	if strings.Contains(string(body), secretErr) {
		t.Fatalf("callback error leaked into body: %s", body)
	}
}

func TestProxyMountIdempotentAndConflict(t *testing.T) {
	const pass = "pass-idempotent-test"
	var calls atomic.Int32

	kp, err := newKeyProxy(
		nil,
		func(label string) ([]byte, error) { return []byte("real-key"), nil },
		proxyOptions{
			MountPass: pass,
			Mount: func(_ context.Context, provider, label string) (proxyBinding, error) {
				calls.Add(1)
				return proxyBinding{Provider: provider, Label: label, Tier: tierStrict}, nil
			},
		},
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

	// First mount succeeds
	resp1, body1 := postMount(t, addr, pass, `{"provider":"openai","label":"oa-prod"}`)
	if resp1.StatusCode != http.StatusOK {
		t.Fatalf("first mount status = %d, body = %s", resp1.StatusCode, body1)
	}
	var res1 mountResponse
	if err := json.Unmarshal(body1, &res1); err != nil {
		t.Fatalf("unmarshal res1: %v", err)
	}
	if !res1.OK || res1.Provider != "openai" || res1.Tier != "strict" || res1.FakeKey == "" {
		t.Fatalf("unexpected res1: %+v", res1)
	}
	if calls.Load() != 1 {
		t.Fatalf("calls = %d, want 1", calls.Load())
	}

	// Same provider + same label => idempotent, same fake key, callback not called again
	resp2, body2 := postMount(t, addr, pass, `{"provider":"openai","label":"oa-prod"}`)
	if resp2.StatusCode != http.StatusOK {
		t.Fatalf("second mount status = %d, body = %s", resp2.StatusCode, body2)
	}
	var res2 mountResponse
	if err := json.Unmarshal(body2, &res2); err != nil {
		t.Fatalf("unmarshal res2: %v", err)
	}
	if res2.FakeKey != res1.FakeKey {
		t.Fatalf("idempotent fake key mismatch: %q != %q", res2.FakeKey, res1.FakeKey)
	}
	if calls.Load() != 1 {
		t.Fatalf("idempotent mount invoked callback: calls = %d", calls.Load())
	}

	// Same provider + different label => mount_failed, callback not called
	resp3, body3 := postMount(t, addr, pass, `{"provider":"openai","label":"oa-other"}`)
	assertMountFailed(t, resp3, body3)
	if calls.Load() != 1 {
		t.Fatalf("conflicting mount invoked callback: calls = %d", calls.Load())
	}
}

func TestProxyMountTenBindingCap(t *testing.T) {
	const pass = "pass-cap-test"
	for i := 0; i < 11; i++ {
		id := fmt.Sprintf("captest%d", i)
		proxyProviders[id] = proxyProvider{
			ID:         id,
			Upstream:   "https://example.invalid",
			AuthHeader: "Authorization",
			AuthPrefix: "Bearer ",
		}
		proxyEnv[id] = func(base, fake string) map[string]string {
			return map[string]string{"CAP_KEY": fake, "CAP_URL": base}
		}
		t.Cleanup(func() {
			delete(proxyProviders, id)
			delete(proxyEnv, id)
		})
	}

	initial := make([]proxyBinding, 0, 9)
	for i := 0; i < 9; i++ {
		initial = append(initial, proxyBinding{
			Provider: fmt.Sprintf("captest%d", i),
			Label:    fmt.Sprintf("lbl%d", i),
			Tier:     tierNormal,
		})
	}

	var calls atomic.Int32
	kp, err := newKeyProxy(
		initial,
		func(label string) ([]byte, error) { return []byte("val-" + label), nil },
		proxyOptions{
			MountPass: pass,
			Mount: func(_ context.Context, provider, label string) (proxyBinding, error) {
				calls.Add(1)
				return proxyBinding{Provider: provider, Label: label, Tier: tierNormal}, nil
			},
		},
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

	// 10th binding succeeds
	resp, body := postMount(t, addr, pass, `{"provider":"captest9","label":"lbl9"}`)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("10th binding status = %d, body = %s", resp.StatusCode, body)
	}
	if calls.Load() != 1 {
		t.Fatalf("calls = %d, want 1", calls.Load())
	}

	// 11th binding via HTTP => mount_failed, callback not called
	resp, body = postMount(t, addr, pass, `{"provider":"captest10","label":"lbl10"}`)
	assertMountFailed(t, resp, body)
	if calls.Load() != 1 {
		t.Fatalf("11th binding called Mount: calls = %d", calls.Load())
	}

	// Direct AddBinding at cap also fails
	if _, err := kp.AddBinding(proxyBinding{Provider: "captest10", Label: "lbl10"}); err == nil {
		t.Fatalf("expected AddBinding to fail at 10-binding cap")
	}
}

func TestProxyMountSwapsFakeForRealEndToEnd(t *testing.T) {
	const pass = "pass-e2e-test"
	const realKey = "sk-real-mounted-secret-0123456789"
	var gotAuth string

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"data":[{"id":"gpt-5"}]}`))
	}))
	defer upstream.Close()

	var storeMu sync.RWMutex
	store := make(map[string][]byte)

	kp, err := newKeyProxy(
		nil,
		func(label string) ([]byte, error) {
			storeMu.RLock()
			v, ok := store[label]
			storeMu.RUnlock()
			if !ok {
				return nil, errors.New("missing")
			}
			cp := make([]byte, len(v))
			copy(cp, v)
			return cp, nil
		},
		proxyOptions{
			MountPass:        pass,
			upstreamOverride: map[string]string{"openai": upstream.URL},
			Mount: func(_ context.Context, provider, label string) (proxyBinding, error) {
				storeMu.Lock()
				store[label] = []byte(realKey)
				storeMu.Unlock()
				return proxyBinding{Provider: provider, Label: label, Tier: tierNormal}, nil
			},
		},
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

	resp, body := postMount(t, addr, pass, `{"provider":"openai","label":"oa-live"}`)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("mount status = %d, body = %s", resp.StatusCode, body)
	}
	if strings.Contains(string(body), realKey) {
		t.Fatalf("mount response leaked real key: %s", body)
	}

	var res mountResponse
	if err := json.Unmarshal(body, &res); err != nil {
		t.Fatalf("unmarshal mount response: %v", err)
	}
	if !res.OK || res.Provider != "openai" || res.Tier != "normal" {
		t.Fatalf("unexpected mount response: %+v", res)
	}
	if res.BaseURL != kp.BaseURL("openai") {
		t.Fatalf("base_url = %q, want %q", res.BaseURL, kp.BaseURL("openai"))
	}
	if !strings.HasPrefix(res.FakeKey, "lkfake_") {
		t.Fatalf("unexpected fake_key: %q", res.FakeKey)
	}
	if res.Env["OPENAI_API_KEY"] != res.FakeKey || res.Env["OPENAI_BASE_URL"] != res.BaseURL+"/v1" {
		t.Fatalf("unexpected env: %+v", res.Env)
	}

	req, err := http.NewRequest(http.MethodGet, res.BaseURL+"/v1/models", nil)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	req.Header.Set("Authorization", "Bearer "+res.FakeKey)
	proxyResp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	defer proxyResp.Body.Close()
	proxyBody, _ := io.ReadAll(proxyResp.Body)
	if proxyResp.StatusCode != http.StatusOK {
		t.Fatalf("proxy status = %d, body = %s", proxyResp.StatusCode, proxyBody)
	}
	if gotAuth != "Bearer "+realKey {
		t.Fatalf("upstream got Authorization %q, want %q", gotAuth, "Bearer "+realKey)
	}
	if bytes.Contains(proxyBody, []byte(realKey)) {
		t.Fatalf("proxy response body leaked real key: %s", proxyBody)
	}
}

func TestProxyMountConcurrentAddBindingAndRequests(t *testing.T) {
	const pass = "pass-race-test"
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer upstream.Close()

	var storeMu sync.RWMutex
	store := map[string][]byte{
		"oa-init":   []byte("real-oa"),
		"supa-race": []byte("real-supa"),
	}

	kp, err := newKeyProxy(
		[]proxyBinding{{Provider: "openai", Label: "oa-init", Tier: tierNormal}},
		func(label string) ([]byte, error) {
			storeMu.RLock()
			v, ok := store[label]
			storeMu.RUnlock()
			if !ok {
				return nil, errors.New("missing")
			}
			cp := make([]byte, len(v))
			copy(cp, v)
			return cp, nil
		},
		proxyOptions{
			MountPass: pass,
			upstreamOverride: map[string]string{
				"openai":     upstream.URL,
				"anthropic":  upstream.URL,
				"cloudflare": upstream.URL,
				"supabase":   upstream.URL,
			},
			Mount: func(_ context.Context, provider, label string) (proxyBinding, error) {
				storeMu.Lock()
				store[label] = []byte("real-" + provider)
				storeMu.Unlock()
				return proxyBinding{Provider: provider, Label: label, Tier: tierNormal}, nil
			},
		},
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

	errCh := make(chan error, 64)
	var wg sync.WaitGroup

	// Concurrent proxy requests + FakeKey lookups
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 10; j++ {
				fk := kp.FakeKey("openai")
				req, err := http.NewRequest(http.MethodGet, kp.BaseURL("openai")+"/v1/models", nil)
				if err != nil {
					errCh <- err
					return
				}
				req.Header.Set("Authorization", "Bearer "+fk)
				resp, err := http.DefaultClient.Do(req)
				if err != nil {
					errCh <- err
					return
				}
				_, _ = io.Copy(io.Discard, resp.Body)
				resp.Body.Close()
				if resp.StatusCode != http.StatusOK {
					errCh <- fmt.Errorf("openai GET status = %d", resp.StatusCode)
					return
				}
			}
		}()
	}

	// Concurrent HTTP mounts
	for _, spec := range []struct{ provider, label string }{
		{"anthropic", "ant-race"},
		{"cloudflare", "cf-race"},
	} {
		wg.Add(1)
		go func(provider, label string) {
			defer wg.Done()
			req, err := http.NewRequest(http.MethodPost, "http://"+addr+mountEndpointPath,
				strings.NewReader(fmt.Sprintf(`{"provider":%q,"label":%q}`, provider, label)))
			if err != nil {
				errCh <- err
				return
			}
			req.Header.Set(mountPassHeader, pass)
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				errCh <- err
				return
			}
			body, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				errCh <- fmt.Errorf("mount %s status=%d body=%s", provider, resp.StatusCode, body)
			}
		}(spec.provider, spec.label)
	}

	// Concurrent direct AddBinding
	wg.Add(1)
	go func() {
		defer wg.Done()
		if _, err := kp.AddBinding(proxyBinding{Provider: "supabase", Label: "supa-race", Tier: tierNormal}); err != nil {
			errCh <- err
		}
	}()

	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Errorf("concurrent error: %v", err)
	}
	for _, p := range []string{"openai", "anthropic", "cloudflare", "supabase"} {
		if kp.FakeKey(p) == "" {
			t.Errorf("expected binding for %q after concurrent mounts", p)
		}
	}
}

// Two concurrent mounts of the same key must ask the phone (the Mount callback) only once.
func TestProxyMountConcurrentSameKeyCallsMountOnce(t *testing.T) {
	const pass = "pass-serial-test"
	var calls atomic.Int32
	release := make(chan struct{})
	entered := make(chan struct{}, 2)

	kp, err := newKeyProxy(
		nil,
		func(label string) ([]byte, error) { return []byte("real-key"), nil },
		proxyOptions{
			MountPass: pass,
			Mount: func(_ context.Context, provider, label string) (proxyBinding, error) {
				calls.Add(1)
				entered <- struct{}{}
				<-release // simulate the phone taking a while
				return proxyBinding{Provider: provider, Label: label, Tier: tierNormal}, nil
			},
		},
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

	type result struct {
		status int
		key    string
	}
	results := make(chan result, 2)
	for i := 0; i < 2; i++ {
		go func() {
			resp, body := postMount(t, addr, pass, `{"provider":"openai","label":"oa-prod"}`)
			var r mountResponse
			_ = json.Unmarshal(body, &r)
			results <- result{resp.StatusCode, r.FakeKey}
		}()
	}
	<-entered
	// Give the second request time to reach the endpoint while the first is still "on the phone".
	select {
	case <-entered:
		close(release)
		t.Fatal("second concurrent mount reached the Mount callback while the first was still running")
	case <-time.After(300 * time.Millisecond):
	}
	close(release)
	r1, r2 := <-results, <-results
	if r1.status != http.StatusOK || r2.status != http.StatusOK || r1.key == "" || r1.key != r2.key {
		t.Fatalf("results = %+v %+v, want both 200 with the same fake key", r1, r2)
	}
	if calls.Load() != 1 {
		t.Fatalf("Mount called %d times, want 1", calls.Load())
	}
}
