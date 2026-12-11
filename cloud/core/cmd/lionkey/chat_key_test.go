package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"math/rand"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestChatKeyStrictBypassesApprover(t *testing.T) {
	const realOpenAI = "sk-openai-chat-strict-987654321"
	const realAnthropic = "sk-ant-chat-strict-123456789"

	var gotOpenAIAuth, gotAnthropicAuth string
	openaiUpstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotOpenAIAuth = r.Header.Get("Authorization")
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, `{"ok":true}`)
	}))
	defer openaiUpstream.Close()

	anthropicUpstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAnthropicAuth = r.Header.Get("X-Api-Key")
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, `{"ok":true}`)
	}))
	defer anthropicUpstream.Close()

	kp, err := newKeyProxy(
		[]proxyBinding{
			{Provider: "openai", Label: "openai-chat", Tier: tierStrict, Chat: true},
			{Provider: "anthropic", Label: "anthropic-chat", Tier: tierStrict, Chat: true},
		},
		func(label string) ([]byte, error) {
			switch label {
			case "openai-chat":
				return []byte(realOpenAI), nil
			case "anthropic-chat":
				return []byte(realAnthropic), nil
			default:
				return nil, errors.New("unknown label")
			}
		},
		proxyOptions{
			Approver: func(ctx context.Context, w proxyWrite, trustable bool) error {
				t.Errorf("approver must not be called for chat request %s %s %s", w.Provider, w.Method, w.Path)
				return errors.New("unexpected approver call")
			},
			upstreamOverride: map[string]string{
				"openai":    openaiUpstream.URL,
				"anthropic": anthropicUpstream.URL,
			},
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

	for _, path := range []string{"/v1/chat/completions", "/v1/responses", "/v1/completions", "/v1/embeddings"} {
		req, err := http.NewRequest(http.MethodPost, kp.BaseURL("openai")+path, strings.NewReader(`{"model":"gpt-5"}`))
		if err != nil {
			t.Fatalf("NewRequest: %v", err)
		}
		req.Header.Set("Authorization", "Bearer "+kp.FakeKey("openai"))
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("Do(%s): %v", path, err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("POST %s status = %d, body = %s", path, resp.StatusCode, body)
		}
	}
	if gotOpenAIAuth != "Bearer "+realOpenAI {
		t.Fatalf("openai upstream auth = %q, want %q", gotOpenAIAuth, "Bearer "+realOpenAI)
	}

	for _, path := range []string{"/v1/messages", "/v1/messages/count_tokens"} {
		req, err := http.NewRequest(http.MethodPost, kp.BaseURL("anthropic")+path, strings.NewReader(`{"model":"claude"}`))
		if err != nil {
			t.Fatalf("NewRequest: %v", err)
		}
		req.Header.Set("X-Api-Key", kp.FakeKey("anthropic"))
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("Do(%s): %v", path, err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("POST %s status = %d, body = %s", path, resp.StatusCode, body)
		}
	}
	if gotAnthropicAuth != realAnthropic {
		t.Fatalf("anthropic upstream auth = %q, want %q", gotAnthropicAuth, realAnthropic)
	}
}

func TestNonChatBindingStillCallsApprover(t *testing.T) {
	const realSecret = "sk-openai-nonchat-123456789"
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, `{"ok":true}`)
	}))
	defer upstream.Close()

	var calls atomic.Int32
	kp, err := newKeyProxy(
		[]proxyBinding{{Provider: "openai", Label: "openai-normal", Tier: tierStrict, Chat: false}},
		func(label string) ([]byte, error) { return []byte(realSecret), nil },
		proxyOptions{
			Approver: func(ctx context.Context, w proxyWrite, trustable bool) error {
				calls.Add(1)
				return nil
			},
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

	req, err := http.NewRequest(http.MethodPost, kp.BaseURL("openai")+"/v1/chat/completions", strings.NewReader(`{}`))
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	req.Header.Set("Authorization", "Bearer "+kp.FakeKey("openai"))
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	if calls.Load() != 1 {
		t.Fatalf("approver calls = %d, want 1", calls.Load())
	}
}

func TestChatBindingNonChatPathsFollowNormalRules(t *testing.T) {
	const realSecret = "sk-openai-rules-123456789"
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, `{"ok":true}`)
	}))
	defer upstream.Close()

	var calls atomic.Int32
	kp, err := newKeyProxy(
		[]proxyBinding{{Provider: "openai", Label: "openai-chat", Tier: tierNormal, Chat: true}},
		func(label string) ([]byte, error) { return []byte(realSecret), nil },
		proxyOptions{
			Approver: func(ctx context.Context, w proxyWrite, trustable bool) error {
				calls.Add(1)
				return nil
			},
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

	doReq := func(method, path string, body string) *http.Response {
		t.Helper()
		var r io.Reader
		if body != "" {
			r = strings.NewReader(body)
		}
		req, err := http.NewRequest(method, kp.BaseURL("openai")+path, r)
		if err != nil {
			t.Fatalf("NewRequest(%s %s): %v", method, path, err)
		}
		req.Header.Set("Authorization", "Bearer "+kp.FakeKey("openai"))
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("Do(%s %s): %v", method, path, err)
		}
		_, _ = io.ReadAll(resp.Body)
		resp.Body.Close()
		return resp
	}

	// POST to non-chat path => approver called.
	if resp := doReq(http.MethodPost, "/v1/files", `{"purpose":"assistants"}`); resp.StatusCode != http.StatusOK {
		t.Fatalf("POST /v1/files status = %d", resp.StatusCode)
	}
	if calls.Load() != 1 {
		t.Fatalf("after POST /v1/files calls = %d, want 1", calls.Load())
	}

	// GET readAuto path => normal read rules (auto-allowed).
	if resp := doReq(http.MethodGet, "/v1/models", ""); resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /v1/models status = %d", resp.StatusCode)
	}
	if calls.Load() != 1 {
		t.Fatalf("after GET /v1/models calls = %d, want 1", calls.Load())
	}

	// GET non-readAuto path => normal read rules (asks approver once under tierNormal, then cached).
	if resp := doReq(http.MethodGet, "/v1/files", ""); resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /v1/files status = %d", resp.StatusCode)
	}
	if calls.Load() != 2 {
		t.Fatalf("after first GET /v1/files calls = %d, want 2", calls.Load())
	}
	if resp := doReq(http.MethodGet, "/v1/files", ""); resp.StatusCode != http.StatusOK {
		t.Fatalf("second GET /v1/files status = %d", resp.StatusCode)
	}
	if calls.Load() != 2 {
		t.Fatalf("after cached GET /v1/files calls = %d, want 2", calls.Load())
	}

	// DELETE => approver called every time (DELETE floor).
	if resp := doReq(http.MethodDelete, "/v1/responses/x", ""); resp.StatusCode != http.StatusOK {
		t.Fatalf("DELETE /v1/responses/x status = %d", resp.StatusCode)
	}
	if calls.Load() != 3 {
		t.Fatalf("after first DELETE calls = %d, want 3", calls.Load())
	}
	if resp := doReq(http.MethodDelete, "/v1/responses/x", ""); resp.StatusCode != http.StatusOK {
		t.Fatalf("second DELETE /v1/responses/x status = %d", resp.StatusCode)
	}
	if calls.Load() != 4 {
		t.Fatalf("after second DELETE calls = %d, want 4", calls.Load())
	}

	// AlwaysAsk path => approver called.
	if resp := doReq(http.MethodPost, "/v1/organization/api_keys", `{"name":"x"}`); resp.StatusCode != http.StatusOK {
		t.Fatalf("POST AlwaysAsk status = %d", resp.StatusCode)
	}
	if calls.Load() != 5 {
		t.Fatalf("after AlwaysAsk calls = %d, want 5", calls.Load())
	}
}

func TestChatRateLimit(t *testing.T) {
	const realSecret = "sk-openai-ratelimit-123456"
	var hits atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, `{"ok":true}`)
	}))
	defer upstream.Close()

	kp, err := newKeyProxy(
		[]proxyBinding{{Provider: "openai", Label: "openai-chat", Tier: tierStrict, Chat: true}},
		func(label string) ([]byte, error) { return []byte(realSecret), nil },
		proxyOptions{
			upstreamOverride: map[string]string{"openai": upstream.URL},
		},
	)
	if err != nil {
		t.Fatalf("newKeyProxy: %v", err)
	}

	var clockMu sync.Mutex
	cur := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	kp.now = func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return cur
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if _, err := kp.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer kp.Close()

	sendChat := func() (int, string) {
		t.Helper()
		req, err := http.NewRequest(http.MethodPost, kp.BaseURL("openai")+"/v1/chat/completions", strings.NewReader(`{}`))
		if err != nil {
			t.Fatalf("NewRequest: %v", err)
		}
		req.Header.Set("Authorization", "Bearer "+kp.FakeKey("openai"))
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("Do: %v", err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		return resp.StatusCode, string(body)
	}

	for i := 0; i < chatRateLimit; i++ {
		code, body := sendChat()
		if code != http.StatusOK {
			t.Fatalf("request %d status = %d, body = %s", i+1, code, body)
		}
	}
	if hits.Load() != chatRateLimit {
		t.Fatalf("upstream hits = %d, want %d", hits.Load(), chatRateLimit)
	}

	code, body := sendChat()
	if code != http.StatusTooManyRequests {
		t.Fatalf("31st request status = %d, want 429 (body=%s)", code, body)
	}
	if !strings.Contains(body, `"chat_rate_limited"`) {
		t.Fatalf("31st request body = %q, want chat_rate_limited", body)
	}
	if hits.Load() != chatRateLimit {
		t.Fatalf("upstream hits after rate limit = %d, want %d", hits.Load(), chatRateLimit)
	}

	clockMu.Lock()
	cur = cur.Add(61 * time.Second)
	clockMu.Unlock()

	code, body = sendChat()
	if code != http.StatusOK {
		t.Fatalf("request after 61s status = %d, body = %s", code, body)
	}
	if hits.Load() != chatRateLimit+1 {
		t.Fatalf("upstream hits after 61s = %d, want %d", hits.Load(), chatRateLimit+1)
	}
}

func TestChatStreamingDoesNotBuffer(t *testing.T) {
	const realSecret = "sk-stream-test-secret-123456"
	ev1 := "data: event-1\n\n: " + strings.Repeat("a", 128) + "\n"
	ev2 := "data: event-2\n\n: " + strings.Repeat("b", 128) + "\n"
	ev3 := "data: event-3\n\n: " + strings.Repeat("c", 128) + "\n"

	allowThird := make(chan struct{})
	var closeOnce sync.Once
	releaseThird := func() {
		closeOnce.Do(func() { close(allowThird) })
	}
	var wroteThird atomic.Bool

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		fl, _ := w.(http.Flusher)

		_, _ = io.WriteString(w, ev1)
		if fl != nil {
			fl.Flush()
		}
		time.Sleep(50 * time.Millisecond)

		_, _ = io.WriteString(w, ev2)
		if fl != nil {
			fl.Flush()
		}
		time.Sleep(50 * time.Millisecond)

		select {
		case <-allowThird:
		case <-r.Context().Done():
			return
		}
		wroteThird.Store(true)
		_, _ = io.WriteString(w, ev3)
		if fl != nil {
			fl.Flush()
		}
	}))
	defer upstream.Close()
	defer releaseThird()

	kp, err := newKeyProxy(
		[]proxyBinding{{Provider: "openai", Label: "openai-chat", Tier: tierStrict, Chat: true}},
		func(label string) ([]byte, error) { return []byte(realSecret), nil },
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

	reqCtx, reqCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer reqCancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, kp.BaseURL("openai")+"/v1/chat/completions", strings.NewReader(`{"stream":true}`))
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	req.Header.Set("Authorization", "Bearer "+kp.FakeKey("openai"))
	req.Header.Set("Content-Type", "application/json")

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}

	var received bytes.Buffer
	tmp := make([]byte, 256)
	for !strings.Contains(received.String(), "data: event-1") {
		n, rerr := resp.Body.Read(tmp)
		if n > 0 {
			received.Write(tmp[:n])
		}
		if rerr != nil {
			t.Fatalf("stream ended before event-1 arrived (err=%v, got=%q)", rerr, received.String())
		}
	}
	if wroteThird.Load() {
		t.Fatalf("upstream already wrote event-3 before client read event-1; response was buffered")
	}

	releaseThird()

	rest, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("ReadAll remainder: %v", err)
	}
	received.Write(rest)

	if !wroteThird.Load() {
		t.Fatalf("upstream never wrote event-3")
	}
	want := ev1 + ev2 + ev3
	if received.String() != want {
		t.Fatalf("full stream mismatch:\ngot:  %q\nwant: %q", received.String(), want)
	}
}

func TestChatStreamingRedaction(t *testing.T) {
	const realSecret = `sk-live/key"secret+1234567890`
	b64 := base64.StdEncoding.EncodeToString([]byte(realSecret))
	jsRaw, err := json.Marshal(realSecret)
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	jsonEsc := string(jsRaw[1 : len(jsRaw)-1])
	jsonSlashEsc := strings.ReplaceAll(jsonEsc, "/", `\/`)

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		fl, _ := w.(http.Flusher)

		writeFlush := func(s string) {
			_, _ = io.WriteString(w, s)
			if fl != nil {
				fl.Flush()
			}
		}

		writeFlush("raw=" + realSecret[:len(realSecret)/2])
		writeFlush(realSecret[len(realSecret)/2:] + "\n")
		writeFlush("b64=" + b64[:len(b64)/2])
		writeFlush(b64[len(b64)/2:] + "\n")
		writeFlush("json=" + jsonEsc[:len(jsonEsc)/2])
		writeFlush(jsonEsc[len(jsonEsc)/2:] + "\n")
		writeFlush("jsonslash=" + jsonSlashEsc[:len(jsonSlashEsc)/2])
		writeFlush(jsonSlashEsc[len(jsonSlashEsc)/2:] + "\n")
	}))
	defer upstream.Close()

	kp, err := newKeyProxy(
		[]proxyBinding{{Provider: "openai", Label: "openai-chat", Tier: tierStrict, Chat: true}},
		func(label string) ([]byte, error) { return []byte(realSecret), nil },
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

	req, err := http.NewRequest(http.MethodPost, kp.BaseURL("openai")+"/v1/chat/completions", strings.NewReader(`{}`))
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	req.Header.Set("Authorization", "Bearer "+kp.FakeKey("openai"))
	req.Header.Set("Content-Type", "application/json")

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	bodyBytes, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}

	body := string(bodyBytes)
	for _, forbidden := range []string{realSecret, b64, jsonEsc, jsonSlashEsc} {
		if strings.Contains(body, forbidden) {
			t.Fatalf("response leaked secret form %q in body %q", forbidden, body)
		}
	}
	if !strings.Contains(body, string(redactedPlaceholder)) {
		t.Fatalf("expected %q in redacted body, got %q", redactedPlaceholder, body)
	}
	if strings.Count(body, string(redactedPlaceholder)) < 4 {
		t.Fatalf("expected at least 4 redactions, got %d in %q", strings.Count(body, string(redactedPlaceholder)), body)
	}
}

func TestStreamRedactorProperty(t *testing.T) {
	const alphabet = `abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_+/=":`
	rng := rand.New(rand.NewSource(42))

	for tc := 0; tc < 500; tc++ {
		keyLen := 12 + rng.Intn(25)
		key := make([]byte, keyLen)
		for i := range key {
			key[i] = alphabet[rng.Intn(len(alphabet))]
		}
		patterns := buildRedactionPatterns(key)

		dataLen := rng.Intn(512)
		data := make([]byte, dataLen)
		for i := range data {
			data[i] = alphabet[rng.Intn(len(alphabet))]
		}

		inserts := 1 + rng.Intn(4)
		for j := 0; j < inserts; j++ {
			pat := patterns[rng.Intn(len(patterns))]
			pos := rng.Intn(len(data) + 1)
			next := make([]byte, 0, len(data)+len(pat))
			next = append(next, data[:pos]...)
			next = append(next, pat...)
			next = append(next, data[pos:]...)
			data = next
		}

		sr := newStreamRedactor(patterns)
		var out []byte
		for off := 0; off < len(data); {
			chunkLen := 1 + rng.Intn(48)
			if off+chunkLen > len(data) {
				chunkLen = len(data) - off
			}
			if emitted := sr.Write(data[off : off+chunkLen]); len(emitted) > 0 {
				out = append(out, emitted...)
			}
			off += chunkLen
		}
		if tail := sr.Flush(); len(tail) > 0 {
			out = append(out, tail...)
		}

		if containsAnyPattern(out, patterns) {
			t.Fatalf("case %d: concatenated output still contains a secret pattern", tc)
		}
		if !bytes.Contains(out, redactedPlaceholder) {
			t.Fatalf("case %d: expected placeholder in output after inserting secret patterns", tc)
		}
	}
}

func FuzzStreamRedactor(f *testing.F) {
	f.Add([]byte("sk-fuzz-secret-key-123456"), []byte("prefix sk-fuzz-secret-key-123456 suffix"), uint64(1))
	f.Add([]byte(`sk-live/key"secret+123456`), []byte(`{"k":"sk-live\/key\"secret+123456"}`), uint64(7))
	f.Add([]byte("ant-api-key-abcdef012345"), []byte(base64.StdEncoding.EncodeToString([]byte("ant-api-key-abcdef012345"))), uint64(13))
	f.Add([]byte("sk-empty-body-key-999999"), []byte(""), uint64(0))
	f.Add([]byte("sk-repeat-secret-key-4242"), []byte("sk-repeat-secret-key-4242sk-repeat-secret-key-4242"), uint64(99))

	f.Fuzz(func(t *testing.T, key, data []byte, seed uint64) {
		if len(key) < 12 {
			return
		}
		patterns := buildRedactionPatterns(key)
		if containsAnyPattern(redactedPlaceholder, patterns) {
			return
		}

		rng := rand.New(rand.NewSource(int64(seed)))
		sr := newStreamRedactor(patterns)
		var out []byte
		for off := 0; off < len(data); {
			chunkLen := 1 + rng.Intn(64)
			if off+chunkLen > len(data) {
				chunkLen = len(data) - off
			}
			if emitted := sr.Write(data[off : off+chunkLen]); len(emitted) > 0 {
				out = append(out, emitted...)
			}
			off += chunkLen
		}
		if tail := sr.Flush(); len(tail) > 0 {
			out = append(out, tail...)
		}

		if containsAnyPattern(out, patterns) {
			t.Fatalf("streamRedactor leaked pattern for key %q", key)
		}
	})
}

func TestChatMaxResponseCap(t *testing.T) {
	origMax := chatMaxResponse
	chatMaxResponse = 1024
	defer func() { chatMaxResponse = origMax }()

	const realSecret = "sk-cap-secret-1234567890"
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		fl, _ := w.(http.Flusher)
		chunk := bytes.Repeat([]byte("x"), 512)
		for i := 0; i < 16; i++ {
			if _, err := w.Write(chunk); err != nil {
				return
			}
			if fl != nil {
				fl.Flush()
			}
		}
	}))
	defer upstream.Close()

	kp, err := newKeyProxy(
		[]proxyBinding{{Provider: "openai", Label: "openai-chat", Tier: tierStrict, Chat: true}},
		func(label string) ([]byte, error) { return []byte(realSecret), nil },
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

	req, err := http.NewRequest(http.MethodPost, kp.BaseURL("openai")+"/v1/chat/completions", strings.NewReader(`{}`))
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	req.Header.Set("Authorization", "Bearer "+kp.FakeKey("openai"))
	req.Header.Set("Content-Type", "application/json")

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	body, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	if len(body) == 0 || int64(len(body)) > chatMaxResponse {
		t.Fatalf("truncated body len = %d, want in (0, %d]", len(body), chatMaxResponse)
	}
}

func TestChatTimeout(t *testing.T) {
	origTimeout := chatTimeout
	chatTimeout = 100 * time.Millisecond
	defer func() { chatTimeout = origTimeout }()

	const realSecret = "sk-timeout-secret-123456"
	stopUpstream := make(chan struct{})
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		fl, _ := w.(http.Flusher)
		_, _ = io.WriteString(w, "data: start "+strings.Repeat("a", 128)+"\n\n")
		if fl != nil {
			fl.Flush()
		}
		select {
		case <-r.Context().Done():
		case <-stopUpstream:
		}
	}))
	defer upstream.Close()
	defer close(stopUpstream)

	kp, err := newKeyProxy(
		[]proxyBinding{{Provider: "openai", Label: "openai-chat", Tier: tierStrict, Chat: true}},
		func(label string) ([]byte, error) { return []byte(realSecret), nil },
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

	req, err := http.NewRequest(http.MethodPost, kp.BaseURL("openai")+"/v1/chat/completions", strings.NewReader(`{}`))
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	req.Header.Set("Authorization", "Bearer "+kp.FakeKey("openai"))
	req.Header.Set("Content-Type", "application/json")

	start := time.Now()
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	_, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	elapsed := time.Since(start)

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	if elapsed >= 2*time.Second {
		t.Fatalf("stream took %v, expected termination near chatTimeout (%v)", elapsed, chatTimeout)
	}
}

func TestAddBindingForcesChatFalseAndParseRunAIArgs(t *testing.T) {
	const realSecret = "sk-mounted-secret-123456"
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, `{"ok":true}`)
	}))
	defer upstream.Close()

	var approverCalls atomic.Int32
	kp, err := newKeyProxy(
		[]proxyBinding{{Provider: "cloudflare", Label: "cf-init", Tier: tierNormal}},
		func(label string) ([]byte, error) { return []byte(realSecret), nil },
		proxyOptions{
			Approver: func(ctx context.Context, w proxyWrite, trustable bool) error {
				approverCalls.Add(1)
				return nil
			},
			upstreamOverride: map[string]string{"openai": upstream.URL},
		},
	)
	if err != nil {
		t.Fatalf("newKeyProxy: %v", err)
	}

	fakeOpenAI, err := kp.AddBinding(proxyBinding{
		Provider: "openai",
		Label:    "openai-mounted",
		Tier:     tierStrict,
		Chat:     true,
	})
	if err != nil {
		t.Fatalf("AddBinding: %v", err)
	}

	kp.bindMu.RLock()
	gotChat := kp.bindings["openai"].chat
	kp.bindMu.RUnlock()
	if gotChat {
		t.Fatalf("AddBinding must force chat=false, got chat=true")
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if _, err := kp.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer kp.Close()

	req, err := http.NewRequest(http.MethodPost, kp.BaseURL("openai")+"/v1/chat/completions", strings.NewReader(`{}`))
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	req.Header.Set("Authorization", "Bearer "+fakeOpenAI)
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	if approverCalls.Load() != 1 {
		t.Fatalf("mounted binding approver calls = %d, want 1", approverCalls.Load())
	}

	// parseRunAIArgs: --chat ok
	_, bindings, cmd, err := parseRunAIArgs([]string{"--chat", "openai=main", "--", "claude"})
	if err != nil {
		t.Fatalf("parseRunAIArgs(--chat openai=main): %v", err)
	}
	if len(bindings) != 1 || bindings[0].Provider != "openai" || bindings[0].Label != "main" || !bindings[0].Chat {
		t.Fatalf("unexpected bindings: %+v", bindings)
	}
	if len(cmd) != 1 || cmd[0] != "claude" {
		t.Fatalf("unexpected cmd: %v", cmd)
	}

	// parseRunAIArgs: --chat= form ok
	_, bindings, _, err = parseRunAIArgs([]string{"--chat=anthropic=claude-main", "--key", "cloudflare=cf1", "--", "claude"})
	if err != nil {
		t.Fatalf("parseRunAIArgs(--chat=anthropic=claude-main): %v", err)
	}
	if len(bindings) != 2 || !bindings[0].Chat || bindings[0].Provider != "anthropic" || bindings[1].Chat || bindings[1].Provider != "cloudflare" {
		t.Fatalf("unexpected bindings: %+v", bindings)
	}

	// parseRunAIArgs: --chat cloudflare=x => usage error
	if _, _, _, err := parseRunAIArgs([]string{"--chat", "cloudflare=x", "--", "claude"}); err == nil || !strings.Contains(err.Error(), "用法錯誤：--chat 只支援 openai 或 anthropic") {
		t.Fatalf("expected unsupported chat provider usage error, got: %v", err)
	}

	// parseRunAIArgs: two --chat => usage error
	if _, _, _, err := parseRunAIArgs([]string{"--chat", "openai=a", "--chat", "anthropic=b", "--", "claude"}); err == nil || !strings.Contains(err.Error(), "用法錯誤") {
		t.Fatalf("expected duplicate --chat usage error, got: %v", err)
	}

	// parseRunAIArgs: --chat openai=a with --key openai=b => usage error (both orders)
	if _, _, _, err := parseRunAIArgs([]string{"--chat", "openai=a", "--key", "openai=b", "--", "claude"}); err == nil || !strings.Contains(err.Error(), "用法錯誤") {
		t.Fatalf("expected duplicate provider usage error (--chat then --key), got: %v", err)
	}
	if _, _, _, err := parseRunAIArgs([]string{"--key", "openai=b", "--chat", "openai=a", "--", "claude"}); err == nil || !strings.Contains(err.Error(), "用法錯誤") {
		t.Fatalf("expected duplicate provider usage error (--key then --chat), got: %v", err)
	}

	// mergeAIChatProjectBindings: --chat overrides same provider from .lionkey.json
	var errBuf bytes.Buffer
	merged := mergeAIChatProjectBindings(
		[]proxyBinding{{Provider: "openai", Label: "chat-key", Chat: true}},
		[]proxyBinding{
			{Provider: "cloudflare", Label: "cf-proj"},
			{Provider: "openai", Label: "openai-proj"},
		},
		&errBuf,
	)
	if len(merged) != 2 || merged[0].Provider != "openai" || merged[0].Label != "chat-key" || !merged[0].Chat || merged[1].Provider != "cloudflare" {
		t.Fatalf("unexpected merged bindings: %+v", merged)
	}
	if !strings.Contains(errBuf.String(), "lionkey：.lionkey.json 的 openai 金鑰被 --chat 取代") {
		t.Fatalf("expected override stderr line, got %q", errBuf.String())
	}
}

func TestChatResponseDropsContentLength(t *testing.T) {
	const realSecret = "sk-cl-secret-1234567890"
	const payload = "hello, world!"
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		w.Header().Set("Content-Length", "13")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, payload)
	}))
	defer upstream.Close()

	kp, err := newKeyProxy(
		[]proxyBinding{{Provider: "openai", Label: "openai-chat", Tier: tierStrict, Chat: true}},
		func(label string) ([]byte, error) { return []byte(realSecret), nil },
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

	req, err := http.NewRequest(http.MethodPost, kp.BaseURL("openai")+"/v1/chat/completions", strings.NewReader(`{}`))
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	req.Header.Set("Authorization", "Bearer "+kp.FakeKey("openai"))
	req.Header.Set("Content-Type", "application/json")

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	body, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	if cl := resp.Header.Get("Content-Length"); cl != "" {
		t.Fatalf("expected no Content-Length header on chat response, got %q", cl)
	}
	if resp.ContentLength != -1 {
		t.Fatalf("expected resp.ContentLength == -1 (chunked), got %d", resp.ContentLength)
	}
	if string(body) != payload {
		t.Fatalf("body = %q, want %q", body, payload)
	}
}

func TestResponseEncodingInspectableAllValues(t *testing.T) {
	cases := []struct {
		vals []string
		want bool
	}{
		{nil, true},
		{[]string{"identity"}, true},
		{[]string{"identity", "gzip"}, false},
		{[]string{"identity, br"}, false},
		{[]string{"GZIP"}, false},
		{[]string{""}, true},
	}
	for _, c := range cases {
		h := http.Header{}
		for _, v := range c.vals {
			h.Add("Content-Encoding", v)
		}
		if got := responseEncodingInspectable(h); got != c.want {
			t.Errorf("%q: got %v, want %v", c.vals, got, c.want)
		}
	}
}
