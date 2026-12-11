package main

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestDecideProxy(t *testing.T) {
	readSession := func(provider, action string) bool {
		return provider == "openai" && action == "read"
	}
	writeSession := func(provider, action string) bool {
		return provider == "openai" && action == "write"
	}
	bothSession := func(provider, action string) bool {
		return provider == "openai" && (action == "read" || action == "write")
	}
	otherProviderSession := func(provider, action string) bool {
		return provider == "anthropic"
	}

	tests := []struct {
		name      string
		tier      keyTier
		covers    sessionCovers
		provider  string
		method    string
		alwaysAsk bool
		readAuto  bool
		bodyFits  bool
		want      decision
	}{
		// Rule 1: alwaysAsk, DELETE, PUT always return decideAskEach across all tiers and sessions.
		{
			name:      "alwaysAsk beats normal readAuto and session",
			tier:      tierNormal,
			covers:    bothSession,
			provider:  "openai",
			method:    http.MethodGet,
			alwaysAsk: true,
			readAuto:  true,
			bodyFits:  true,
			want:      decideAskEach,
		},
		{
			name:      "alwaysAsk beats low tier read",
			tier:      tierLow,
			covers:    bothSession,
			provider:  "openai",
			method:    http.MethodGet,
			alwaysAsk: true,
			readAuto:  true,
			bodyFits:  true,
			want:      decideAskEach,
		},
		{
			name:      "alwaysAsk beats low tier write",
			tier:      tierLow,
			covers:    bothSession,
			provider:  "openai",
			method:    http.MethodPost,
			alwaysAsk: true,
			bodyFits:  true,
			want:      decideAskEach,
		},
		{
			name:      "alwaysAsk in strict tier",
			tier:      tierStrict,
			covers:    bothSession,
			provider:  "openai",
			method:    http.MethodGet,
			alwaysAsk: true,
			readAuto:  true,
			bodyFits:  true,
			want:      decideAskEach,
		},
		{
			name:     "DELETE beats normal tier and session",
			tier:     tierNormal,
			covers:   bothSession,
			provider: "openai",
			method:   http.MethodDelete,
			bodyFits: true,
			want:     decideAskEach,
		},
		{
			name:     "DELETE beats low tier and session",
			tier:     tierLow,
			covers:   bothSession,
			provider: "openai",
			method:   http.MethodDelete,
			bodyFits: true,
			want:     decideAskEach,
		},
		{
			name:     "PUT beats normal tier and session",
			tier:     tierNormal,
			covers:   bothSession,
			provider: "openai",
			method:   http.MethodPut,
			bodyFits: true,
			want:     decideAskEach,
		},
		{
			name:     "PUT beats low tier and session",
			tier:     tierLow,
			covers:   bothSession,
			provider: "openai",
			method:   http.MethodPut,
			bodyFits: true,
			want:     decideAskEach,
		},

		// Rule 2: strict tier returns decideAskEach for everything; sessions and readAuto never apply.
		{
			name:     "strict beats readAuto and session on GET",
			tier:     tierStrict,
			covers:   bothSession,
			provider: "openai",
			method:   http.MethodGet,
			readAuto: true,
			bodyFits: true,
			want:     decideAskEach,
		},
		{
			name:     "strict beats readAuto and session on HEAD",
			tier:     tierStrict,
			covers:   bothSession,
			provider: "openai",
			method:   http.MethodHead,
			readAuto: true,
			bodyFits: true,
			want:     decideAskEach,
		},
		{
			name:     "strict non-readAuto GET without session",
			tier:     tierStrict,
			provider: "openai",
			method:   http.MethodGet,
			bodyFits: true,
			want:     decideAskEach,
		},
		{
			name:     "strict beats session on POST",
			tier:     tierStrict,
			covers:   bothSession,
			provider: "openai",
			method:   http.MethodPost,
			bodyFits: true,
			want:     decideAskEach,
		},
		{
			name:     "strict beats session on PATCH",
			tier:     tierStrict,
			covers:   bothSession,
			provider: "openai",
			method:   http.MethodPatch,
			bodyFits: true,
			want:     decideAskEach,
		},

		// Rule 3: low tier is auto for GET/HEAD and small-body POST/PATCH; big-body POST/PATCH is askEach.
		{
			name:     "low GET without readAuto or session",
			tier:     tierLow,
			provider: "openai",
			method:   http.MethodGet,
			bodyFits: true,
			want:     decideAuto,
		},
		{
			name:     "low HEAD without readAuto or session",
			tier:     tierLow,
			provider: "openai",
			method:   http.MethodHead,
			bodyFits: true,
			want:     decideAuto,
		},
		{
			name:     "low POST fitting body without session",
			tier:     tierLow,
			provider: "openai",
			method:   http.MethodPost,
			bodyFits: true,
			want:     decideAuto,
		},
		{
			name:     "low PATCH fitting body without session",
			tier:     tierLow,
			provider: "openai",
			method:   http.MethodPatch,
			bodyFits: true,
			want:     decideAuto,
		},
		{
			name:     "low POST big body is askEach even with session",
			tier:     tierLow,
			covers:   bothSession,
			provider: "openai",
			method:   http.MethodPost,
			bodyFits: false,
			want:     decideAskEach,
		},
		{
			name:     "low PATCH big body is askEach",
			tier:     tierLow,
			provider: "openai",
			method:   http.MethodPatch,
			bodyFits: false,
			want:     decideAskEach,
		},

		// Rule 4: normal tier.
		{
			name:     "normal GET with readAuto and no session",
			tier:     tierNormal,
			provider: "openai",
			method:   http.MethodGet,
			readAuto: true,
			bodyFits: true,
			want:     decideAuto,
		},
		{
			name:     "normal HEAD with readAuto and no session",
			tier:     tierNormal,
			provider: "openai",
			method:   http.MethodHead,
			readAuto: true,
			bodyFits: true,
			want:     decideAuto,
		},
		{
			name:     "normal GET with read session",
			tier:     tierNormal,
			covers:   readSession,
			provider: "openai",
			method:   http.MethodGet,
			bodyFits: true,
			want:     decideAuto,
		},
		{
			name:     "normal HEAD with read session",
			tier:     tierNormal,
			covers:   readSession,
			provider: "openai",
			method:   http.MethodHead,
			bodyFits: true,
			want:     decideAuto,
		},
		{
			name:     "normal GET with write-only session falls back to trust15",
			tier:     tierNormal,
			covers:   writeSession,
			provider: "openai",
			method:   http.MethodGet,
			bodyFits: true,
			want:     decideTrust15,
		},
		{
			name:     "normal GET with other-provider session falls back to trust15",
			tier:     tierNormal,
			covers:   otherProviderSession,
			provider: "openai",
			method:   http.MethodGet,
			bodyFits: true,
			want:     decideTrust15,
		},
		{
			name:     "normal GET without readAuto or session is trust15",
			tier:     tierNormal,
			provider: "openai",
			method:   http.MethodGet,
			bodyFits: true,
			want:     decideTrust15,
		},
		{
			name:     "normal HEAD without readAuto or session is trust15",
			tier:     tierNormal,
			provider: "openai",
			method:   http.MethodHead,
			bodyFits: true,
			want:     decideTrust15,
		},
		{
			name:     "normal POST with write session and fitting body is auto",
			tier:     tierNormal,
			covers:   writeSession,
			provider: "openai",
			method:   http.MethodPost,
			bodyFits: true,
			want:     decideAuto,
		},
		{
			name:     "normal PATCH with write session and fitting body is auto",
			tier:     tierNormal,
			covers:   writeSession,
			provider: "openai",
			method:   http.MethodPatch,
			bodyFits: true,
			want:     decideAuto,
		},
		{
			name:     "normal POST with read-only session falls back to trust15",
			tier:     tierNormal,
			covers:   readSession,
			provider: "openai",
			method:   http.MethodPost,
			bodyFits: true,
			want:     decideTrust15,
		},
		{
			name:     "normal POST with session and big body is askEach not trust15",
			tier:     tierNormal,
			covers:   bothSession,
			provider: "openai",
			method:   http.MethodPost,
			bodyFits: false,
			want:     decideAskEach,
		},
		{
			name:     "normal PATCH with session and big body is askEach not trust15",
			tier:     tierNormal,
			covers:   bothSession,
			provider: "openai",
			method:   http.MethodPatch,
			bodyFits: false,
			want:     decideAskEach,
		},
		{
			name:     "normal POST without session and fitting body is trust15",
			tier:     tierNormal,
			provider: "openai",
			method:   http.MethodPost,
			bodyFits: true,
			want:     decideTrust15,
		},
		{
			name:     "normal PATCH without session and fitting body is trust15",
			tier:     tierNormal,
			provider: "openai",
			method:   http.MethodPatch,
			bodyFits: true,
			want:     decideTrust15,
		},
		{
			name:     "normal POST without session and big body is askEach",
			tier:     tierNormal,
			provider: "openai",
			method:   http.MethodPost,
			bodyFits: false,
			want:     decideAskEach,
		},
		{
			name:     "normal PATCH without session and big body is askEach",
			tier:     tierNormal,
			provider: "openai",
			method:   http.MethodPatch,
			bodyFits: false,
			want:     decideAskEach,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := decideProxy(tc.tier, tc.covers, tc.provider, tc.method, tc.alwaysAsk, tc.readAuto, tc.bodyFits)
			if got != tc.want {
				t.Fatalf("decideProxy(%v, covers!=nil:%v, %q, %q, alwaysAsk=%v, readAuto=%v, bodyFits=%v) = %v, want %v",
					tc.tier, tc.covers != nil, tc.provider, tc.method, tc.alwaysAsk, tc.readAuto, tc.bodyFits, got, tc.want)
			}
		})
	}
}

type decisionRoundTripFunc func(*http.Request) (*http.Response, error)

func (f decisionRoundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func startDecisionTestProxy(t *testing.T, tier keyTier, opts proxyOptions) (*keyProxy, string) {
	t.Helper()
	p, err := newKeyProxy(
		[]proxyBinding{{Provider: "openai", Label: "test-openai", Tier: tier}},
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

func doDecisionTestRequest(t *testing.T, method, targetURL, fakeKey string, body []byte) (int, string) {
	t.Helper()
	var r io.Reader
	if body != nil {
		r = bytes.NewReader(body)
	}
	req, err := http.NewRequest(method, targetURL, r)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	req.Header.Set("Authorization", "Bearer "+fakeKey)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("client.Do: %v", err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	return resp.StatusCode, string(raw)
}

func TestProxyLowTierPostForwardsWithoutApprover(t *testing.T) {
	var approverCalls atomic.Int32
	var upstreamCalls atomic.Int32
	p, baseURL := startDecisionTestProxy(t, tierLow, proxyOptions{
		Approver: func(ctx context.Context, pw proxyWrite, trustable bool) error {
			approverCalls.Add(1)
			return nil
		},
		Transport: decisionRoundTripFunc(func(r *http.Request) (*http.Response, error) {
			upstreamCalls.Add(1)
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     make(http.Header),
				Body:       io.NopCloser(strings.NewReader(`{"ok":true}`)),
			}, nil
		}),
	})

	status, _ := doDecisionTestRequest(t, http.MethodPost, baseURL+"/v1/responses", p.FakeKey("openai"), []byte(`{"input":"hi"}`))
	if status != http.StatusOK {
		t.Fatalf("status = %d, want 200", status)
	}
	if got := approverCalls.Load(); got != 0 {
		t.Fatalf("approverCalls = %d, want 0", got)
	}
	if got := upstreamCalls.Load(); got != 1 {
		t.Fatalf("upstreamCalls = %d, want 1", got)
	}
}

func TestProxyStrictTierReadAutoCallsApproverNotTrustable(t *testing.T) {
	var approverCalls atomic.Int32
	var upstreamCalls atomic.Int32
	var lastTrustable atomic.Bool
	lastTrustable.Store(true)

	p, baseURL := startDecisionTestProxy(t, tierStrict, proxyOptions{
		Sessions: func(provider, action string) bool {
			return true
		},
		Approver: func(ctx context.Context, pw proxyWrite, trustable bool) error {
			approverCalls.Add(1)
			lastTrustable.Store(trustable)
			return nil
		},
		Transport: decisionRoundTripFunc(func(r *http.Request) (*http.Response, error) {
			upstreamCalls.Add(1)
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     make(http.Header),
				Body:       io.NopCloser(strings.NewReader(`{"ok":true}`)),
			}, nil
		}),
	})

	status, _ := doDecisionTestRequest(t, http.MethodGet, baseURL+"/v1/models", p.FakeKey("openai"), nil)
	if status != http.StatusOK {
		t.Fatalf("first GET status = %d, want 200", status)
	}
	if got := approverCalls.Load(); got != 1 {
		t.Fatalf("approverCalls after first GET = %d, want 1", got)
	}
	if lastTrustable.Load() {
		t.Fatalf("strict tier readAuto GET passed trustable=true, want false")
	}

	status, _ = doDecisionTestRequest(t, http.MethodGet, baseURL+"/v1/models", p.FakeKey("openai"), nil)
	if status != http.StatusOK {
		t.Fatalf("second GET status = %d, want 200", status)
	}
	if got := approverCalls.Load(); got != 2 {
		t.Fatalf("approverCalls after second GET = %d, want 2 (must not be trusted)", got)
	}
	if got := upstreamCalls.Load(); got != 2 {
		t.Fatalf("upstreamCalls = %d, want 2", got)
	}
}

func TestProxySessionWriteNormalPostAutoWhileDeleteAsks(t *testing.T) {
	var approverCalls atomic.Int32
	var upstreamCalls atomic.Int32
	var lastMethod string
	var lastTrustable bool

	p, baseURL := startDecisionTestProxy(t, tierNormal, proxyOptions{
		Sessions: func(provider, action string) bool {
			return provider == "openai" && action == "write"
		},
		Approver: func(ctx context.Context, pw proxyWrite, trustable bool) error {
			approverCalls.Add(1)
			lastMethod = pw.Method
			lastTrustable = trustable
			return nil
		},
		Transport: decisionRoundTripFunc(func(r *http.Request) (*http.Response, error) {
			upstreamCalls.Add(1)
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     make(http.Header),
				Body:       io.NopCloser(strings.NewReader(`{"ok":true}`)),
			}, nil
		}),
	})

	status, _ := doDecisionTestRequest(t, http.MethodPost, baseURL+"/v1/responses", p.FakeKey("openai"), []byte(`{"input":"hi"}`))
	if status != http.StatusOK {
		t.Fatalf("POST status = %d, want 200", status)
	}
	if got := approverCalls.Load(); got != 0 {
		t.Fatalf("approverCalls after POST = %d, want 0", got)
	}

	status, _ = doDecisionTestRequest(t, http.MethodDelete, baseURL+"/v1/files/file-1", p.FakeKey("openai"), nil)
	if status != http.StatusOK {
		t.Fatalf("DELETE status = %d, want 200", status)
	}
	if got := approverCalls.Load(); got != 1 {
		t.Fatalf("approverCalls after DELETE = %d, want 1", got)
	}
	if lastMethod != http.MethodDelete || lastTrustable {
		t.Fatalf("DELETE approver got method=%q trustable=%v, want DELETE trustable=false", lastMethod, lastTrustable)
	}

	bigBody := []byte(`{"data":"` + strings.Repeat("a", 5000) + `"}`)
	status, _ = doDecisionTestRequest(t, http.MethodPost, baseURL+"/v1/responses", p.FakeKey("openai"), bigBody)
	if status != http.StatusOK {
		t.Fatalf("big POST status = %d, want 200", status)
	}
	if got := approverCalls.Load(); got != 2 {
		t.Fatalf("approverCalls after big POST = %d, want 2", got)
	}
	if lastMethod != http.MethodPost || lastTrustable {
		t.Fatalf("big POST approver got method=%q trustable=%v, want POST trustable=false", lastMethod, lastTrustable)
	}
	if got := upstreamCalls.Load(); got != 3 {
		t.Fatalf("upstreamCalls = %d, want 3", got)
	}
}

func TestProxyNilApproverSemantics(t *testing.T) {
	okTransport := decisionRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     make(http.Header),
			Body:       io.NopCloser(strings.NewReader(`{"ok":true}`)),
		}, nil
	})

	pNonStrict, baseNonStrict := startDecisionTestProxy(t, tierNormal, proxyOptions{
		StrictReads: false,
		Transport:   okTransport,
	})

	if status, _ := doDecisionTestRequest(t, http.MethodGet, baseNonStrict+"/v1/models", pNonStrict.FakeKey("openai"), nil); status != http.StatusOK {
		t.Fatalf("non-strict readAuto GET status = %d, want 200", status)
	}
	if status, _ := doDecisionTestRequest(t, http.MethodGet, baseNonStrict+"/v1/files", pNonStrict.FakeKey("openai"), nil); status != http.StatusOK {
		t.Fatalf("non-strict non-alwaysAsk GET status = %d, want 200", status)
	}
	if status, body := doDecisionTestRequest(t, http.MethodGet, baseNonStrict+"/v1/organization/api_keys", pNonStrict.FakeKey("openai"), nil); status != http.StatusForbidden || !strings.Contains(body, "needs_approval") {
		t.Fatalf("non-strict alwaysAsk GET = (%d, %q), want (403, needs_approval)", status, body)
	}
	if status, body := doDecisionTestRequest(t, http.MethodPost, baseNonStrict+"/v1/responses", pNonStrict.FakeKey("openai"), []byte(`{}`)); status != http.StatusForbidden || !strings.Contains(body, "needs_approval") {
		t.Fatalf("non-strict POST = (%d, %q), want (403, needs_approval)", status, body)
	}

	pStrictReads, baseStrictReads := startDecisionTestProxy(t, tierNormal, proxyOptions{
		StrictReads: true,
		Transport:   okTransport,
	})

	if status, _ := doDecisionTestRequest(t, http.MethodGet, baseStrictReads+"/v1/models", pStrictReads.FakeKey("openai"), nil); status != http.StatusOK {
		t.Fatalf("strictReads readAuto GET status = %d, want 200", status)
	}
	if status, body := doDecisionTestRequest(t, http.MethodGet, baseStrictReads+"/v1/files", pStrictReads.FakeKey("openai"), nil); status != http.StatusForbidden || !strings.Contains(body, "needs_approval") {
		t.Fatalf("strictReads non-readAuto GET = (%d, %q), want (403, needs_approval)", status, body)
	}
}
