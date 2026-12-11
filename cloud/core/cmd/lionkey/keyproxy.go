package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

type proxyProvider struct {
	ID         string
	Upstream   string
	AuthHeader string
	AuthPrefix string
	ReadAuto   []*regexp.Regexp
	AlwaysAsk  []*regexp.Regexp
	Chat       []*regexp.Regexp
}

var proxyProviders = map[string]proxyProvider{
	"cloudflare": {
		ID:         "cloudflare",
		Upstream:   "https://api.cloudflare.com",
		AuthHeader: "Authorization",
		AuthPrefix: "Bearer ",
		ReadAuto: []*regexp.Regexp{
			regexp.MustCompile(`^/client/v4/user/tokens/verify$`),
			regexp.MustCompile(`^/client/v4/user$`),
			regexp.MustCompile(`^/client/v4/memberships$`),
			regexp.MustCompile(`^/client/v4/accounts$`),
			regexp.MustCompile(`^/client/v4/accounts/[0-9a-f]{32}$`),
			regexp.MustCompile(`^/client/v4/zones$`),
			regexp.MustCompile(`^/client/v4/zones/[0-9a-f]{32}$`),
			regexp.MustCompile(`^/client/v4/accounts/[0-9a-f]{32}/workers/scripts$`),
		},
		AlwaysAsk: []*regexp.Regexp{
			regexp.MustCompile(`^/client/v4/user/tokens$`),
			regexp.MustCompile(`^/client/v4/user/tokens/[0-9a-f]{32}(/.*)?$`),
			regexp.MustCompile(`^/client/v4/accounts/[0-9a-f]{32}/tokens$`),
			regexp.MustCompile(`^/client/v4/accounts/[0-9a-f]{32}/tokens/[0-9a-f]{32}(/.*)?$`),
			regexp.MustCompile(`^/client/v4/accounts/[0-9a-f]{32}/workers/scripts/[^/]+/content(/.*)?$`),
			regexp.MustCompile(`^/client/v4/accounts/[0-9a-f]{32}/storage/kv/namespaces/[^/]+/values/.*$`),
			regexp.MustCompile(`^/client/v4/accounts/[0-9a-f]{32}/secrets_store(/.*)?$`),
			regexp.MustCompile(`^/client/v4/accounts/[0-9a-f]{32}/workers/scripts/[^/]+/secrets(/.*)?$`),
		},
	},
	"openai": {
		ID:         "openai",
		Upstream:   "https://api.openai.com",
		AuthHeader: "Authorization",
		AuthPrefix: "Bearer ",
		ReadAuto: []*regexp.Regexp{
			regexp.MustCompile(`^/v1/models$`),
			regexp.MustCompile(`^/v1/models/[A-Za-z0-9._:-]+$`),
		},
		AlwaysAsk: []*regexp.Regexp{
			regexp.MustCompile(`^/v1/organization/(admin_api_keys|api_keys|projects/[^/]+/api_keys)(/.*)?$`),
		},
		Chat: []*regexp.Regexp{
			regexp.MustCompile(`^/v1/chat/completions$`),
			regexp.MustCompile(`^/v1/responses$`),
			regexp.MustCompile(`^/v1/completions$`),
			regexp.MustCompile(`^/v1/embeddings$`),
		},
	},
	"anthropic": {
		ID:         "anthropic",
		Upstream:   "https://api.anthropic.com",
		AuthHeader: "X-Api-Key",
		AuthPrefix: "",
		ReadAuto: []*regexp.Regexp{
			regexp.MustCompile(`^/v1/models$`),
			regexp.MustCompile(`^/v1/models/[A-Za-z0-9._:-]+$`),
		},
		AlwaysAsk: []*regexp.Regexp{
			regexp.MustCompile(`^/v1/organizations/api_keys(/.*)?$`),
		},
		Chat: []*regexp.Regexp{
			regexp.MustCompile(`^/v1/messages$`),
			regexp.MustCompile(`^/v1/messages/count_tokens$`),
		},
	},
	"supabase": {
		ID:         "supabase",
		Upstream:   "https://api.supabase.com",
		AuthHeader: "Authorization",
		AuthPrefix: "Bearer ",
		ReadAuto: []*regexp.Regexp{
			regexp.MustCompile(`^/v1/projects$`),
			regexp.MustCompile(`^/v1/organizations$`),
			regexp.MustCompile(`^/v1/projects/[a-z0-9]{20}$`),
		},
		AlwaysAsk: []*regexp.Regexp{
			regexp.MustCompile(`^/v1/projects/[^/]+/api-keys(/.*)?$`),
			regexp.MustCompile(`^/v1/projects/[^/]+/database/query$`),
			regexp.MustCompile(`^/v1/projects/[^/]+/secrets(/.*)?$`),
		},
	},
}

type proxyBinding struct {
	Provider string
	Label    string
	Tier     keyTier
	Chat     bool
}

type proxyWrite struct {
	Provider, Method, Path, RawQuery string
	ContentType, ContentEncoding     string
	Headers                          map[string]string
	Body                             []byte
}

type proxyApprover func(ctx context.Context, w proxyWrite, trustable bool) error

type proxyOptions struct {
	MaxResponse      int64
	Timeout          time.Duration
	Transport        http.RoundTripper
	Approver         proxyApprover
	StrictReads      bool
	Sessions         sessionCovers
	Mount            func(ctx context.Context, provider, label string) (proxyBinding, error)
	MountPass        string
	upstreamOverride map[string]string
}

const (
	writeTrustTTL      = 15 * time.Minute
	writeTrustLimit    = 20
	readTrustLimit     = 200
	maxWriteBody       = 1 << 20
	maxSessionBindings = 10
)

type trustEntry struct {
	since time.Time
	count int
}

type boundProvider struct {
	template proxyProvider
	label    string
	fakeKey  string
	tier     keyTier
	chat     bool
}

type keyProxy struct {
	bindMu           sync.RWMutex
	bindings         map[string]boundProvider
	getValue         func(label string) ([]byte, error)
	maxResponse      int64
	client           *http.Client
	streamClient     *http.Client
	upstreamOverride map[string]string
	approver         proxyApprover
	strictReads      bool
	sessions         sessionCovers
	mount            func(ctx context.Context, provider, label string) (proxyBinding, error)
	mountPass        string
	now              func() time.Time

	mountRateMu   sync.Mutex
	mountAttempts []time.Time
	// mountMu runs one mount at a time so two concurrent requests for the same key cannot both ask the phone.
	mountMu sync.Mutex

	chatRateMu sync.Mutex
	chatTimes  map[string][]time.Time

	approveMu sync.Mutex
	trustMu   sync.Mutex
	trust     map[string]trustEntry

	mu       sync.Mutex
	ln       net.Listener
	srv      *http.Server
	addr     string
	shutDown bool
}

// newKeyProxy builds a proxy session. getValue must return a fresh copy of the key value on every call:
// the proxy zeroes it after use.
func newKeyProxy(bindings []proxyBinding, getValue func(label string) ([]byte, error), opts proxyOptions) (*keyProxy, error) {
	if getValue == nil {
		return nil, errors.New("getValue callback is required")
	}
	if len(bindings) == 0 && opts.MountPass == "" {
		return nil, errors.New("at least one provider binding is required")
	}
	if len(bindings) > maxSessionBindings {
		return nil, fmt.Errorf("too many provider bindings (max %d)", maxSessionBindings)
	}

	bound := make(map[string]boundProvider, len(bindings))
	for _, b := range bindings {
		tpl, ok := proxyProviders[b.Provider]
		if !ok {
			return nil, fmt.Errorf("unknown proxy provider %q", b.Provider)
		}
		if b.Label == "" {
			return nil, fmt.Errorf("empty label for provider %q", b.Provider)
		}
		if _, dup := bound[b.Provider]; dup {
			return nil, fmt.Errorf("duplicate binding for provider %q", b.Provider)
		}
		fk, err := generateFakeKey()
		if err != nil {
			return nil, err
		}
		bound[b.Provider] = boundProvider{
			template: tpl,
			label:    b.Label,
			fakeKey:  fk,
			tier:     b.Tier,
			chat:     b.Chat,
		}
	}

	maxResp := opts.MaxResponse
	if maxResp <= 0 {
		maxResp = 8 << 20
	}
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = 60 * time.Second
	}

	rt := opts.Transport
	if rt == nil {
		rt = newHardenedTransport()
	}

	var overrides map[string]string
	if len(opts.upstreamOverride) > 0 {
		overrides = make(map[string]string, len(opts.upstreamOverride))
		for k, v := range opts.upstreamOverride {
			overrides[k] = v
		}
	}

	checkRedirect := func(req *http.Request, via []*http.Request) error {
		return http.ErrUseLastResponse
	}
	client := &http.Client{
		Transport:     rt,
		Timeout:       timeout,
		CheckRedirect: checkRedirect,
	}
	streamClient := &http.Client{
		Transport:     rt,
		Timeout:       0,
		CheckRedirect: checkRedirect,
	}

	return &keyProxy{
		bindings:         bound,
		getValue:         getValue,
		maxResponse:      maxResp,
		client:           client,
		streamClient:     streamClient,
		upstreamOverride: overrides,
		approver:         opts.Approver,
		strictReads:      opts.StrictReads,
		sessions:         opts.Sessions,
		mount:            opts.Mount,
		mountPass:        opts.MountPass,
		now:              time.Now,
		chatTimes:        make(map[string][]time.Time),
		trust:            make(map[string]trustEntry),
	}, nil
}

func generateFakeKey() (string, error) {
	var raw [16]byte
	if _, err := io.ReadFull(rand.Reader, raw[:]); err != nil {
		return "", fmt.Errorf("generating fake key: %w", err)
	}
	return "lkfake_" + hex.EncodeToString(raw[:]), nil
}

func newHardenedTransport() *http.Transport {
	base, ok := http.DefaultTransport.(*http.Transport)
	var tr *http.Transport
	if ok && base != nil {
		tr = base.Clone()
	} else {
		tr = &http.Transport{}
	}
	tr.Proxy = nil
	tr.DialContext = (&net.Dialer{
		Timeout:   15 * time.Second,
		KeepAlive: 30 * time.Second,
	}).DialContext
	tr.TLSHandshakeTimeout = 10 * time.Second
	tr.ResponseHeaderTimeout = 30 * time.Second
	tr.ExpectContinueTimeout = 1 * time.Second
	tr.TLSClientConfig = &tls.Config{
		MinVersion: tls.VersionTLS12,
	}
	return tr
}

func (p *keyProxy) FakeKey(provider string) string {
	p.bindMu.RLock()
	b, ok := p.bindings[provider]
	p.bindMu.RUnlock()
	if !ok {
		return ""
	}
	return b.fakeKey
}

func (p *keyProxy) AddBinding(b proxyBinding) (string, error) {
	tpl, ok := proxyProviders[b.Provider]
	if !ok {
		return "", fmt.Errorf("unknown proxy provider %q", b.Provider)
	}
	if b.Label == "" {
		return "", fmt.Errorf("empty label for provider %q", b.Provider)
	}
	fk, err := generateFakeKey()
	if err != nil {
		return "", err
	}

	p.bindMu.Lock()
	defer p.bindMu.Unlock()

	if _, dup := p.bindings[b.Provider]; dup {
		return "", fmt.Errorf("duplicate binding for provider %q", b.Provider)
	}
	if len(p.bindings) >= maxSessionBindings {
		return "", fmt.Errorf("maximum session bindings (%d) reached", maxSessionBindings)
	}
	if p.bindings == nil {
		p.bindings = make(map[string]boundProvider)
	}
	p.bindings[b.Provider] = boundProvider{
		template: tpl,
		label:    b.Label,
		fakeKey:  fk,
		tier:     b.Tier,
		chat:     false,
	}
	return fk, nil
}

func (p *keyProxy) Start(ctx context.Context) (string, error) {
	p.mu.Lock()
	defer p.mu.Unlock()

	if p.shutDown {
		return "", errors.New("proxy already closed")
	}
	if p.ln != nil {
		return p.addr, nil
	}

	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		return "", err
	}

	tcpAddr, ok := ln.Addr().(*net.TCPAddr)
	if !ok || !tcpAddr.IP.Equal(net.IPv4(127, 0, 0, 1)) {
		_ = ln.Close()
		return "", errors.New("listener did not bind strictly to 127.0.0.1")
	}

	p.ln = ln
	p.addr = ln.Addr().String()
	p.srv = &http.Server{
		Handler:           http.HandlerFunc(p.serveHTTP),
		ReadHeaderTimeout: 10 * time.Second,
	}

	go func() {
		_ = p.srv.Serve(ln)
	}()

	go func() {
		<-ctx.Done()
		_ = p.Close()
	}()

	return p.addr, nil
}

func (p *keyProxy) Close() error {
	p.mu.Lock()
	p.shutDown = true
	srv := p.srv
	ln := p.ln
	p.mu.Unlock()

	var err error
	if srv != nil {
		err = srv.Close()
	} else if ln != nil {
		err = ln.Close()
	}
	return err
}

func (p *keyProxy) BaseURL(provider string) string {
	p.mu.Lock()
	addr := p.addr
	p.mu.Unlock()
	return "http://" + addr + "/p/" + provider
}

func (p *keyProxy) nowTime() time.Time {
	if p.now != nil {
		return p.now()
	}
	return time.Now()
}

func (p *keyProxy) checkTrustCache(key string, trustable bool) bool {
	return p.checkTrustCacheWithLimit(key, trustable, writeTrustLimit)
}

func (p *keyProxy) checkTrustCacheWithLimit(key string, trustable bool, limit int) bool {
	if !trustable {
		return false
	}
	now := p.nowTime()
	p.trustMu.Lock()
	defer p.trustMu.Unlock()
	entry, ok := p.trust[key]
	if !ok {
		return false
	}
	age := now.Sub(entry.since)
	if age < 0 || age >= writeTrustTTL || entry.count >= limit {
		return false
	}
	entry.count++
	p.trust[key] = entry
	return true
}

func (p *keyProxy) authorizeWithApprover(ctx context.Context, cacheKey string, trustable bool, trustLimit int, pw proxyWrite) error {
	if p.checkTrustCacheWithLimit(cacheKey, trustable, trustLimit) {
		return nil
	}
	p.approveMu.Lock()
	defer p.approveMu.Unlock()

	if p.checkTrustCacheWithLimit(cacheKey, trustable, trustLimit) {
		return nil
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		return ctxErr
	}
	if err := p.approver(ctx, pw, trustable); err != nil {
		return err
	}
	if trustable {
		p.trustMu.Lock()
		if p.trust == nil {
			p.trust = make(map[string]trustEntry)
		}
		p.trust[cacheKey] = trustEntry{
			since: p.nowTime(),
			count: 1,
		}
		p.trustMu.Unlock()
	}
	return nil
}

func isAllowedProxyMethod(method string) bool {
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
		return true
	default:
		return false
	}
}

func isReadAuto(tpl proxyProvider, path string) bool {
	for _, re := range tpl.ReadAuto {
		if re.MatchString(path) {
			return true
		}
	}
	return false
}

func isAlwaysAsk(tpl proxyProvider, path string) bool {
	for _, re := range tpl.AlwaysAsk {
		if re.MatchString(path) {
			return true
		}
	}
	return false
}

func (p *keyProxy) upstreamBase(provider string) (*url.URL, error) {
	p.bindMu.RLock()
	b, ok := p.bindings[provider]
	p.bindMu.RUnlock()
	if !ok {
		return nil, errors.New("unbound provider")
	}
	rawBase := b.template.Upstream
	if allowTestAPI && p.upstreamOverride != nil {
		if ov, ok := p.upstreamOverride[provider]; ok && ov != "" {
			rawBase = ov
		}
	}
	u, err := url.Parse(rawBase)
	if err != nil {
		return nil, err
	}
	if u.Scheme != "https" && !(allowTestAPI && u.Scheme == "http") {
		return nil, fmt.Errorf("invalid upstream scheme %q", u.Scheme)
	}
	if u.Host == "" {
		return nil, errors.New("empty upstream host")
	}
	return u, nil
}

func (p *keyProxy) targetURL(provider, rest string) (*url.URL, error) {
	base, err := p.upstreamBase(provider)
	if err != nil {
		return nil, err
	}

	if strings.ContainsAny(rest, "\\\x00\r\n") {
		return nil, errors.New("invalid characters in path")
	}
	if hasDotSegment(rest) {
		return nil, errors.New("dot segment in path")
	}

	trimmed := strings.TrimPrefix(rest, "/")
	if strings.HasPrefix(rest, "//") {
		return nil, errors.New("authority-like path")
	}

	rel, err := url.Parse(trimmed)
	if err != nil {
		return nil, err
	}
	if rel.Scheme != "" || rel.Host != "" || rel.Opaque != "" || rel.User != nil {
		return nil, errors.New("relative path contained scheme or host")
	}
	if hasDotSegment(rel.Path) {
		return nil, errors.New("dot segment in decoded path")
	}

	basePath := strings.TrimRight(base.Path, "/")
	escapedBasePath := strings.TrimRight(base.EscapedPath(), "/")

	target := &url.URL{
		Scheme: base.Scheme,
		Host:   base.Host,
	}
	if rel.Path == "" {
		if basePath == "" {
			target.Path = "/"
		} else {
			target.Path = basePath
			target.RawPath = escapedBasePath
		}
	} else {
		target.Path = basePath + "/" + strings.TrimPrefix(rel.Path, "/")
		if rel.RawPath != "" || escapedBasePath != basePath {
			target.RawPath = escapedBasePath + "/" + strings.TrimPrefix(rel.EscapedPath(), "/")
		}
	}

	// Re-parse the serialized URL to guarantee the final host and scheme match the template.
	parsed, err := url.Parse(target.String())
	if err != nil {
		return nil, err
	}
	if parsed.Scheme != base.Scheme || !strings.EqualFold(parsed.Host, base.Host) || parsed.User != nil {
		return nil, errors.New("target host mismatch")
	}
	if hasDotSegment(parsed.Path) {
		return nil, errors.New("dot segment in resolved path")
	}
	return parsed, nil
}

func hasDotSegment(path string) bool {
	for _, seg := range strings.Split(path, "/") {
		if seg == "." || seg == ".." {
			return true
		}
		if unescaped, err := url.PathUnescape(seg); err == nil {
			if unescaped == "." || unescaped == ".." || strings.Contains(unescaped, "/") || strings.Contains(unescaped, "\\") {
				return true
			}
		}
	}
	return false
}

func (p *keyProxy) serveHTTP(w http.ResponseWriter, r *http.Request) {
	p.mu.Lock()
	expectedHost := p.addr
	p.mu.Unlock()

	if expectedHost == "" || r.Host != expectedHost {
		writeJSONError(w, http.StatusForbidden, "forbidden_host")
		return
	}

	if r.URL.Path == "/lionkey/mount" {
		p.serveMount(w, r)
		return
	}

	if !isAllowedProxyMethod(r.Method) {
		writeJSONError(w, http.StatusMethodNotAllowed, "method_not_allowed")
		return
	}

	rawReqPath := r.URL.EscapedPath()
	if rawReqPath == "" {
		rawReqPath = r.URL.Path
	}
	// Empty segments ("//") are never sent by a real SDK; refuse them rather than reason about each case.
	if strings.Contains(rawReqPath, "//") || hasDotSegment(rawReqPath) || hasDotSegment(r.URL.Path) {
		writeJSONError(w, http.StatusBadRequest, "invalid_path")
		return
	}

	if !strings.HasPrefix(rawReqPath, "/p/") {
		writeJSONError(w, http.StatusNotFound, "not_found")
		return
	}
	afterPrefix := strings.TrimPrefix(rawReqPath, "/p/")
	var providerID, rest string
	if idx := strings.IndexByte(afterPrefix, '/'); idx >= 0 {
		providerID = afterPrefix[:idx]
		rest = afterPrefix[idx+1:]
	} else {
		providerID = afterPrefix
		rest = ""
	}

	p.bindMu.RLock()
	binding, ok := p.bindings[providerID]
	p.bindMu.RUnlock()
	if !ok {
		writeJSONError(w, http.StatusNotFound, "unknown_provider")
		return
	}

	if !verifyFakeKey(r.Header, binding) {
		writeJSONError(w, http.StatusUnauthorized, "unauthorized")
		return
	}

	u, err := p.targetURL(providerID, rest)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid_target")
		return
	}
	u.RawQuery = r.URL.RawQuery
	escapedPath := u.EscapedPath()

	alwaysAsk := isAlwaysAsk(binding.template, escapedPath) || isAlwaysAsk(binding.template, u.Path)
	isWrite := r.Method != http.MethodGet && r.Method != http.MethodHead
	readAuto := !isWrite && isReadAuto(binding.template, escapedPath)
	bodyFits := true
	var reqBody []byte
	var hdrs map[string]string
	var pw proxyWrite
	if isWrite {
		for _, v := range r.Header.Values("Content-Encoding") {
			if ce := strings.TrimSpace(v); ce != "" && !strings.EqualFold(ce, "identity") {
				writeJSONError(w, http.StatusUnsupportedMediaType, "encoded_body")
				return
			}
		}
		if r.Body != nil {
			limitedReq := io.LimitReader(r.Body, maxWriteBody+1)
			reqBody, err = io.ReadAll(limitedReq)
			if err != nil {
				writeJSONError(w, http.StatusBadRequest, "bad_request")
				return
			}
			if int64(len(reqBody)) > maxWriteBody {
				writeJSONError(w, http.StatusRequestEntityTooLarge, "body_too_large")
				return
			}
		}

		bodyCopy := make([]byte, len(reqBody))
		copy(bodyCopy, reqBody)
		hdrs = approvedHeaders(r.Header, binding.template.AuthHeader)
		pw = proxyWrite{
			Provider:        providerID,
			Method:          r.Method,
			Path:            escapedPath,
			RawQuery:        r.URL.RawQuery,
			ContentType:     r.Header.Get("Content-Type"),
			ContentEncoding: r.Header.Get("Content-Encoding"),
			Headers:         hdrs,
			Body:            bodyCopy,
		}
		bodyFits = proxyWriteFitsParams(pw)
	}

	isChat := binding.chat && r.Method == http.MethodPost && !alwaysAsk && isChatPath(binding.template, escapedPath)
	if isChat {
		if !p.allowChat(providerID) {
			writeJSONError(w, http.StatusTooManyRequests, "chat_rate_limited")
			return
		}
	} else {
		dec := decideProxy(binding.tier, p.sessions, providerID, r.Method, alwaysAsk, readAuto, bodyFits)
		if dec != decideAuto {
			if p.approver == nil {
				if isWrite || alwaysAsk || p.strictReads {
					writeJSONError(w, http.StatusForbidden, "needs_approval")
					return
				}
			} else {
				trustable := dec == decideTrust15
				var cacheKey string
				var trustLimit int
				if isWrite {
					cacheKey = writeTrustKey(providerID, r.Method, escapedPath, r.URL.RawQuery, hdrs)
					trustLimit = writeTrustLimit
				} else {
					cacheKey = providerID + " READ"
					trustLimit = readTrustLimit
					pw = proxyWrite{
						Provider:        providerID,
						Method:          r.Method,
						Path:            escapedPath,
						RawQuery:        r.URL.RawQuery,
						ContentType:     r.Header.Get("Content-Type"),
						ContentEncoding: r.Header.Get("Content-Encoding"),
						Headers:         approvedHeaders(r.Header, binding.template.AuthHeader),
						Body:            nil,
					}
				}
				if err := p.authorizeWithApprover(r.Context(), cacheKey, trustable, trustLimit, pw); err != nil {
					writeJSONError(w, http.StatusForbidden, "not_approved")
					return
				}
			}
		}
	}

	realKey, err := p.getValue(binding.label)
	if err != nil {
		zeroBytes(realKey)
		writeJSONError(w, http.StatusBadGateway, "key_unavailable")
		return
	}
	defer zeroBytes(realKey)
	if len(realKey) == 0 {
		writeJSONError(w, http.StatusBadGateway, "key_unavailable")
		return
	}

	patterns := buildRedactionPatterns(realKey)
	defer zeroPatterns(patterns)

	var reqBodyReader io.Reader
	if isWrite {
		reqBodyReader = bytes.NewReader(reqBody)
	}
	outReq, err := http.NewRequestWithContext(r.Context(), r.Method, u.String(), reqBodyReader)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "bad_request")
		return
	}
	if isWrite {
		outReq.ContentLength = int64(len(reqBody))
	}

	copyRequestHeaders(outReq.Header, r.Header, binding.template.AuthHeader)

	authBuf := make([]byte, len(binding.template.AuthPrefix)+len(realKey))
	copy(authBuf, binding.template.AuthPrefix)
	copy(authBuf[len(binding.template.AuthPrefix):], realKey)
	outReq.Header.Set(binding.template.AuthHeader, string(authBuf))
	zeroBytes(authBuf)

	// Zero realKey early now that redaction patterns and auth header are prepared.
	zeroBytes(realKey)

	if isChat {
		p.serveChatStream(w, r, outReq, u, patterns)
		return
	}

	resp, err := p.client.Do(outReq)
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, "upstream_error")
		return
	}
	defer resp.Body.Close()

	// Go decodes gzip itself (we never forward the client's Accept-Encoding); any other content coding, or a
	// partial (206) response, is a body redaction cannot fully inspect.
	if !responseEncodingInspectable(resp.Header) || resp.StatusCode == http.StatusPartialContent {
		writeJSONError(w, http.StatusBadGateway, "uninspectable_response")
		return
	}
	limited := io.LimitReader(resp.Body, p.maxResponse+1)
	body, err := io.ReadAll(limited)
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, "upstream_read_error")
		return
	}
	if int64(len(body)) > p.maxResponse {
		writeJSONError(w, http.StatusBadGateway, "response_too_large")
		return
	}

	body = redactBytes(body, patterns)

	copyResponseHeaders(w.Header(), resp.Header, u, patterns)
	w.WriteHeader(resp.StatusCode)
	if r.Method != http.MethodHead && len(body) > 0 {
		_, _ = w.Write(body)
	}
}

func verifyFakeKey(h http.Header, b boundProvider) bool {
	vals := h.Values(b.template.AuthHeader)
	if len(vals) != 1 {
		return false
	}
	expected := b.template.AuthPrefix + b.fakeKey
	got := vals[0]
	if len(got) != len(expected) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(got), []byte(expected)) == 1
}

var hopByHopHeaders = map[string]struct{}{
	"Connection":          {},
	"Keep-Alive":          {},
	"Proxy-Authenticate":  {},
	"Proxy-Authorization": {},
	"Proxy-Connection":    {},
	"Te":                  {},
	"Trailer":             {},
	"Transfer-Encoding":   {},
	"Upgrade":             {},
}

func connectionTokens(h http.Header) map[string]struct{} {
	var tokens map[string]struct{}
	for _, v := range h.Values("Connection") {
		for _, part := range strings.Split(v, ",") {
			t := http.CanonicalHeaderKey(strings.TrimSpace(part))
			if t != "" {
				if tokens == nil {
					tokens = make(map[string]struct{})
				}
				tokens[t] = struct{}{}
			}
		}
	}
	return tokens
}

func isAllowlistedRequestHeader(name string) bool {
	lower := strings.ToLower(name)
	if strings.HasPrefix(lower, "x-stainless-") {
		return true
	}
	switch lower {
	case "accept",
		"accept-language",
		"content-type",
		"user-agent",
		"idempotency-key",
		"anthropic-version",
		"anthropic-beta",
		"openai-organization",
		"openai-project",
		"openai-beta":
		return true
	default:
		return false
	}
}

func isTelemetryOrNegotiationHeader(name string) bool {
	lower := strings.ToLower(name)
	if strings.HasPrefix(lower, "x-stainless-") {
		return true
	}
	switch lower {
	case "user-agent", "accept", "accept-language":
		return true
	default:
		return false
	}
}

func shouldForwardRequestHeader(ck, canonAuth string, connTokens map[string]struct{}) bool {
	if ck == canonAuth {
		return false
	}
	if _, hop := hopByHopHeaders[ck]; hop {
		return false
	}
	if _, hop := connTokens[ck]; hop {
		return false
	}
	return isAllowlistedRequestHeader(ck)
}

func approvedHeaders(src http.Header, authHeader string) map[string]string {
	connTokens := connectionTokens(src)
	canonAuth := http.CanonicalHeaderKey(authHeader)

	var out map[string]string
	for k, vv := range src {
		ck := http.CanonicalHeaderKey(k)
		if !shouldForwardRequestHeader(ck, canonAuth, connTokens) {
			continue
		}
		if isTelemetryOrNegotiationHeader(ck) || len(vv) == 0 {
			continue
		}
		if out == nil {
			out = make(map[string]string)
		}
		joined := strings.Join(vv, ", ")
		if prev, exists := out[ck]; exists {
			out[ck] = prev + ", " + joined
		} else {
			out[ck] = joined
		}
	}
	return out
}

func writeTrustKey(provider, method, escapedPath, rawQuery string, headers map[string]string) string {
	key := provider + " " + method + " " + escapedPath + "?" + rawQuery
	if len(headers) == 0 {
		return key
	}
	keys := make([]string, 0, len(headers))
	for k := range headers {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, len(keys))
	for i, k := range keys {
		parts[i] = k + "=" + headers[k]
	}
	return key + " " + strings.Join(parts, "&")
}

func copyRequestHeaders(dst, src http.Header, authHeader string) {
	connTokens := connectionTokens(src)
	canonAuth := http.CanonicalHeaderKey(authHeader)

	for k, vv := range src {
		ck := http.CanonicalHeaderKey(k)
		if !shouldForwardRequestHeader(ck, canonAuth, connTokens) {
			continue
		}
		for _, v := range vv {
			dst.Add(ck, v)
		}
	}
}

func copyResponseHeaders(dst, src http.Header, templateURL *url.URL, patterns [][]byte) {
	connTokens := connectionTokens(src)

	for k, vv := range src {
		ck := http.CanonicalHeaderKey(k)
		if ck == "Set-Cookie" || ck == "Content-Length" {
			continue
		}
		if _, hop := hopByHopHeaders[ck]; hop {
			continue
		}
		if _, hop := connTokens[ck]; hop {
			continue
		}
		if ck == "Location" {
			for _, v := range vv {
				redacted := redactString(v, patterns)
				if locationAllowed(redacted, templateURL) {
					dst.Add(ck, redacted)
				}
			}
			continue
		}
		for _, v := range vv {
			dst.Add(ck, redactString(v, patterns))
		}
	}
}

func locationAllowed(loc string, templateURL *url.URL) bool {
	u, err := url.Parse(loc)
	if err != nil {
		return false
	}
	if u.User != nil {
		return false
	}
	if u.Host == "" && u.Scheme == "" {
		return true
	}
	if u.Scheme != "" && !strings.EqualFold(u.Scheme, templateURL.Scheme) {
		return false
	}
	return strings.EqualFold(u.Host, templateURL.Host)
}

func buildRedactionPatterns(realKey []byte) [][]byte {
	if len(realKey) == 0 {
		return nil
	}
	rawCopy := make([]byte, len(realKey))
	copy(rawCopy, realKey)

	encodings := []*base64.Encoding{
		base64.StdEncoding,
		base64.RawStdEncoding,
		base64.URLEncoding,
		base64.RawURLEncoding,
	}

	patterns := make([][]byte, 0, 1+len(encodings))
	patterns = append(patterns, rawCopy)

	extra := [][]byte{
		[]byte(hex.EncodeToString(realKey)),
		[]byte(strings.ToUpper(hex.EncodeToString(realKey))),
		[]byte(url.QueryEscape(string(realKey))),
		[]byte(url.PathEscape(string(realKey))),
	}
	if js, err := json.Marshal(string(realKey)); err == nil && len(js) >= 2 {
		inner := js[1 : len(js)-1]
		extra = append(extra, inner)
		// Many JSON encoders also escape "/" as "\/".
		extra = append(extra, bytes.ReplaceAll(inner, []byte("/"), []byte(`\/`)))
	}
	for _, e := range extra {
		dup := false
		for _, existing := range patterns {
			if bytes.Equal(existing, e) {
				dup = true
				break
			}
		}
		if !dup && len(e) > 0 {
			patterns = append(patterns, e)
		}
	}
	for _, enc := range encodings {
		buf := make([]byte, enc.EncodedLen(len(realKey)))
		enc.Encode(buf, realKey)
		duplicate := false
		for _, existing := range patterns {
			if bytes.Equal(existing, buf) {
				duplicate = true
				break
			}
		}
		if duplicate {
			zeroBytes(buf)
		} else {
			patterns = append(patterns, buf)
		}
	}
	return patterns
}

var redactedPlaceholder = []byte("[REDACTED]")

// maxRedactionPasses bounds the re-scan: replacing a key with the placeholder can re-form a key from
// the surrounding bytes (e.g. key "ab[" next to "ab" + "[REDACTED]"), so redaction repeats until clean.
const maxRedactionPasses = 16

func containsAnyPattern(data []byte, patterns [][]byte) bool {
	for _, pat := range patterns {
		if len(pat) > 0 && bytes.Contains(data, pat) {
			return true
		}
	}
	return false
}

func redactBytes(data []byte, patterns [][]byte) []byte {
	if len(data) == 0 || len(patterns) == 0 {
		return data
	}
	out := data
	for pass := 0; pass < maxRedactionPasses && containsAnyPattern(out, patterns); pass++ {
		for _, pat := range patterns {
			if len(pat) > 0 && bytes.Contains(out, pat) {
				out = bytes.ReplaceAll(out, pat, redactedPlaceholder)
			}
		}
	}
	if containsAnyPattern(out, patterns) {
		// Could not converge: drop the whole content rather than risk a leak.
		return append([]byte(nil), redactedPlaceholder...)
	}
	return out
}

func redactString(s string, patterns [][]byte) string {
	if s == "" || len(patterns) == 0 || !containsAnyPattern([]byte(s), patterns) {
		return s
	}
	return string(redactBytes([]byte(s), patterns))
}

func zeroPatterns(patterns [][]byte) {
	for _, p := range patterns {
		zeroBytes(p)
	}
}

func writeJSONError(w http.ResponseWriter, status int, code string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = io.WriteString(w, `{"error":"`+code+`"}`)
}

// responseEncodingInspectable reports whether every Content-Encoding value is empty or identity, so redaction sees
// the real bytes (a second header line such as "gzip" after "identity" must not slip through; Codex review 11/24).
func responseEncodingInspectable(h http.Header) bool {
	for _, v := range h.Values("Content-Encoding") {
		for _, part := range strings.Split(v, ",") {
			if p := strings.TrimSpace(part); p != "" && !strings.EqualFold(p, "identity") {
				return false
			}
		}
	}
	return true
}
