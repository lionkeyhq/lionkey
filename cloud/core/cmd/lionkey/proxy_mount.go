package main

import (
	"bytes"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"
)

const (
	mountEndpointPath = "/lionkey/mount"
	mountPassHeader   = "X-Lionkey-Pass"
	maxMountBodyBytes = 4096
	mountRateLimit    = 5
	mountRateWindow   = time.Minute
)

type mountRequest struct {
	Provider string `json:"provider"`
	Label    string `json:"label"`
}

type mountResponse struct {
	OK       bool              `json:"ok"`
	Provider string            `json:"provider"`
	Tier     string            `json:"tier"`
	BaseURL  string            `json:"base_url"`
	FakeKey  string            `json:"fake_key"`
	Env      map[string]string `json:"env"`
}

func mountTierString(t keyTier) string {
	switch t {
	case tierLow:
		return "low"
	case tierStrict:
		return "strict"
	default:
		return "normal"
	}
}

func mountTierLabelZH(t keyTier) string {
	switch t {
	case tierLow:
		return "小權限"
	case tierStrict:
		return "嚴格"
	default:
		return "一般"
	}
}

func writeMountFailed(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusForbidden)
	_ = json.NewEncoder(w).Encode(map[string]string{
		"error":   "mount_failed",
		"message": "無法加掛",
	})
}

func parseMountRequest(body io.Reader) (mountRequest, error) {
	if body == nil {
		return mountRequest{}, errors.New("empty body")
	}
	raw, err := io.ReadAll(io.LimitReader(body, maxMountBodyBytes+1))
	if err != nil {
		return mountRequest{}, err
	}
	if len(raw) == 0 || len(raw) > maxMountBodyBytes {
		return mountRequest{}, errors.New("invalid body size")
	}

	var req mountRequest
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		return mountRequest{}, err
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return mountRequest{}, errors.New("trailing data")
	}
	if strings.TrimSpace(req.Provider) == "" || strings.TrimSpace(req.Label) == "" {
		return mountRequest{}, errors.New("missing provider or label")
	}
	return req, nil
}

func (p *keyProxy) allowMountAttempt() bool {
	now := p.nowTime()
	cutoff := now.Add(-mountRateWindow)

	p.mountRateMu.Lock()
	defer p.mountRateMu.Unlock()

	kept := p.mountAttempts[:0]
	for _, ts := range p.mountAttempts {
		if ts.After(cutoff) {
			kept = append(kept, ts)
		}
	}
	p.mountAttempts = kept
	if len(p.mountAttempts) >= mountRateLimit {
		return false
	}
	p.mountAttempts = append(p.mountAttempts, now)
	return true
}

func (p *keyProxy) writeMountSuccess(w http.ResponseWriter, provider string, tier keyTier, fakeKey string) {
	baseURL := p.BaseURL(provider)
	env := make(map[string]string)
	if fn := proxyEnv[provider]; fn != nil {
		for k, v := range fn(baseURL, fakeKey) {
			env[k] = v
		}
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(mountResponse{
		OK:       true,
		Provider: provider,
		Tier:     mountTierString(tier),
		BaseURL:  baseURL,
		FakeKey:  fakeKey,
		Env:      env,
	})
}

func (p *keyProxy) serveMount(w http.ResponseWriter, r *http.Request) {
	if p.mountPass == "" {
		writeJSONError(w, http.StatusNotFound, "not_found")
		return
	}

	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "method_not_allowed")
		return
	}

	passVals := r.Header.Values(mountPassHeader)
	if len(passVals) != 1 || subtle.ConstantTimeCompare([]byte(passVals[0]), []byte(p.mountPass)) != 1 {
		writeJSONError(w, http.StatusForbidden, "forbidden")
		return
	}

	if !p.allowMountAttempt() {
		writeJSONError(w, http.StatusTooManyRequests, "rate_limited")
		return
	}

	req, err := parseMountRequest(r.Body)
	if err != nil {
		writeMountFailed(w)
		return
	}

	if _, ok := proxyProviders[req.Provider]; !ok {
		writeMountFailed(w)
		return
	}

	p.mountMu.Lock()
	defer p.mountMu.Unlock()

	p.bindMu.RLock()
	existing, exists := p.bindings[req.Provider]
	totalBindings := len(p.bindings)
	p.bindMu.RUnlock()

	if exists {
		if existing.label == req.Label {
			p.writeMountSuccess(w, req.Provider, existing.tier, existing.fakeKey)
			return
		}
		writeMountFailed(w)
		return
	}
	if totalBindings >= maxSessionBindings {
		writeMountFailed(w)
		return
	}

	if p.mount == nil {
		writeMountFailed(w)
		return
	}

	binding, err := p.mount(r.Context(), req.Provider, req.Label)
	if err != nil {
		writeMountFailed(w)
		return
	}
	if binding.Provider == "" {
		binding.Provider = req.Provider
	}
	if binding.Label == "" {
		binding.Label = req.Label
	}
	if binding.Provider != req.Provider || binding.Label != req.Label {
		writeMountFailed(w)
		return
	}

	fk, err := p.AddBinding(binding)
	if err != nil {
		p.bindMu.RLock()
		existing, exists := p.bindings[req.Provider]
		p.bindMu.RUnlock()
		if exists && existing.label == req.Label {
			p.writeMountSuccess(w, req.Provider, existing.tier, existing.fakeKey)
			return
		}
		writeMountFailed(w)
		return
	}

	p.writeMountSuccess(w, req.Provider, binding.Tier, fk)
}
