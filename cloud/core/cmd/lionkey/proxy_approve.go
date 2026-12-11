package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	core "lionkey.com.tw/core"
	"lionkey.com.tw/core/client"
)

const (
	proxyUseLifetimeMS         = 300_000
	proxyUsePollInterval       = 2 * time.Second
	proxyMaxParamsBytes        = 4096
	proxyMaxSummaryBytes       = 600
	proxyPreviewMaxUTF8Bytes   = 1500
	proxyPreviewMaxBinaryBytes = 1000
)

type proxyItemRegistry struct {
	mu    sync.RWMutex
	items map[string][2]string
}

func (r *proxyItemRegistry) Set(provider, itemID, label string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.items == nil {
		r.items = make(map[string][2]string)
	}
	r.items[provider] = [2]string{itemID, label}
}

func (r *proxyItemRegistry) Get(provider string) (itemID, label string, ok bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	entry, ok := r.items[provider]
	if !ok {
		return "", "", false
	}
	return entry[0], entry[1], true
}

type phoneApproverDeps struct {
	Trust      core.TrustState
	MachineID  string
	ItemIDs    map[string]string // provider -> itemID of the key bound for that provider
	Labels     map[string]string // provider -> label
	Registry   *proxyItemRegistry
	RequestUse func(ctx context.Context, text string) (client.ApprovalRequestResponseV3, error)
	UseStatus  func(ctx context.Context, id string) (client.UseStatusV3, error)
	ClaimUse   func(ctx context.Context, id string) error
	Notify     func(ctx context.Context, id, summary string) error
	Now        func() time.Time
	Sleep      func(ctx context.Context, d time.Duration) error // returns ctx.Err() if cancelled
	Rand       io.Reader
	Tell       io.Writer // the run's stderr
}

type proxyUseParams struct {
	Method            string            `json:"method"`
	Path              string            `json:"path"`
	Query             string            `json:"query"`
	ContentType       string            `json:"content_type,omitempty"`
	Headers           map[string]string `json:"headers,omitempty"`
	TrustScope        string            `json:"trust_scope"`
	BodySHA256        string            `json:"body_sha256"`
	BodyBytes         int               `json:"body_bytes"`
	Body              *string           `json:"body,omitempty"`
	BodyBase64        *string           `json:"body_base64,omitempty"`
	BodyTruncated     bool              `json:"body_truncated,omitempty"`
	BodyPreview       *string           `json:"body_preview,omitempty"`
	BodyPreviewBase64 *string           `json:"body_preview_base64,omitempty"`
}

func isProxyReadMethod(method string) bool {
	m := strings.ToUpper(method)
	return m == http.MethodGet || m == http.MethodHead
}

func proxyTrustScope(method string, trustable bool) string {
	if !trustable {
		return "只有這一次"
	}
	if isProxyReadMethod(method) {
		return "這個服務的所有讀取 15 分鐘內最多 200 次"
	}
	return "同一服務、同一動作、同一網址（含查詢）15 分鐘內最多 20 次"
}

func newPhoneApprover(d phoneApproverDeps) proxyApprover {
	nowFn := d.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	sleepFn := d.Sleep
	if sleepFn == nil {
		sleepFn = sleepWithContext
	}
	randReader := d.Rand
	if randReader == nil {
		randReader = rand.Reader
	}
	tell := d.Tell
	if tell == nil {
		tell = io.Discard
	}
	notify := d.Notify
	if notify == nil {
		notify = notifyApprovalViaAgent
	}

	return func(ctx context.Context, w proxyWrite, trustable bool) error {
		if d.RequestUse == nil || d.UseStatus == nil || d.ClaimUse == nil {
			return errors.New("phone approver missing client callbacks")
		}
		prov, ok := proxyProviders[w.Provider]
		if !ok {
			return fmt.Errorf("unknown proxy provider %q", w.Provider)
		}
		parsedUpstream, err := url.Parse(prov.Upstream)
		if err != nil || parsedUpstream.Hostname() == "" {
			return fmt.Errorf("invalid upstream for provider %q", w.Provider)
		}
		host := parsedUpstream.Hostname()

		var itemID, label string
		if d.Registry != nil {
			itemID, label, _ = d.Registry.Get(w.Provider)
		} else {
			itemID = d.ItemIDs[w.Provider]
			label = d.Labels[w.Provider]
		}
		if itemID == "" || label == "" {
			return fmt.Errorf("missing item binding for provider %q", w.Provider)
		}

		paramsJSON, err := buildProxyParamsJSONWithTrust(w, trustable)
		if err != nil {
			return err
		}

		isRead := isProxyReadMethod(w.Method)
		method := strings.ToUpper(w.Method)
		pathWithQuery := w.Path
		if w.RawQuery != "" {
			pathWithQuery += "?" + w.RawQuery
		}
		var summaryRaw string
		if isRead {
			summaryRaw = fmt.Sprintf("AI 想透過 lionkey 代理讀取 %s（%s %s）", host, method, pathWithQuery)
		} else {
			summaryRaw = fmt.Sprintf("AI 想透過 lionkey 代理對 %s 送出 %s %s", host, method, pathWithQuery)
		}
		summary := truncateUTF8(
			strings.ToValidUTF8(summaryRaw, "\uFFFD"),
			proxyMaxSummaryBytes,
		)

		tmplSum := sha256.Sum256([]byte(w.Provider + "\n" + prov.Upstream + "\n" + prov.AuthHeader))
		tmpl := hex.EncodeToString(tmplSum[:])

		trust := "0"
		if trustable {
			trust = "900"
		}

		issuedMS := nowFn().UnixMilli()
		expiresMS := issuedMS + proxyUseLifetimeMS

		var nonce [16]byte
		if _, err := io.ReadFull(randReader, nonce[:]); err != nil {
			return fmt.Errorf("read nonce: %w", err)
		}

		fields := map[string]string{
			"vault":   d.Trust.VaultID,
			"rp":      d.Trust.RPID,
			"machine": d.MachineID,
			"mode":    "proxy",
			"cap":     w.Provider + ".http",
			"tmpl":    tmpl,
			"host":    host,
			"items":   itemID + "=" + label,
			"params":  base64.RawURLEncoding.EncodeToString(paramsJSON),
			"summary": base64.RawURLEncoding.EncodeToString([]byte(summary)),
			"trust":   trust,
			"issued":  strconv.FormatInt(issuedMS, 10),
			"expires": strconv.FormatInt(expiresMS, 10),
			"nonce":   core.EncodeBase64(nonce[:]),
		}

		text, err := core.BuildCanonical(useCanonicalHeader, fields)
		if err != nil {
			return fmt.Errorf("build use canonical: %w", err)
		}

		reqResp, err := d.RequestUse(ctx, text)
		if err != nil {
			return err
		}
		if reqResp.ApprovalID == "" {
			return errors.New("request use returned empty approval id")
		}

		approvalID := reqResp.ApprovalID
		go func() {
			nctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
			defer cancel()
			_ = notify(nctx, approvalID, summary)
		}()

		action := "寫入"
		if isRead {
			action = "讀取"
		}
		_, _ = fmt.Fprintf(
			tell,
			"lionkey：AI 要求%s %s（%s %s），請用手機打開這個連結核准：\n  %s\n",
			action, host, method, w.Path, reqResp.URL,
		)

		for {
			if nowFn().UnixMilli() >= expiresMS {
				_, _ = fmt.Fprintf(tell, "lionkey：手機核准逾時，這次%s沒有送出。\n", action)
				return errors.New("phone use approval timed out")
			}

			status, err := d.UseStatus(ctx, reqResp.ApprovalID)
			if err != nil {
				return err
			}

			switch status.State {
			case "approved":
				assertion := core.Assertion{
					CredentialID:      status.CredentialID,
					AuthenticatorData: status.AuthenticatorData,
					ClientDataJSON:    status.ClientDataJSON,
					Signature:         status.Signature,
				}
				if _, err := verifyUseApproval(d.Trust, d.MachineID, text, assertion, nowFn().UnixMilli()); err != nil {
					return err
				}
				if err := d.ClaimUse(ctx, reqResp.ApprovalID); err != nil {
					return err
				}
				return nil
			case "pending":
				if err := sleepFn(ctx, proxyUsePollInterval); err != nil {
					return err
				}
			case "expired", "claimed":
				return fmt.Errorf("use approval %s", status.State)
			default:
				return fmt.Errorf("unexpected use approval state %q", status.State)
			}
		}
	}
}

func proxyWriteFitsParams(w proxyWrite) bool {
	// Check using trustable=true because its trust_scope is longer than non-trustable,
	// guaranteeing a truncated body is never marked trustable.
	_, fits, err := buildProxyParams(w, true)
	return err == nil && fits
}

func buildProxyParamsJSON(w proxyWrite) ([]byte, error) {
	return buildProxyParamsJSONWithTrust(w, false)
}

func buildProxyParamsJSONWithTrust(w proxyWrite, trustable bool) ([]byte, error) {
	encoded, _, err := buildProxyParams(w, trustable)
	return encoded, err
}

func buildProxyParams(w proxyWrite, trustable bool) ([]byte, bool, error) {
	sum := sha256.Sum256(w.Body)
	p := proxyUseParams{
		Method:      w.Method,
		Path:        w.Path,
		Query:       w.RawQuery,
		ContentType: w.ContentType,
		Headers:     w.Headers,
		TrustScope:  proxyTrustScope(w.Method, trustable),
		BodySHA256:  hex.EncodeToString(sum[:]),
		BodyBytes:   len(w.Body),
	}
	isValidUTF8 := utf8.Valid(w.Body)
	if isValidUTF8 {
		bodyStr := string(w.Body)
		p.Body = &bodyStr
	} else {
		b64 := base64.StdEncoding.EncodeToString(w.Body)
		p.BodyBase64 = &b64
	}

	encoded, err := json.Marshal(p)
	if err != nil {
		return nil, false, err
	}
	if len(encoded) <= proxyMaxParamsBytes {
		return encoded, true, nil
	}

	p.Body = nil
	p.BodyBase64 = nil
	p.BodyTruncated = true
	if isValidUTF8 {
		preview := truncateUTF8(string(w.Body), proxyPreviewMaxUTF8Bytes)
		p.BodyPreview = &preview
	} else {
		n := len(w.Body)
		if n > proxyPreviewMaxBinaryBytes {
			n = proxyPreviewMaxBinaryBytes
		}
		previewB64 := base64.StdEncoding.EncodeToString(w.Body[:n])
		p.BodyPreviewBase64 = &previewB64
	}
	encoded, err = json.Marshal(p)
	if err != nil {
		return nil, false, err
	}
	return encoded, false, nil
}

func truncateUTF8(s string, maxBytes int) string {
	if maxBytes <= 0 {
		return ""
	}
	if len(s) <= maxBytes {
		return s
	}
	cut := 0
	for i, r := range s {
		w := utf8.RuneLen(r)
		if w < 0 {
			w = 1
		}
		if i+w > maxBytes {
			break
		}
		cut = i + w
	}
	return s[:cut]
}

func sleepWithContext(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

func setupProxyApprover(ctx context.Context, api string, bindings []proxyBinding, tell io.Writer) (proxyApprover, error) {
	dir, device, err := findProxyDevice()
	if err != nil {
		return nil, err
	}
	snap, err := loadMachineSnapshotV3(ctx, dir, device, api)
	if err != nil {
		return nil, err
	}
	if snap.httpClient == nil || snap.device.DeviceID == "" || snap.trust.VaultID == "" {
		return nil, errors.New("machine snapshot incomplete")
	}

	labelToItem := make(map[string]string, len(snap.labels))
	for itemID, label := range snap.labels {
		if label != "" {
			labelToItem[label] = itemID
		}
	}

	itemIDs := make(map[string]string, len(bindings))
	labels := make(map[string]string, len(bindings))
	for _, b := range bindings {
		itemID, ok := labelToItem[b.Label]
		if !ok || itemID == "" {
			return nil, fmt.Errorf("label %q not found in machine snapshot", b.Label)
		}
		itemIDs[b.Provider] = itemID
		labels[b.Provider] = b.Label
	}

	return newPhoneApprover(phoneApproverDeps{
		Trust:      snap.trust,
		MachineID:  snap.device.DeviceID,
		ItemIDs:    itemIDs,
		Labels:     labels,
		RequestUse: snap.httpClient.RequestUse,
		UseStatus:  snap.httpClient.UseStatus,
		ClaimUse:   snap.httpClient.ClaimUse,
		Notify:     notifyApprovalViaAgent,
		Now:        time.Now,
		Sleep:      sleepWithContext,
		Rand:       rand.Reader,
		Tell:       tell,
	}), nil
}

var aiApprovalSetup = setupAIApprover

func setupAIApprover(ctx context.Context, api string, bindings []proxyBinding, tell io.Writer) (proxyApprover, *proxyItemRegistry, map[string]string, error) {
	dir, device, err := findProxyDevice()
	if err != nil {
		return nil, nil, nil, err
	}
	snap, err := loadMachineSnapshotV3(ctx, dir, device, api)
	if err != nil {
		return nil, nil, nil, err
	}
	if snap.httpClient == nil || snap.device.DeviceID == "" || snap.trust.VaultID == "" {
		return nil, nil, nil, errors.New("machine snapshot incomplete")
	}

	labelToItem := make(map[string]string, len(snap.labels))
	for itemID, label := range snap.labels {
		if label != "" {
			labelToItem[label] = itemID
		}
	}

	registry := &proxyItemRegistry{
		items: make(map[string][2]string, len(bindings)),
	}
	for _, b := range bindings {
		itemID, ok := labelToItem[b.Label]
		if !ok || itemID == "" {
			return nil, nil, nil, fmt.Errorf("label %q not found in machine snapshot", b.Label)
		}
		registry.Set(b.Provider, itemID, b.Label)
	}

	approver := newPhoneApprover(phoneApproverDeps{
		Trust:      snap.trust,
		MachineID:  snap.device.DeviceID,
		Registry:   registry,
		RequestUse: snap.httpClient.RequestUse,
		UseStatus:  snap.httpClient.UseStatus,
		ClaimUse:   snap.httpClient.ClaimUse,
		Notify:     notifyApprovalViaAgent,
		Now:        time.Now,
		Sleep:      sleepWithContext,
		Rand:       rand.Reader,
		Tell:       tell,
	})
	return approver, registry, labelToItem, nil
}

func findProxyDevice() (string, client.Device, error) {
	var dirs []string
	for _, envName := range []string{"LIONKEY_DIR", "LIONKEY_HOME"} {
		if d := os.Getenv(envName); d != "" {
			dirs = append(dirs, d)
		}
	}
	if cfg, err := os.UserConfigDir(); err == nil && cfg != "" {
		dirs = append(dirs, filepath.Join(cfg, "lionkey"))
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		dirs = append(dirs, filepath.Join(home, ".lionkey"))
	}

	for _, dir := range dirs {
		raw, err := os.ReadFile(filepath.Join(dir, "device.json"))
		if err != nil {
			continue
		}
		var dev client.Device
		if err := json.Unmarshal(raw, &dev); err == nil && dev.DeviceID != "" {
			return dir, dev, nil
		}
	}
	return "", client.Device{}, errors.New("enrolled device not found")
}
