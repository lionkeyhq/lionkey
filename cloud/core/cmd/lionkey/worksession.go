package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	core "lionkey.com.tw/core"
	"lionkey.com.tw/core/client"
)

const (
	workSessionTemplateSeed    = "lionkey-session-v1"
	workSessionCapability      = "session.grant"
	workSessionMode            = "session"
	workSessionHost            = "localhost"
	workSessionMaxParamsBytes  = 4096
	workSessionMaxSummaryBytes = 600
	workSessionMaxServices     = 10
	workSessionRefreshInterval = 30 * time.Second
	workSessionMaxStaleAge     = 60 * time.Second
	workSessionMaxStaleAgeMS   = int64(workSessionMaxStaleAge / time.Millisecond)

	workSessionDur30mMS = int64(30 * time.Minute / time.Millisecond)
	workSessionDur2hMS  = int64(2 * time.Hour / time.Millisecond)
	workSessionDur4hMS  = int64(4 * time.Hour / time.Millisecond)
)

var aiSessionCoversSetup = defaultAISessionCovers

type workSessionDeps struct {
	StateDir      string
	Trust         core.TrustState
	MachineID     string
	SessionStatus func(ctx context.Context, textSHA256Hex string) (bool, error)
	RecordSession func(ctx context.Context, approvalID, text string) error
	RevokeSession func(ctx context.Context, textSHA256Hex string) error
	RequestUse    func(ctx context.Context, text string) (client.ApprovalRequestResponseV3, error)
	UseStatus     func(ctx context.Context, id string) (client.UseStatusV3, error)
	ClaimUse      func(ctx context.Context, id string) error
	Notify        func(ctx context.Context, id, summary string) error
	Now           func() time.Time
	Sleep         func(ctx context.Context, d time.Duration) error
	Rand          io.Reader
}

func (d workSessionDeps) now() time.Time {
	if d.Now != nil {
		return d.Now()
	}
	if tierNow != nil {
		return tierNow()
	}
	return time.Now()
}

type workSessionUseParams struct {
	SessionID string   `json:"session_id"`
	Services  []string `json:"services"`
	Actions   []string `json:"actions"`
	Until     int64    `json:"until"`
}

type workSession struct {
	SessionID string
	Services  []string
	Actions   []string
	IssuedMS  int64
	UntilMS   int64
	TextHash  string
	Path      string
}

func (ws workSession) hasWrite() bool {
	return len(ws.Actions) == 2 && ws.Actions[0] == "read" && ws.Actions[1] == "write"
}

func (ws workSession) covers(provider, action string, nowMS int64) bool {
	if nowMS >= ws.UntilMS {
		return false
	}
	actionAllowed := false
	for _, a := range ws.Actions {
		if a == action {
			actionAllowed = true
			break
		}
	}
	if !actionAllowed {
		return false
	}
	for _, s := range ws.Services {
		if s == provider {
			return true
		}
	}
	return false
}

func workSessionSHA256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func workSessionTemplateHash() string {
	return workSessionSHA256Hex(workSessionTemplateSeed)
}

func validWorkSessionID(id string) bool {
	if len(id) != 32 {
		return false
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func workSessionDurationForToken(token string) (time.Duration, bool) {
	switch token {
	case "30m":
		return 30 * time.Minute, true
	case "2h":
		return 2 * time.Hour, true
	case "4h":
		return 4 * time.Hour, true
	default:
		return 0, false
	}
}

func workSessionDurationTokenForMS(ms int64) (string, bool) {
	switch ms {
	case workSessionDur30mMS:
		return "30m", true
	case workSessionDur2hMS:
		return "2h", true
	case workSessionDur4hMS:
		return "4h", true
	default:
		return "", false
	}
}

func workSessionDurationLabelZH(token string) string {
	switch token {
	case "30m":
		return "30 分鐘"
	case "2h":
		return "2 小時"
	case "4h":
		return "4 小時"
	default:
		return token
	}
}

func validWorkSessionServices(services []string) bool {
	if len(services) < 1 || len(services) > workSessionMaxServices {
		return false
	}
	for i, svc := range services {
		if _, ok := proxyProviders[svc]; !ok {
			return false
		}
		if i > 0 && svc <= services[i-1] {
			return false
		}
	}
	return true
}

func validWorkSessionActions(actions []string) bool {
	if len(actions) == 1 && actions[0] == "read" {
		return true
	}
	if len(actions) == 2 && actions[0] == "read" && actions[1] == "write" {
		return true
	}
	return false
}

func workSessionSummary(durationToken string, services, actions []string) string {
	durLabel := workSessionDurationLabelZH(durationToken)
	actionLabel := "讀取"
	if len(actions) == 2 && actions[0] == "read" && actions[1] == "write" {
		actionLabel = "讀取與寫入"
	}
	prefix := "開工核准：" + durLabel + " 內，"
	suffix := " 的" + actionLabel + "不用每次問（刪除、覆寫與敏感操作仍會問）"
	joined := strings.Join(services, "、")
	summary := prefix + joined + suffix
	if len(summary) <= workSessionMaxSummaryBytes {
		return summary
	}
	budget := workSessionMaxSummaryBytes - len(prefix) - len(suffix)
	joined = truncateUTF8Bytes(joined, budget)
	return prefix + joined + suffix
}

func workSessionDir(baseDir string) (string, error) {
	if baseDir == "" {
		return "", errors.New("invalid session state dir")
	}
	return filepath.Join(baseDir, "sessions"), nil
}

func workSessionRecordPath(baseDir, sessionID string) (string, error) {
	if baseDir == "" || !validWorkSessionID(sessionID) {
		return "", errors.New("invalid session state path")
	}
	return filepath.Join(baseDir, "sessions", sessionID+".json"), nil
}

func listWorkSessionFiles(baseDir string) ([]string, error) {
	dir, err := workSessionDir(baseDir)
	if err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	var paths []string
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		name := entry.Name()
		if !strings.HasSuffix(name, ".json") {
			continue
		}
		paths = append(paths, filepath.Join(dir, name))
	}
	sort.Strings(paths)
	return paths, nil
}

func verifyWorkSession(ctx context.Context, d workSessionDeps, path string) (workSession, bool) {
	if d.Trust.VaultID == "" || d.Trust.RPID == "" || d.MachineID == "" || path == "" || d.SessionStatus == nil {
		return workSession{}, false
	}

	base := filepath.Base(path)
	if !strings.HasSuffix(base, ".json") {
		return workSession{}, false
	}
	fileSessionID := strings.TrimSuffix(base, ".json")
	if !validWorkSessionID(fileSessionID) {
		return workSession{}, false
	}

	raw, err := os.ReadFile(path)
	if err != nil {
		return workSession{}, false
	}

	var rec tierSignedRecord
	if err := json.Unmarshal(raw, &rec); err != nil {
		return workSession{}, false
	}

	header, rawFields, err := core.ParseCanonical(rec.Text)
	if err != nil || header != useCanonicalHeader {
		return workSession{}, false
	}

	issued, err := strconv.ParseInt(rawFields["issued"], 10, 64)
	if err != nil {
		return workSession{}, false
	}

	assertion := core.Assertion{
		CredentialID:      rec.Assertion.CredentialID,
		AuthenticatorData: rec.Assertion.AuthenticatorData,
		ClientDataJSON:    rec.Assertion.ClientDataJSON,
		Signature:         rec.Assertion.Signature,
	}
	values, err := verifyUseApproval(d.Trust, d.MachineID, rec.Text, assertion, issued+1)
	if err != nil {
		return workSession{}, false
	}
	if values["mode"] != workSessionMode || values["cap"] != workSessionCapability || values["tmpl"] != workSessionTemplateHash() {
		return workSession{}, false
	}

	paramsBytes, err := base64.RawURLEncoding.DecodeString(values["params"])
	if err != nil || len(paramsBytes) > workSessionMaxParamsBytes {
		return workSession{}, false
	}
	var params workSessionUseParams
	dec := json.NewDecoder(bytes.NewReader(paramsBytes))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&params); err != nil {
		return workSession{}, false
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return workSession{}, false
	}

	if !validWorkSessionID(params.SessionID) || params.SessionID != fileSessionID {
		return workSession{}, false
	}
	if !validWorkSessionServices(params.Services) {
		return workSession{}, false
	}
	if !validWorkSessionActions(params.Actions) {
		return workSession{}, false
	}

	nowMS := d.now().UnixMilli()
	// until is also bounded from now (longest offered duration is 4 h), see Codex review 11/24.
	if params.Until <= nowMS || params.Until <= issued || params.Until-nowMS > int64(4*time.Hour/time.Millisecond) {
		return workSession{}, false
	}
	durToken, ok := workSessionDurationTokenForMS(params.Until - issued)
	if !ok {
		return workSession{}, false
	}
	if values["items"] != "session="+durToken {
		return workSession{}, false
	}

	textHash := workSessionSHA256Hex(rec.Text)
	active, err := d.SessionStatus(ctx, textHash)
	if err != nil || !active {
		return workSession{}, false
	}

	return workSession{
		SessionID: params.SessionID,
		Services:  params.Services,
		Actions:   params.Actions,
		IssuedMS:  issued,
		UntilMS:   params.Until,
		TextHash:  textHash,
		Path:      path,
	}, true
}

type workSessionSnapshot struct {
	sessions      []workSession
	hashes        []string
	maxUntilMS    int64
	refreshedAtMS int64
}

type workSessionTracker struct {
	deps workSessionDeps
	snap atomic.Pointer[workSessionSnapshot]
}

func newWorkSessionTracker(ctx context.Context, d workSessionDeps) (*workSessionTracker, bool) {
	t := &workSessionTracker{deps: d}
	t.refresh(ctx)
	snap := t.snap.Load()
	if snap == nil || len(snap.sessions) == 0 {
		return nil, false
	}
	return t, true
}

func (t *workSessionTracker) refresh(ctx context.Context) {
	paths, err := listWorkSessionFiles(t.deps.StateDir)
	if err != nil {
		prev := t.snap.Load()
		var prevRefreshed int64
		if prev != nil {
			prevRefreshed = prev.refreshedAtMS
		}
		t.snap.Store(&workSessionSnapshot{refreshedAtMS: prevRefreshed})
		return
	}

	hadStatusErr := false
	wrappedDeps := t.deps
	origStatus := t.deps.SessionStatus
	wrappedDeps.SessionStatus = func(callCtx context.Context, textSHA256Hex string) (bool, error) {
		if origStatus == nil {
			hadStatusErr = true
			return false, errors.New("missing session status callback")
		}
		active, callErr := origStatus(callCtx, textSHA256Hex)
		if callErr != nil {
			hadStatusErr = true
		}
		return active, callErr
	}

	var verified []workSession
	var hashes []string
	var maxUntilMS int64
	for _, p := range paths {
		ws, ok := verifyWorkSession(ctx, wrappedDeps, p)
		if !ok {
			continue
		}
		verified = append(verified, ws)
		hashes = append(hashes, ws.TextHash)
		if ws.UntilMS > maxUntilMS {
			maxUntilMS = ws.UntilMS
		}
	}

	refreshedAtMS := t.deps.now().UnixMilli()
	if hadStatusErr {
		prev := t.snap.Load()
		if prev != nil {
			refreshedAtMS = prev.refreshedAtMS
		} else {
			refreshedAtMS = 0
		}
	}

	t.snap.Store(&workSessionSnapshot{
		sessions:      verified,
		hashes:        hashes,
		maxUntilMS:    maxUntilMS,
		refreshedAtMS: refreshedAtMS,
	})
}

func (t *workSessionTracker) startRefreshLoop(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		interval = workSessionRefreshInterval
	}
	go func() {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				t.refresh(ctx)
			}
		}
	}()
}

func (t *workSessionTracker) maxUntil() time.Time {
	snap := t.snap.Load()
	if snap == nil || snap.maxUntilMS <= 0 {
		return time.Time{}
	}
	return time.UnixMilli(snap.maxUntilMS)
}

func (t *workSessionTracker) covers(provider, action string) bool {
	snap := t.snap.Load()
	if snap == nil || len(snap.sessions) == 0 {
		return false
	}
	nowMS := t.deps.now().UnixMilli()
	if nowMS < snap.refreshedAtMS || nowMS-snap.refreshedAtMS >= workSessionMaxStaleAgeMS {
		return false
	}
	for _, ws := range snap.sessions {
		if ws.covers(provider, action, nowMS) {
			return true
		}
	}
	return false
}

func defaultAISessionCovers(ctx context.Context, api string, errOut io.Writer) sessionCovers {
	sDir, err := stateDir()
	if err != nil {
		return nil
	}
	files, err := listWorkSessionFiles(sDir)
	if err != nil || len(files) == 0 {
		return nil
	}

	dir, device, err := findProxyDevice()
	if err != nil {
		return nil
	}
	snap, err := loadMachineSnapshotV3(ctx, dir, device, api)
	if err != nil {
		return nil
	}
	if snap.httpClient == nil || snap.device.DeviceID == "" || snap.trust.VaultID == "" {
		return nil
	}

	deps := workSessionDeps{
		StateDir:      sDir,
		Trust:         snap.trust,
		MachineID:     snap.device.DeviceID,
		SessionStatus: snap.httpClient.SessionStatus,
	}

	tracker, ok := newWorkSessionTracker(ctx, deps)
	if !ok {
		return nil
	}
	tracker.startRefreshLoop(ctx, workSessionRefreshInterval)

	if errOut != nil {
		_, _ = fmt.Fprintf(errOut, "lionkey：開工核准生效中（到 %s）\n", tracker.maxUntil().Local().Format("15:04"))
	}
	return tracker.covers
}

type sessionStartOpts struct {
	API           string
	DurationToken string
	Duration      time.Duration
	Services      []string
	Write         bool
}

func parseSessionStartArgs(args []string) (sessionStartOpts, error) {
	opts := sessionStartOpts{
		DurationToken: "2h",
		Duration:      2 * time.Hour,
	}
	var pos []string
	seenServices := make(map[string]bool)

	addServices := func(raw string) error {
		if raw == "" {
			return usageError(errors.New("用法錯誤：請用 --services 指定服務，例如 --services cloudflare,supabase"))
		}
		for _, part := range strings.Split(raw, ",") {
			if part == "" {
				return usageError(errors.New("用法錯誤：--services 包含空白項目"))
			}
			if _, ok := proxyProviders[part]; !ok {
				return usageError(fmt.Errorf("用法錯誤：不支援的服務 %q", part))
			}
			if !seenServices[part] {
				seenServices[part] = true
				opts.Services = append(opts.Services, part)
			}
		}
		return nil
	}

	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch {
		case arg == "--services":
			if i+1 >= len(args) || args[i+1] == "" {
				return sessionStartOpts{}, usageError(errors.New("用法錯誤：請用 --services 指定服務，例如 --services cloudflare,supabase"))
			}
			if err := addServices(args[i+1]); err != nil {
				return sessionStartOpts{}, err
			}
			i++
		case strings.HasPrefix(arg, "--services="):
			if err := addServices(strings.TrimPrefix(arg, "--services=")); err != nil {
				return sessionStartOpts{}, err
			}
		case arg == "--write":
			opts.Write = true
		case arg == "--api":
			if i+1 >= len(args) || args[i+1] == "" {
				return sessionStartOpts{}, usageError(errors.New("用法錯誤：--api 需要指定網址"))
			}
			opts.API = args[i+1]
			i++
		case strings.HasPrefix(arg, "--api="):
			opts.API = strings.TrimPrefix(arg, "--api=")
			if opts.API == "" {
				return sessionStartOpts{}, usageError(errors.New("用法錯誤：--api 需要指定網址"))
			}
		case strings.HasPrefix(arg, "-"):
			return sessionStartOpts{}, usageError(fmt.Errorf("用法錯誤：不支援的選項 %q", arg))
		default:
			pos = append(pos, arg)
		}
	}

	if len(pos) > 1 {
		return sessionStartOpts{}, usageError(errors.New("用法錯誤：lionkey session start [30m|2h|4h] --services a,b [--write] [--api URL]"))
	}
	if len(pos) == 1 {
		dur, ok := workSessionDurationForToken(pos[0])
		if !ok {
			return sessionStartOpts{}, usageError(fmt.Errorf("用法錯誤：不支援的時長 %q（僅支援 30m、2h、4h）", pos[0]))
		}
		opts.DurationToken = pos[0]
		opts.Duration = dur
	}

	if len(opts.Services) == 0 {
		return sessionStartOpts{}, usageError(errors.New("用法錯誤：請用 --services 指定服務，例如 --services cloudflare,supabase"))
	}
	sort.Strings(opts.Services)
	if len(opts.Services) > workSessionMaxServices {
		return sessionStartOpts{}, usageError(fmt.Errorf("用法錯誤：單次開工核准最多指定 %d 個服務", workSessionMaxServices))
	}

	return opts, nil
}

func parseSessionAPIArgs(subcmd string, args []string) (string, error) {
	var api string
	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch {
		case arg == "--api":
			if i+1 >= len(args) || args[i+1] == "" {
				return "", usageError(errors.New("用法錯誤：--api 需要指定網址"))
			}
			api = args[i+1]
			i++
		case strings.HasPrefix(arg, "--api="):
			api = strings.TrimPrefix(arg, "--api=")
			if api == "" {
				return "", usageError(errors.New("用法錯誤：--api 需要指定網址"))
			}
		default:
			return "", usageError(fmt.Errorf("用法錯誤：lionkey session %s [--api URL]", subcmd))
		}
	}
	return api, nil
}

func requestWorkSession(ctx context.Context, d workSessionDeps, opts sessionStartOpts, out io.Writer) (workSession, error) {
	if out == nil {
		out = io.Discard
	}
	dur, ok := workSessionDurationForToken(opts.DurationToken)
	if !ok {
		return workSession{}, fmt.Errorf("invalid session duration %q", opts.DurationToken)
	}
	services := append([]string(nil), opts.Services...)
	sort.Strings(services)
	if !validWorkSessionServices(services) {
		return workSession{}, errors.New("invalid session services")
	}
	if d.StateDir == "" || d.Trust.VaultID == "" || d.Trust.RPID == "" || d.MachineID == "" {
		return workSession{}, errors.New("session approval missing trust state")
	}
	if d.RequestUse == nil || d.UseStatus == nil || d.ClaimUse == nil || d.RecordSession == nil {
		return workSession{}, errors.New("session approval missing client callbacks")
	}

	sleepFn := d.Sleep
	if sleepFn == nil {
		sleepFn = sleepWithContext
	}
	randReader := d.Rand
	if randReader == nil {
		randReader = rand.Reader
	}
	notify := d.Notify
	if notify == nil {
		notify = notifyApprovalViaAgent
	}

	var sidBytes [16]byte
	if _, err := io.ReadFull(randReader, sidBytes[:]); err != nil {
		return workSession{}, fmt.Errorf("read session id: %w", err)
	}
	sessionID := hex.EncodeToString(sidBytes[:])

	var nonce [16]byte
	if _, err := io.ReadFull(randReader, nonce[:]); err != nil {
		return workSession{}, fmt.Errorf("read nonce: %w", err)
	}

	actions := []string{"read"}
	if opts.Write {
		actions = []string{"read", "write"}
	}

	issuedMS := d.now().UnixMilli()
	expiresMS := issuedMS + proxyUseLifetimeMS
	untilMS := issuedMS + int64(dur/time.Millisecond)

	paramsJSON, err := json.Marshal(workSessionUseParams{
		SessionID: sessionID,
		Services:  services,
		Actions:   actions,
		Until:     untilMS,
	})
	if err != nil {
		return workSession{}, err
	}
	if len(paramsJSON) > workSessionMaxParamsBytes {
		return workSession{}, errors.New("session params exceed maximum size")
	}

	summaryText := workSessionSummary(opts.DurationToken, services, actions)

	fields := map[string]string{
		"vault":   d.Trust.VaultID,
		"rp":      d.Trust.RPID,
		"machine": d.MachineID,
		"mode":    workSessionMode,
		"cap":     workSessionCapability,
		"tmpl":    workSessionTemplateHash(),
		"host":    workSessionHost,
		"items":   "session=" + opts.DurationToken,
		"params":  base64.RawURLEncoding.EncodeToString(paramsJSON),
		"summary": base64.RawURLEncoding.EncodeToString([]byte(summaryText)),
		"trust":   "0",
		"issued":  strconv.FormatInt(issuedMS, 10),
		"expires": strconv.FormatInt(expiresMS, 10),
		"nonce":   core.EncodeBase64(nonce[:]),
	}
	text, err := core.BuildCanonical(useCanonicalHeader, fields)
	if err != nil {
		return workSession{}, fmt.Errorf("build session use canonical: %w", err)
	}

	reqResp, err := d.RequestUse(ctx, text)
	if err != nil {
		return workSession{}, err
	}
	if reqResp.ApprovalID == "" {
		return workSession{}, errors.New("request use returned empty approval id")
	}

	approvalID := reqResp.ApprovalID
	go func() {
		nctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
		defer cancel()
		_ = notify(nctx, approvalID, summaryText)
	}()

	_, _ = fmt.Fprintf(out, "請用手機打開這個連結，確認開工核准：\n  %s\n", reqResp.URL)

	for {
		if d.now().UnixMilli() >= expiresMS {
			return workSession{}, errors.New("phone session approval timed out")
		}
		status, err := d.UseStatus(ctx, approvalID)
		if err != nil {
			return workSession{}, err
		}

		switch status.State {
		case "approved":
			assertion := core.Assertion{
				CredentialID:      status.CredentialID,
				AuthenticatorData: status.AuthenticatorData,
				ClientDataJSON:    status.ClientDataJSON,
				Signature:         status.Signature,
			}
			if _, err := verifyUseApproval(d.Trust, d.MachineID, text, assertion, d.now().UnixMilli()); err != nil {
				return workSession{}, err
			}
			if err := d.ClaimUse(ctx, approvalID); err != nil {
				return workSession{}, err
			}
			if err := d.RecordSession(ctx, approvalID, text); err != nil {
				return workSession{}, err
			}

			recordPath, err := workSessionRecordPath(d.StateDir, sessionID)
			if err != nil {
				return workSession{}, err
			}
			recordBytes, err := json.Marshal(tierSignedRecord{
				Text: text,
				Assertion: tierAssertionRecord{
					CredentialID:      assertion.CredentialID,
					AuthenticatorData: assertion.AuthenticatorData,
					ClientDataJSON:    assertion.ClientDataJSON,
					Signature:         assertion.Signature,
				},
			})
			if err != nil {
				return workSession{}, err
			}
			if err := writeTierFile(recordPath, recordBytes); err != nil {
				return workSession{}, err
			}
			_, _ = fmt.Fprintf(out, "開工核准已生效，到 %s 為止。\n", time.UnixMilli(untilMS).Local().Format("15:04"))
			return workSession{
				SessionID: sessionID,
				Services:  services,
				Actions:   actions,
				IssuedMS:  issuedMS,
				UntilMS:   untilMS,
				TextHash:  workSessionSHA256Hex(text),
				Path:      recordPath,
			}, nil
		case "pending":
			if err := sleepFn(ctx, proxyUsePollInterval); err != nil {
				return workSession{}, err
			}
		case "expired", "claimed":
			return workSession{}, fmt.Errorf("use approval %s", status.State)
		default:
			return workSession{}, fmt.Errorf("unexpected use approval state %q", status.State)
		}
	}
}

func listWorkSessions(ctx context.Context, d workSessionDeps, out io.Writer) error {
	if out == nil {
		out = io.Discard
	}
	paths, err := listWorkSessionFiles(d.StateDir)
	if err != nil {
		return err
	}

	var active []workSession
	for _, p := range paths {
		if ws, ok := verifyWorkSession(ctx, d, p); ok {
			active = append(active, ws)
		}
	}
	if len(active) == 0 {
		_, _ = fmt.Fprintln(out, "目前沒有開工核准。")
		return nil
	}

	sort.Slice(active, func(i, j int) bool {
		if active[i].UntilMS != active[j].UntilMS {
			return active[i].UntilMS < active[j].UntilMS
		}
		return active[i].SessionID < active[j].SessionID
	})

	for _, ws := range active {
		actionLabel := "讀取"
		if ws.hasWrite() {
			actionLabel = "讀取與寫入"
		}
		_, _ = fmt.Fprintf(out, "%s 到期｜%s｜%s\n",
			time.UnixMilli(ws.UntilMS).Local().Format("15:04"),
			strings.Join(ws.Services, "、"),
			actionLabel,
		)
	}
	return nil
}

func endWorkSessions(ctx context.Context, d workSessionDeps, out io.Writer) error {
	if out == nil {
		out = io.Discard
	}
	if d.RevokeSession == nil {
		return errors.New("missing revoke callback")
	}

	paths, err := listWorkSessionFiles(d.StateDir)
	if err != nil {
		return err
	}

	ended := 0
	var errs []error
	for _, p := range paths {
		raw, readErr := os.ReadFile(p)
		if readErr != nil {
			_, _ = fmt.Fprintf(out, "撤銷失敗（保留檔案 %s）：%v\n", filepath.Base(p), readErr)
			errs = append(errs, readErr)
			continue
		}
		var rec tierSignedRecord
		if unmarshalErr := json.Unmarshal(raw, &rec); unmarshalErr != nil {
			_, _ = fmt.Fprintf(out, "撤銷失敗（保留檔案 %s）：%v\n", filepath.Base(p), unmarshalErr)
			errs = append(errs, unmarshalErr)
			continue
		}
		if rec.Text == "" {
			missingErr := errors.New("session record missing canonical text")
			_, _ = fmt.Fprintf(out, "撤銷失敗（保留檔案 %s）：%v\n", filepath.Base(p), missingErr)
			errs = append(errs, missingErr)
			continue
		}
		if revokeErr := d.RevokeSession(ctx, workSessionSHA256Hex(rec.Text)); revokeErr != nil {
			_, _ = fmt.Fprintf(out, "撤銷失敗（保留檔案 %s）：%v\n", filepath.Base(p), revokeErr)
			errs = append(errs, revokeErr)
			continue
		}
		if rmErr := os.Remove(p); rmErr != nil && !errors.Is(rmErr, os.ErrNotExist) {
			_, _ = fmt.Fprintf(out, "刪除檔案失敗（%s）：%v\n", filepath.Base(p), rmErr)
			errs = append(errs, rmErr)
			continue
		}
		ended++
	}

	_, _ = fmt.Fprintf(out, "已結束 %d 個開工核准。\n", ended)
	return errors.Join(errs...)
}

func loadWorkSessionDeps(ctx context.Context, api string) (workSessionDeps, error) {
	dir, device, err := findProxyDevice()
	if err != nil {
		return workSessionDeps{}, err
	}
	snap, err := loadMachineSnapshotV3(ctx, dir, device, api)
	if err != nil {
		return workSessionDeps{}, err
	}
	if snap.httpClient == nil || snap.device.DeviceID == "" || snap.trust.VaultID == "" {
		return workSessionDeps{}, errors.New("machine snapshot incomplete")
	}
	sDir, err := stateDir()
	if err != nil {
		return workSessionDeps{}, err
	}
	return workSessionDeps{
		StateDir:      sDir,
		Trust:         snap.trust,
		MachineID:     snap.device.DeviceID,
		SessionStatus: snap.httpClient.SessionStatus,
		RecordSession: snap.httpClient.RecordSession,
		RevokeSession: snap.httpClient.RevokeSession,
		RequestUse:    snap.httpClient.RequestUse,
		UseStatus:     snap.httpClient.UseStatus,
		ClaimUse:      snap.httpClient.ClaimUse,
		Notify:        notifyApprovalViaAgent,
		Sleep:         sleepWithContext,
		Rand:          rand.Reader,
	}, nil
}

func runSession(args []string, out io.Writer) error {
	if len(args) == 0 {
		return usageError(errors.New("用法錯誤：lionkey session <start|list|end> [options]"))
	}
	switch args[0] {
	case "start":
		opts, err := parseSessionStartArgs(args[1:])
		if err != nil {
			return err
		}
		ctx := context.Background()
		deps, err := loadWorkSessionDeps(ctx, opts.API)
		if err != nil {
			return err
		}
		_, err = requestWorkSession(ctx, deps, opts, out)
		return err
	case "list":
		api, err := parseSessionAPIArgs("list", args[1:])
		if err != nil {
			return err
		}
		ctx := context.Background()
		deps, err := loadWorkSessionDeps(ctx, api)
		if err != nil {
			return err
		}
		return listWorkSessions(ctx, deps, out)
	case "end":
		api, err := parseSessionAPIArgs("end", args[1:])
		if err != nil {
			return err
		}
		ctx := context.Background()
		deps, err := loadWorkSessionDeps(ctx, api)
		if err != nil {
			return err
		}
		return endWorkSessions(ctx, deps, out)
	default:
		return usageError(fmt.Errorf("用法錯誤：不支援的 session 子指令 %q（可用：start、list、end）", args[0]))
	}
}
