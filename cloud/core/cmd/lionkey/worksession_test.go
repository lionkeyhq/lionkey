package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	core "lionkey.com.tw/core"
	"lionkey.com.tw/core/client"
)

type workSessionTestFixture struct {
	deps   workSessionDeps
	cose   []byte
	credID string
	nowMS  *int64
}

func newWorkSessionTestFixture(t *testing.T) workSessionTestFixture {
	t.Helper()
	tfx := newTierTestFixture(t)

	now := fxNowMS
	deps := workSessionDeps{
		StateDir:  t.TempDir(),
		Trust:     tfx.deps.Trust,
		MachineID: tfx.deps.MachineID,
		SessionStatus: func(context.Context, string) (bool, error) {
			return true, nil
		},
		RecordSession: func(context.Context, string, string) error {
			return nil
		},
		RevokeSession: func(context.Context, string) error {
			return nil
		},
		Notify: func(context.Context, string, string) error { return nil },
		Now:    func() time.Time { return time.UnixMilli(now) },
		Sleep:  func(context.Context, time.Duration) error { return nil },
	}
	return workSessionTestFixture{
		deps:   deps,
		cose:   tfx.cose,
		credID: tfx.credID,
		nowMS:  &now,
	}
}

type signedWorkSessionTestOpts struct {
	fileSessionID  string
	paramSessionID string
	services       []string
	actions        []string
	issuedMS       int64
	untilMS        int64
	items          string
	mode           string
	cap            string
	tmpl           string
	forgeSigSuffix string
	rawParamsJSON  string
}

func writeSignedWorkSessionForTest(t *testing.T, fx workSessionTestFixture, opts signedWorkSessionTestOpts) (string, string) {
	t.Helper()

	if opts.paramSessionID == "" {
		opts.paramSessionID = strings.Repeat("a", 32)
	}
	if opts.fileSessionID == "" {
		opts.fileSessionID = opts.paramSessionID
	}
	if opts.services == nil {
		opts.services = []string{"cloudflare", "supabase"}
	}
	if opts.actions == nil {
		opts.actions = []string{"read"}
	}
	if opts.issuedMS == 0 {
		opts.issuedMS = *fx.nowMS - int64(5*time.Minute/time.Millisecond)
	}
	if opts.untilMS == 0 {
		opts.untilMS = opts.issuedMS + workSessionDur2hMS
	}

	var paramsJSON []byte
	var err error
	if opts.rawParamsJSON != "" {
		paramsJSON = []byte(opts.rawParamsJSON)
	} else {
		paramsJSON, err = json.Marshal(workSessionUseParams{
			SessionID: opts.paramSessionID,
			Services:  opts.services,
			Actions:   opts.actions,
			Until:     opts.untilMS,
		})
		if err != nil {
			t.Fatalf("marshal params: %v", err)
		}
	}

	items := opts.items
	if items == "" {
		if tok, ok := workSessionDurationTokenForMS(opts.untilMS - opts.issuedMS); ok {
			items = "session=" + tok
		} else {
			items = "session=2h"
		}
	}
	mode := opts.mode
	if mode == "" {
		mode = workSessionMode
	}
	capVal := opts.cap
	if capVal == "" {
		capVal = workSessionCapability
	}
	tmpl := opts.tmpl
	if tmpl == "" {
		tmpl = workSessionTemplateHash()
	}

	fields := map[string]string{
		"vault":   fx.deps.Trust.VaultID,
		"rp":      fx.deps.Trust.RPID,
		"machine": fx.deps.MachineID,
		"mode":    mode,
		"cap":     capVal,
		"tmpl":    tmpl,
		"host":    workSessionHost,
		"items":   items,
		"params":  base64.RawURLEncoding.EncodeToString(paramsJSON),
		"summary": base64.RawURLEncoding.EncodeToString([]byte(workSessionSummary("2h", opts.services, opts.actions))),
		"trust":   "0",
		"issued":  strconv.FormatInt(opts.issuedMS, 10),
		"expires": strconv.FormatInt(opts.issuedMS+proxyUseLifetimeMS, 10),
		"nonce":   core.EncodeBase64(bytes.Repeat([]byte{7}, 16)),
	}
	signedText, err := core.BuildCanonical(useCanonicalHeader, fields)
	if err != nil {
		t.Fatalf("BuildCanonical: %v", err)
	}
	sig := fakeSig(fx.cose, fx.deps.Trust.RPID, fx.deps.Trust.Origin, signedText+opts.forgeSigSuffix)

	raw, err := json.Marshal(tierSignedRecord{
		Text: signedText,
		Assertion: tierAssertionRecord{
			CredentialID:      fx.credID,
			AuthenticatorData: "auth",
			ClientDataJSON:    "client",
			Signature:         sig,
		},
	})
	if err != nil {
		t.Fatalf("marshal signed record: %v", err)
	}

	path := filepath.Join(fx.deps.StateDir, "sessions", opts.fileSessionID+".json")
	if err := writeTierFile(path, raw); err != nil {
		t.Fatalf("writeTierFile: %v", err)
	}
	return path, signedText
}

func TestVerifyWorkSessionValid(t *testing.T) {
	fx := newWorkSessionTestFixture(t)
	var gotHash string
	fx.deps.SessionStatus = func(_ context.Context, h string) (bool, error) {
		gotHash = h
		return true, nil
	}

	sid := "0123456789abcdef0123456789abcdef"
	path, text := writeSignedWorkSessionForTest(t, fx, signedWorkSessionTestOpts{
		paramSessionID: sid,
		services:       []string{"cloudflare", "supabase"},
		actions:        []string{"read", "write"},
	})

	ws, ok := verifyWorkSession(context.Background(), fx.deps, path)
	if !ok {
		t.Fatal("verifyWorkSession = false, want true")
	}
	if ws.SessionID != sid {
		t.Errorf("SessionID = %q, want %q", ws.SessionID, sid)
	}
	if gotHash != workSessionSHA256Hex(text) {
		t.Errorf("SessionStatus hash = %q, want %q", gotHash, workSessionSHA256Hex(text))
	}
	if !ws.hasWrite() {
		t.Error("hasWrite() = false, want true")
	}
}

func TestVerifyWorkSessionForgedSignature(t *testing.T) {
	fx := newWorkSessionTestFixture(t)
	statusCalled := false
	fx.deps.SessionStatus = func(context.Context, string) (bool, error) {
		statusCalled = true
		return true, nil
	}

	path, _ := writeSignedWorkSessionForTest(t, fx, signedWorkSessionTestOpts{
		forgeSigSuffix: "tampered",
	})
	if _, ok := verifyWorkSession(context.Background(), fx.deps, path); ok {
		t.Fatal("forged signature verified, want false")
	}
	if statusCalled {
		t.Error("SessionStatus should not be called when signature fails")
	}
}

func TestVerifyWorkSessionOtherMode(t *testing.T) {
	fx := newWorkSessionTestFixture(t)
	statusCalled := false
	fx.deps.SessionStatus = func(context.Context, string) (bool, error) {
		statusCalled = true
		return true, nil
	}

	path, _ := writeSignedWorkSessionForTest(t, fx, signedWorkSessionTestOpts{
		mode: mountMode,
	})
	if _, ok := verifyWorkSession(context.Background(), fx.deps, path); ok {
		t.Fatal("mount mode verified as work session, want false")
	}
	if statusCalled {
		t.Error("SessionStatus should not be called for wrong mode")
	}
}

func TestVerifyWorkSessionInvalidDuration(t *testing.T) {
	fx := newWorkSessionTestFixture(t)
	issued := *fx.nowMS - int64(time.Minute/time.Millisecond)
	path, _ := writeSignedWorkSessionForTest(t, fx, signedWorkSessionTestOpts{
		issuedMS: issued,
		untilMS:  issued + int64(3*time.Hour/time.Millisecond),
		items:    "session=3h",
	})
	if _, ok := verifyWorkSession(context.Background(), fx.deps, path); ok {
		t.Fatal("3h duration verified, want false")
	}
}

func TestVerifyWorkSessionExpired(t *testing.T) {
	fx := newWorkSessionTestFixture(t)
	issued := *fx.nowMS - workSessionDur2hMS - int64(time.Minute/time.Millisecond)
	path, _ := writeSignedWorkSessionForTest(t, fx, signedWorkSessionTestOpts{
		issuedMS: issued,
		untilMS:  issued + workSessionDur2hMS,
	})
	if _, ok := verifyWorkSession(context.Background(), fx.deps, path); ok {
		t.Fatal("expired session verified, want false")
	}
}

func TestVerifyWorkSessionSessionIDMismatch(t *testing.T) {
	fx := newWorkSessionTestFixture(t)
	path, _ := writeSignedWorkSessionForTest(t, fx, signedWorkSessionTestOpts{
		fileSessionID:  strings.Repeat("a", 32),
		paramSessionID: strings.Repeat("b", 32),
	})
	if _, ok := verifyWorkSession(context.Background(), fx.deps, path); ok {
		t.Fatal("mismatched session_id verified, want false")
	}
}

func TestVerifyWorkSessionUnknownParamsField(t *testing.T) {
	fx := newWorkSessionTestFixture(t)
	sid := strings.Repeat("d", 32)
	issued := *fx.nowMS - int64(time.Minute/time.Millisecond)
	until := issued + workSessionDur2hMS
	raw := `{"session_id":"` + sid + `","services":["cloudflare"],"actions":["read"],"until":` + strconv.FormatInt(until, 10) + `,"extra":1}`

	path, _ := writeSignedWorkSessionForTest(t, fx, signedWorkSessionTestOpts{
		fileSessionID:  sid,
		paramSessionID: sid,
		issuedMS:       issued,
		untilMS:        until,
		rawParamsJSON:  raw,
	})
	if _, ok := verifyWorkSession(context.Background(), fx.deps, path); ok {
		t.Fatal("unknown params field verified, want false")
	}
}

func TestVerifyWorkSessionInvalidServices(t *testing.T) {
	cases := []struct {
		name     string
		services []string
	}{
		{name: "unknown", services: []string{"not-a-provider"}},
		{name: "unsorted", services: []string{"supabase", "cloudflare"}},
		{name: "duplicate", services: []string{"cloudflare", "cloudflare"}},
		{name: "empty", services: []string{}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fx := newWorkSessionTestFixture(t)
			path, _ := writeSignedWorkSessionForTest(t, fx, signedWorkSessionTestOpts{
				services: tc.services,
			})
			if _, ok := verifyWorkSession(context.Background(), fx.deps, path); ok {
				t.Fatalf("services %v verified, want false", tc.services)
			}
		})
	}
}

func TestVerifyWorkSessionInvalidActions(t *testing.T) {
	cases := []struct {
		name    string
		actions []string
	}{
		{name: "write_only", actions: []string{"write"}},
		{name: "reversed", actions: []string{"write", "read"}},
		{name: "empty", actions: []string{}},
		{name: "delete", actions: []string{"read", "delete"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fx := newWorkSessionTestFixture(t)
			path, _ := writeSignedWorkSessionForTest(t, fx, signedWorkSessionTestOpts{
				actions: tc.actions,
			})
			if _, ok := verifyWorkSession(context.Background(), fx.deps, path); ok {
				t.Fatalf("actions %v verified, want false", tc.actions)
			}
		})
	}
}

func TestVerifyWorkSessionStatusInactiveOrError(t *testing.T) {
	t.Run("inactive", func(t *testing.T) {
		fx := newWorkSessionTestFixture(t)
		fx.deps.SessionStatus = func(context.Context, string) (bool, error) {
			return false, nil
		}
		path, _ := writeSignedWorkSessionForTest(t, fx, signedWorkSessionTestOpts{})
		if _, ok := verifyWorkSession(context.Background(), fx.deps, path); ok {
			t.Fatal("inactive session verified, want false")
		}
	})

	t.Run("error", func(t *testing.T) {
		fx := newWorkSessionTestFixture(t)
		fx.deps.SessionStatus = func(context.Context, string) (bool, error) {
			return false, errors.New("cloud unreachable")
		}
		path, _ := writeSignedWorkSessionForTest(t, fx, signedWorkSessionTestOpts{})
		if _, ok := verifyWorkSession(context.Background(), fx.deps, path); ok {
			t.Fatal("errored session verified, want false")
		}
	})
}

func TestWorkSessionCovers(t *testing.T) {
	fx := newWorkSessionTestFixture(t)
	var failStatus atomic.Bool
	fx.deps.SessionStatus = func(context.Context, string) (bool, error) {
		if failStatus.Load() {
			return false, errors.New("cloud offline")
		}
		return true, nil
	}

	issued := *fx.nowMS
	until := issued + workSessionDur30mMS
	writeSignedWorkSessionForTest(t, fx, signedWorkSessionTestOpts{
		services: []string{"cloudflare"},
		actions:  []string{"read"},
		issuedMS: issued,
		untilMS:  until,
	})

	tracker, ok := newWorkSessionTracker(context.Background(), fx.deps)
	if !ok {
		t.Fatal("newWorkSessionTracker = false, want true")
	}

	if !tracker.covers("cloudflare", "read") {
		t.Fatal("covers(cloudflare, read) = false, want true")
	}
	if tracker.covers("supabase", "read") {
		t.Fatal("covers(supabase, read) = true, want false for unlisted provider")
	}
	if tracker.covers("cloudflare", "write") {
		t.Fatal("covers(cloudflare, write) = true, want false for read-only grant")
	}

	// Pure staleness guard: advancing clock past 60s without a successful refresh must stop covering.
	*fx.nowMS = issued + workSessionMaxStaleAgeMS
	if tracker.covers("cloudflare", "read") {
		t.Fatal("covers = true when last refresh is >= 60s old, want false")
	}

	// Successful refresh restores coverage.
	tracker.refresh(context.Background())
	if !tracker.covers("cloudflare", "read") {
		t.Fatal("covers = false after successful refresh, want true")
	}

	// Cloud begins failing; refresh fails and advancing clock past 60s keeps it false.
	failStatus.Store(true)
	*fx.nowMS += int64(30 * time.Second / time.Millisecond)
	tracker.refresh(context.Background())
	if tracker.covers("cloudflare", "read") {
		t.Fatal("covers = true while cloud status is failing, want false")
	}
	*fx.nowMS += workSessionMaxStaleAgeMS
	tracker.refresh(context.Background())
	if tracker.covers("cloudflare", "read") {
		t.Fatal("covers = true after >60s of cloud failure, want false")
	}

	// Cloud recovers; next successful refresh restores coverage.
	failStatus.Store(false)
	tracker.refresh(context.Background())
	if !tracker.covers("cloudflare", "read") {
		t.Fatal("covers = false after cloud recovery refresh, want true")
	}

	// Refresh 10 s before until, then step to until: well inside the 60 s freshness window, so only the
	// expiry check itself can stop coverage.
	*fx.nowMS = until - 10_000
	tracker.refresh(context.Background())
	if !tracker.covers("cloudflare", "read") {
		t.Fatal("covers = false 10 s before until right after a refresh, want true")
	}
	*fx.nowMS = until
	if tracker.covers("cloudflare", "read") {
		t.Fatal("covers = true at until within the freshness window, want false")
	}

	// Advancing clock past until stops covering immediately.
	*fx.nowMS = until
	if tracker.covers("cloudflare", "read") {
		t.Fatal("covers = true at/after until, want false")
	}
}

func TestWorkSessionStartCanonicalAndWrite(t *testing.T) {
	fx := newWorkSessionTestFixture(t)
	var capturedText string
	var claimedID, recordedApprovalID, recordedText string

	fx.deps.Rand = bytes.NewReader(bytes.Repeat([]byte{0xab}, 64))
	fx.deps.RequestUse = func(_ context.Context, text string) (client.ApprovalRequestResponseV3, error) {
		capturedText = text
		return client.ApprovalRequestResponseV3{
			ApprovalID: "apv-session-1",
			URL:        "https://approve.example/apv-session-1",
		}, nil
	}
	fx.deps.UseStatus = func(_ context.Context, id string) (client.UseStatusV3, error) {
		if id != "apv-session-1" {
			t.Fatalf("unexpected approval id %q", id)
		}
		sig := fakeSig(fx.cose, fx.deps.Trust.RPID, fx.deps.Trust.Origin, capturedText)
		return client.UseStatusV3{
			State:             "approved",
			CredentialID:      fx.credID,
			AuthenticatorData: "auth",
			ClientDataJSON:    "client",
			Signature:         sig,
		}, nil
	}
	fx.deps.ClaimUse = func(_ context.Context, id string) error {
		claimedID = id
		return nil
	}
	fx.deps.RecordSession = func(_ context.Context, approvalID, text string) error {
		recordedApprovalID = approvalID
		recordedText = text
		return nil
	}

	opts, err := parseSessionStartArgs([]string{"--services", "supabase,cloudflare"})
	if err != nil {
		t.Fatalf("parseSessionStartArgs: %v", err)
	}

	var out bytes.Buffer
	ws, err := requestWorkSession(context.Background(), fx.deps, opts, &out)
	if err != nil {
		t.Fatalf("requestWorkSession: %v", err)
	}
	if claimedID != "apv-session-1" || recordedApprovalID != "apv-session-1" || recordedText != capturedText {
		t.Fatalf("claim/record mismatch: claimed=%q recordedID=%q textMatch=%v", claimedID, recordedApprovalID, recordedText == capturedText)
	}

	header, fields, err := core.ParseCanonical(capturedText)
	if err != nil {
		t.Fatalf("ParseCanonical: %v", err)
	}
	if header != useCanonicalHeader {
		t.Errorf("header = %q, want %q", header, useCanonicalHeader)
	}
	if fields["mode"] != workSessionMode {
		t.Errorf("mode = %q, want %q", fields["mode"], workSessionMode)
	}
	if fields["cap"] != workSessionCapability {
		t.Errorf("cap = %q, want %q", fields["cap"], workSessionCapability)
	}
	if fields["tmpl"] != workSessionTemplateHash() {
		t.Errorf("tmpl = %q, want %q", fields["tmpl"], workSessionTemplateHash())
	}
	if fields["host"] != workSessionHost {
		t.Errorf("host = %q, want %q", fields["host"], workSessionHost)
	}
	if fields["items"] != "session=2h" {
		t.Errorf("items = %q, want %q", fields["items"], "session=2h")
	}
	if fields["trust"] != "0" {
		t.Errorf("trust = %q, want 0", fields["trust"])
	}

	summaryBytes, err := base64.RawURLEncoding.DecodeString(fields["summary"])
	if err != nil {
		t.Fatalf("decode summary: %v", err)
	}
	wantSummary := "開工核准：2 小時 內，cloudflare、supabase 的讀取不用每次問（刪除、覆寫與敏感操作仍會問）"
	if string(summaryBytes) != wantSummary {
		t.Errorf("summary = %q, want %q", string(summaryBytes), wantSummary)
	}
	if len(summaryBytes) > workSessionMaxSummaryBytes {
		t.Errorf("summary length %d exceeds %d", len(summaryBytes), workSessionMaxSummaryBytes)
	}

	verified, ok := verifyWorkSession(context.Background(), fx.deps, ws.Path)
	if !ok {
		t.Fatal("written session file did not verify")
	}
	if verified.SessionID != ws.SessionID {
		t.Errorf("verified SessionID = %q, want %q", verified.SessionID, ws.SessionID)
	}
	info, err := os.Stat(ws.Path)
	if err != nil {
		t.Fatalf("stat session file: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Errorf("file perm = %o, want 600", info.Mode().Perm())
	}
	wantUntil := time.UnixMilli(ws.UntilMS).Local().Format("15:04")
	if !strings.Contains(out.String(), "開工核准已生效，到 "+wantUntil+" 為止。") {
		t.Errorf("output missing activation message: %q", out.String())
	}
}

func TestWorkSessionStartUsageErrors(t *testing.T) {
	t.Run("missing_services", func(t *testing.T) {
		var out bytes.Buffer
		err := runSession([]string{"start"}, &out)
		if err == nil {
			t.Fatal("expected usage error when --services is missing")
		}
		if !strings.Contains(err.Error(), "用法錯誤：請用 --services 指定服務，例如 --services cloudflare,supabase") {
			t.Errorf("unexpected error: %v", err)
		}
	})

	t.Run("duration_5h", func(t *testing.T) {
		var out bytes.Buffer
		err := runSession([]string{"start", "5h", "--services", "cloudflare"}, &out)
		if err == nil {
			t.Fatal("expected usage error for 5h duration")
		}
		if !strings.Contains(err.Error(), "用法錯誤") {
			t.Errorf("expected usage error prefix, got: %v", err)
		}
	})

	t.Run("unknown_service", func(t *testing.T) {
		if _, err := parseSessionStartArgs([]string{"--services", "nonexistent"}); err == nil {
			t.Fatal("expected usage error for unknown service")
		}
	})
}

func TestWorkSessionList(t *testing.T) {
	fx := newWorkSessionTestFixture(t)
	var emptyOut bytes.Buffer
	if err := listWorkSessions(context.Background(), fx.deps, &emptyOut); err != nil {
		t.Fatalf("listWorkSessions(empty): %v", err)
	}
	if strings.TrimSpace(emptyOut.String()) != "目前沒有開工核准。" {
		t.Errorf("empty list output = %q", emptyOut.String())
	}

	issued := *fx.nowMS
	writeSignedWorkSessionForTest(t, fx, signedWorkSessionTestOpts{
		paramSessionID: strings.Repeat("1", 32),
		services:       []string{"cloudflare", "supabase"},
		actions:        []string{"read", "write"},
		issuedMS:       issued,
		untilMS:        issued + workSessionDur2hMS,
	})

	var out bytes.Buffer
	if err := listWorkSessions(context.Background(), fx.deps, &out); err != nil {
		t.Fatalf("listWorkSessions: %v", err)
	}
	wantLine := time.UnixMilli(issued+workSessionDur2hMS).Local().Format("15:04") + " 到期｜cloudflare、supabase｜讀取與寫入"
	if strings.TrimSpace(out.String()) != wantLine {
		t.Errorf("list output = %q, want %q", strings.TrimSpace(out.String()), wantLine)
	}
}

func TestWorkSessionEnd(t *testing.T) {
	t.Run("revokes_and_deletes_all", func(t *testing.T) {
		fx := newWorkSessionTestFixture(t)
		p1, text1 := writeSignedWorkSessionForTest(t, fx, signedWorkSessionTestOpts{
			paramSessionID: strings.Repeat("1", 32),
		})
		p2, text2 := writeSignedWorkSessionForTest(t, fx, signedWorkSessionTestOpts{
			paramSessionID: strings.Repeat("2", 32),
		})

		revoked := make(map[string]bool)
		fx.deps.RevokeSession = func(_ context.Context, h string) error {
			revoked[h] = true
			return nil
		}

		var out bytes.Buffer
		if err := endWorkSessions(context.Background(), fx.deps, &out); err != nil {
			t.Fatalf("endWorkSessions: %v", err)
		}
		if !revoked[workSessionSHA256Hex(text1)] || !revoked[workSessionSHA256Hex(text2)] {
			t.Errorf("missing expected revoked hashes: %v", revoked)
		}
		if _, err := os.Stat(p1); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("p1 still exists: %v", err)
		}
		if _, err := os.Stat(p2); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("p2 still exists: %v", err)
		}
		if !strings.Contains(out.String(), "已結束 2 個開工核准。") {
			t.Errorf("unexpected output: %q", out.String())
		}
	})

	t.Run("keeps_file_on_revoke_error", func(t *testing.T) {
		fx := newWorkSessionTestFixture(t)
		p1, text1 := writeSignedWorkSessionForTest(t, fx, signedWorkSessionTestOpts{
			paramSessionID: strings.Repeat("3", 32),
		})
		p2, _ := writeSignedWorkSessionForTest(t, fx, signedWorkSessionTestOpts{
			paramSessionID: strings.Repeat("4", 32),
		})
		failHash := workSessionSHA256Hex(text1)
		fx.deps.RevokeSession = func(_ context.Context, h string) error {
			if h == failHash {
				return errors.New("revoke network error")
			}
			return nil
		}

		var out bytes.Buffer
		err := endWorkSessions(context.Background(), fx.deps, &out)
		if err == nil {
			t.Fatal("expected error when one revoke fails")
		}
		if _, statErr := os.Stat(p1); statErr != nil {
			t.Errorf("p1 should be kept on revoke error, stat err: %v", statErr)
		}
		if _, statErr := os.Stat(p2); !errors.Is(statErr, os.ErrNotExist) {
			t.Errorf("p2 should be deleted after successful revoke, stat err: %v", statErr)
		}
		if !strings.Contains(out.String(), "已結束 1 個開工核准。") {
			t.Errorf("expected count 1 in output, got: %q", out.String())
		}
	})
}
