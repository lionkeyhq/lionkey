package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	core "lionkey.com.tw/core"
	"lionkey.com.tw/core/client"
)

type tierTestFixture struct {
	deps   tierDeps
	cose   []byte
	credID string
}

func newTierTestFixture(t *testing.T) tierTestFixture {
	t.Helper()
	useFakeVerifier(t)

	cose := testCOSE(t)
	sum := sha256.Sum256(cose)
	credID := core.EncodeBase64(sum[:])

	ts := core.TrustState{
		VaultID:  strings.Repeat("a", 64),
		RPID:     "app.example.com",
		Origin:   fxOrigin,
		Passkeys: map[string][]byte{credID: cose},
	}

	now := fxNowMS
	deps := tierDeps{
		StateDir:  t.TempDir(),
		Trust:     ts,
		MachineID: "machine-1",
		TierSeq: func(context.Context, string) (uint64, error) {
			return 1, nil
		},
		Notify: func(context.Context, string, string) error { return nil },
		Now:    func() time.Time { return time.UnixMilli(now) },
		Sleep:  func(context.Context, time.Duration) error { return nil },
	}
	return tierTestFixture{
		deps:   deps,
		cose:   cose,
		credID: credID,
	}
}

func writeSignedTierForTest(t *testing.T, fx tierTestFixture, fileItemID, paramItemID, tierStr string, seq uint64, issuedMS int64, mutateParams string) {
	t.Helper()

	paramsJSON, err := json.Marshal(tierUseParams{
		Item: paramItemID,
		Tier: tierStr,
		Seq:  seq,
	})
	if err != nil {
		t.Fatalf("marshal params: %v", err)
	}

	fields := map[string]string{
		"vault":   fx.deps.Trust.VaultID,
		"rp":      fx.deps.Trust.RPID,
		"machine": fx.deps.MachineID,
		"mode":    tierMode,
		"cap":     tierCapability,
		"tmpl":    tierTemplateHash(),
		"host":    tierHost,
		"items":   paramItemID + "=alpha",
		"params":  base64.RawURLEncoding.EncodeToString(paramsJSON),
		"summary": base64.RawURLEncoding.EncodeToString([]byte("把金鑰「alpha」放寬為 小權限（自動放行讀寫）")),
		"trust":   "0",
		"issued":  strconv.FormatInt(issuedMS, 10),
		"expires": strconv.FormatInt(issuedMS+proxyUseLifetimeMS, 10),
		"nonce":   core.EncodeBase64(bytes.Repeat([]byte{7}, 16)),
	}
	signedText, err := core.BuildCanonical(useCanonicalHeader, fields)
	if err != nil {
		t.Fatalf("BuildCanonical: %v", err)
	}
	sig := fakeSig(fx.cose, fx.deps.Trust.RPID, fx.deps.Trust.Origin, signedText)

	storedText := signedText
	if mutateParams != "" {
		fields["params"] = base64.RawURLEncoding.EncodeToString([]byte(mutateParams))
		storedText, err = core.BuildCanonical(useCanonicalHeader, fields)
		if err != nil {
			t.Fatalf("BuildCanonical tampered: %v", err)
		}
	}

	raw, err := json.Marshal(tierSignedRecord{
		Text: storedText,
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

	path, err := tierSignedPath(fx.deps.StateDir, fileItemID)
	if err != nil {
		t.Fatalf("tierSignedPath: %v", err)
	}
	if err := writeTierFile(path, raw); err != nil {
		t.Fatalf("writeTierFile: %v", err)
	}
}

func TestEffectiveTierDefaultsNormal(t *testing.T) {
	fx := newTierTestFixture(t)
	if got := effectiveTier(context.Background(), fx.deps, "item-1"); got != tierNormal {
		t.Fatalf("effectiveTier = %v, want tierNormal", got)
	}
}

func TestEffectiveTierSignedLow(t *testing.T) {
	fx := newTierTestFixture(t)
	// Issued well in the past so the 5-minute window has already elapsed vs fx.deps.Now.
	pastIssued := fxNowMS - 24*time.Hour.Milliseconds()
	fx.deps.TierSeq = func(context.Context, string) (uint64, error) { return 5, nil }
	writeSignedTierForTest(t, fx, "item-1", "item-1", "low", 5, pastIssued, "")

	if got := effectiveTier(context.Background(), fx.deps, "item-1"); got != tierLow {
		t.Fatalf("effectiveTier = %v, want tierLow", got)
	}
}

func TestEffectiveTierReplayOldSeq(t *testing.T) {
	fx := newTierTestFixture(t)
	fx.deps.TierSeq = func(context.Context, string) (uint64, error) { return 5, nil }
	writeSignedTierForTest(t, fx, "item-1", "item-1", "low", 3, fxNowMS, "")

	if got := effectiveTier(context.Background(), fx.deps, "item-1"); got != tierStrict {
		t.Fatalf("effectiveTier = %v, want tierStrict for replayed old seq", got)
	}
}

func TestEffectiveTierTamperedFile(t *testing.T) {
	fx := newTierTestFixture(t)
	fx.deps.TierSeq = func(context.Context, string) (uint64, error) { return 1, nil }
	writeSignedTierForTest(t, fx, "item-1", "item-1", "normal", 1, fxNowMS, `{"item":"item-1","tier":"low","seq":1}`)

	if got := effectiveTier(context.Background(), fx.deps, "item-1"); got != tierStrict {
		t.Fatalf("effectiveTier = %v, want tierStrict for tampered params", got)
	}
}

func TestEffectiveTierForgedSignature(t *testing.T) {
	fx := newTierTestFixture(t)
	pastIssued := fxNowMS - 24*time.Hour.Milliseconds()
	fx.deps.TierSeq = func(context.Context, string) (uint64, error) { return 5, nil }
	writeSignedTierForTest(t, fx, "item-1", "item-1", "low", 5, pastIssued, "")

	path, err := tierSignedPath(fx.deps.StateDir, "item-1")
	if err != nil {
		t.Fatalf("tierSignedPath: %v", err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	var rec tierSignedRecord
	if err := json.Unmarshal(raw, &rec); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	// A well-formed record whose signature covers some other text (what an AI on the same account could write).
	rec.Assertion.Signature = fakeSig(fx.cose, fx.deps.Trust.RPID, fx.deps.Trust.Origin, rec.Text+"x")
	raw, err = json.Marshal(rec)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if err := writeTierFile(path, raw); err != nil {
		t.Fatalf("writeTierFile: %v", err)
	}

	if got := effectiveTier(context.Background(), fx.deps, "item-1"); got != tierStrict {
		t.Fatalf("effectiveTier = %v, want tierStrict for a signature over other text", got)
	}
}

func TestEffectiveTierCloudSeqErrorIsStrict(t *testing.T) {
	fx := newTierTestFixture(t)
	pastIssued := fxNowMS - 24*time.Hour.Milliseconds()
	fx.deps.TierSeq = func(context.Context, string) (uint64, error) { return 0, errors.New("offline") }
	writeSignedTierForTest(t, fx, "item-1", "item-1", "low", 5, pastIssued, "")

	if got := effectiveTier(context.Background(), fx.deps, "item-1"); got != tierStrict {
		t.Fatalf("effectiveTier = %v, want tierStrict when the cloud seq cannot be read", got)
	}
}

func TestEffectiveTierWrongItem(t *testing.T) {
	fx := newTierTestFixture(t)
	fx.deps.TierSeq = func(context.Context, string) (uint64, error) { return 1, nil }
	writeSignedTierForTest(t, fx, "item-1", "item-other", "low", 1, fxNowMS, "")

	if got := effectiveTier(context.Background(), fx.deps, "item-1"); got != tierStrict {
		t.Fatalf("effectiveTier = %v, want tierStrict for mismatched item", got)
	}
}

func TestEffectiveTierTightenWins(t *testing.T) {
	fx := newTierTestFixture(t)
	fx.deps.TierSeq = func(context.Context, string) (uint64, error) { return 2, nil }
	writeSignedTierForTest(t, fx, "item-1", "item-1", "low", 2, fxNowMS, "")

	tightenPath, err := tierTightenPath(fx.deps.StateDir, "item-1")
	if err != nil {
		t.Fatalf("tierTightenPath: %v", err)
	}
	if err := writeTierFile(tightenPath, []byte("strict")); err != nil {
		t.Fatalf("writeTierFile tighten: %v", err)
	}

	if got := effectiveTier(context.Background(), fx.deps, "item-1"); got != tierStrict {
		t.Fatalf("effectiveTier = %v, want tierStrict when tighten file says strict", got)
	}
}

func TestTierCommandTightenNoPhone(t *testing.T) {
	fx := newTierTestFixture(t)
	requestCalled := false
	fx.deps.RequestUse = func(context.Context, string) (client.ApprovalRequestResponseV3, error) {
		requestCalled = true
		return client.ApprovalRequestResponseV3{}, errors.New("should not request phone approval")
	}

	var out bytes.Buffer
	if err := setItemTier(context.Background(), fx.deps, "item-1", "alpha", tierStrict, &out); err != nil {
		t.Fatalf("setItemTier: %v", err)
	}
	if requestCalled {
		t.Fatal("RequestUse was called for tightening")
	}

	tightenPath, err := tierTightenPath(fx.deps.StateDir, "item-1")
	if err != nil {
		t.Fatalf("tierTightenPath: %v", err)
	}
	info, err := os.Stat(tightenPath)
	if err != nil {
		t.Fatalf("stat tighten file: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("tighten file mode = %o, want 0600", perm)
	}
	raw, err := os.ReadFile(tightenPath)
	if err != nil {
		t.Fatalf("read tighten file: %v", err)
	}
	if string(raw) != "strict" {
		t.Fatalf("tighten file content = %q, want %q", string(raw), "strict")
	}
	if effectiveTier(context.Background(), fx.deps, "item-1") != tierStrict {
		t.Fatal("effectiveTier did not become tierStrict after tightening")
	}
}

func TestTierCommandLoosenRequiresApproval(t *testing.T) {
	fx := newTierTestFixture(t)
	var cloudSeq uint64 = 4
	fx.deps.TierSeq = func(context.Context, string) (uint64, error) {
		return cloudSeq, nil
	}

	// Pre-existing tighten file (e.g. normal) should be removed upon successful loosening.
	tightenPath, err := tierTightenPath(fx.deps.StateDir, "item-1")
	if err != nil {
		t.Fatalf("tierTightenPath: %v", err)
	}
	if err := writeTierFile(tightenPath, []byte("normal")); err != nil {
		t.Fatalf("writeTierFile tighten: %v", err)
	}

	var requestedText string
	var statusPolls int
	var claimedID string
	var recordedItem, recordedApprovalID, recordedText string
	var recordedSeq uint64

	fx.deps.RequestUse = func(_ context.Context, text string) (client.ApprovalRequestResponseV3, error) {
		requestedText = text
		return client.ApprovalRequestResponseV3{
			ApprovalID: "apr-tier-1",
			URL:        "https://app.example.com/use/apr-tier-1",
		}, nil
	}
	fx.deps.UseStatus = func(_ context.Context, id string) (client.UseStatusV3, error) {
		if id != "apr-tier-1" {
			t.Fatalf("UseStatus id = %q, want apr-tier-1", id)
		}
		statusPolls++
		if statusPolls == 1 {
			return client.UseStatusV3{State: "pending"}, nil
		}
		return client.UseStatusV3{
			State:             "approved",
			CredentialID:      fx.credID,
			AuthenticatorData: "auth",
			ClientDataJSON:    "client",
			Signature:         fakeSig(fx.cose, fx.deps.Trust.RPID, fx.deps.Trust.Origin, requestedText),
		}, nil
	}
	fx.deps.ClaimUse = func(_ context.Context, id string) error {
		claimedID = id
		return nil
	}
	fx.deps.RecordTierSeq = func(_ context.Context, itemID, approvalID, text string, seq uint64) error {
		recordedItem = itemID
		recordedApprovalID = approvalID
		recordedText = text
		recordedSeq = seq
		cloudSeq = seq
		return nil
	}

	var out bytes.Buffer
	if err := setItemTier(context.Background(), fx.deps, "item-1", "alpha", tierLow, &out); err != nil {
		t.Fatalf("setItemTier: %v", err)
	}

	if requestedText == "" {
		t.Fatal("RequestUse was not called")
	}
	header, values, err := core.ParseCanonical(requestedText)
	if err != nil {
		t.Fatalf("ParseCanonical: %v", err)
	}
	if header != useCanonicalHeader || values["mode"] != tierMode || values["cap"] != tierCapability {
		t.Fatalf("unexpected canonical header/mode/cap: %q %+v", header, values)
	}
	paramsBytes, err := base64.RawURLEncoding.DecodeString(values["params"])
	if err != nil {
		t.Fatalf("decode params: %v", err)
	}
	var params tierUseParams
	if err := json.Unmarshal(paramsBytes, &params); err != nil {
		t.Fatalf("unmarshal params: %v", err)
	}
	if params.Item != "item-1" || params.Tier != "low" || params.Seq != 5 {
		t.Fatalf("unexpected params: %+v, want item=item-1 tier=low seq=5", params)
	}

	if claimedID != "apr-tier-1" {
		t.Fatalf("claimedID = %q, want apr-tier-1", claimedID)
	}
	if recordedItem != "item-1" || recordedApprovalID != "apr-tier-1" || recordedText != requestedText || recordedSeq != 5 {
		t.Fatalf("unexpected RecordTierSeq args: item=%q id=%q seq=%d", recordedItem, recordedApprovalID, recordedSeq)
	}

	signedPath := filepath.Join(fx.deps.StateDir, "tiers", "item-1.json")
	info, err := os.Stat(signedPath)
	if err != nil {
		t.Fatalf("stat signed tier file: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("signed tier file mode = %o, want 0600", perm)
	}
	raw, err := os.ReadFile(signedPath)
	if err != nil {
		t.Fatalf("read signed tier file: %v", err)
	}
	var saved tierSignedRecord
	if err := json.Unmarshal(raw, &saved); err != nil {
		t.Fatalf("unmarshal saved json: %v", err)
	}
	if saved.Text != requestedText || saved.Assertion.CredentialID != fx.credID || saved.Assertion.Signature == "" {
		t.Fatalf("unexpected saved record: %+v", saved)
	}
	if _, err := os.Stat(tightenPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("tighten file should have been removed, stat err = %v", err)
	}
	if !strings.Contains(out.String(), "已放寬") {
		t.Fatalf("expected output to contain 已放寬, got %q", out.String())
	}
	if got := effectiveTier(context.Background(), fx.deps, "item-1"); got != tierLow {
		t.Fatalf("effectiveTier after loosening = %v, want tierLow", got)
	}
}

func TestProxyTierSetupFailureIsStrict(t *testing.T) {
	orig := proxyTierSetup
	t.Cleanup(func() { proxyTierSetup = orig })

	proxyTierSetup = func(context.Context, string, []proxyBinding) (map[string]keyTier, error) {
		return nil, errors.New("tier setup unavailable")
	}

	bindings := []proxyBinding{
		{Provider: "openai", Label: "alpha", Tier: tierLow},
		{Provider: "anthropic", Label: "beta"},
	}
	var errBuf bytes.Buffer
	applyProxyTiers(context.Background(), "", bindings, &errBuf)

	for i, b := range bindings {
		if b.Tier != tierStrict {
			t.Fatalf("bindings[%d].Tier = %v, want tierStrict", i, b.Tier)
		}
	}
	if !strings.Contains(errBuf.String(), "lionkey：無法確認金鑰等級，這次一律每次詢問。") {
		t.Fatalf("unexpected stderr message: %q", errBuf.String())
	}
}

// A valid signature for a sequence the cloud never recorded (ahead of the cloud) must not count.
func TestEffectiveTierUnrecordedFutureSeqIsStrict(t *testing.T) {
	fx := newTierTestFixture(t)
	pastIssued := fxNowMS - 24*time.Hour.Milliseconds()
	fx.deps.TierSeq = func(context.Context, string) (uint64, error) { return 1, nil }
	writeSignedTierForTest(t, fx, "item-1", "item-1", "low", 2, pastIssued, "")
	if got := effectiveTier(context.Background(), fx.deps, "item-1"); got != tierStrict {
		t.Fatalf("effectiveTier = %v, want tierStrict for a seq the cloud has not recorded", got)
	}
}
