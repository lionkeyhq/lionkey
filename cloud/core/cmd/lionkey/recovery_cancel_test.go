package main

import (
	"bytes"
	"context"
	"errors"
	"strconv"
	"strings"
	"testing"
	"time"

	core "lionkey.com.tw/core"
	"lionkey.com.tw/core/client"
)

// cancelDeps returns the recoverDeps used by the cancel tests.
func cancelDeps() recoverDeps {
	return recoverDeps{now: func() time.Time { return time.UnixMilli(fxNowMS + 60000) }, pollInterval: time.Millisecond, timeout: 2 * time.Second}
}

// cancelSetup builds a fixture with a pending recovery and an enrolled member m1.
func cancelSetup(t *testing.T) (*vaultFixture, *fakeV3, string, client.Device, core.LogEntry) {
	useFakeVerifier(t)
	fx := newVaultFixture(t, "m1")
	rk := fx.setRecovery("m1")
	m3 := newTestDevice(t, "m3", "thief", "")
	rec := fx.recoverMachine(rk, m3, nil, fxNowMS)
	s := newFakeV3(t, fx)
	s.reqResp = client.ApprovalRequestResponseV3{ApprovalID: "apc1", URL: "https://app.test/#/a/apc1"}
	dir, dev := installMember(t, s, "m1")
	return fx, s, dir, dev, rec
}

// cancelText builds the canonical cancel-recover text for rec.
func cancelText(fx *vaultFixture, rec core.LogEntry, issued int64) string {
	return fx.canonical("lionkey-cancel-recover-v1", map[string]string{
		"vault":       fx.ts.VaultID,
		"rp":          fxRP,
		"recover-seq": strconv.FormatUint(rec.Seq, 10),
		"machine":     "m3",
		"issued":      strconv.FormatInt(issued, 10),
		"nonce":       fx.nextNonce(),
	})
}

// TestRecoveryCancelNeedsHuman covers flag refusal, missing human, and declining.
func TestRecoveryCancelNeedsHuman(t *testing.T) {
	_, s, dir, dev, _ := cancelSetup(t)

	var out bytes.Buffer
	err := runRecovery([]string{"cancel", "--yes"}, strings.NewReader(""), &out)
	if err == nil || classifyError(err) != exitUsage {
		t.Fatalf("runRecovery(--yes) err = %v, want exitUsage", err)
	}

	p := &fakePrompter{noHuman: true}
	err = recoveryCancel(context.Background(), dir, dev, s.url(), p, &out, cancelDeps())
	if !errors.Is(err, errNoHuman) {
		t.Fatalf("recoveryCancel err = %v, want errNoHuman", err)
	}
	if got := s.count("POST /v3/requests"); got != 0 {
		t.Fatalf("requests = %d, want 0", got)
	}
	if got := s.count("POST /v3/log"); got != 0 {
		t.Fatalf("log appends = %d, want 0", got)
	}

	out.Reset()
	p = &fakePrompter{gui: true, yesno: []bool{false}}
	if err := recoveryCancel(context.Background(), dir, dev, s.url(), p, &out, cancelDeps()); err != nil {
		t.Fatalf("recoveryCancel(decline) err = %v, want nil", err)
	}
	if !strings.Contains(out.String(), "沒有取消") {
		t.Fatalf("output missing 沒有取消: %q", out.String())
	}
	if got := s.count("POST /v3/requests"); got != 0 {
		t.Fatalf("requests = %d, want 0", got)
	}
	if got := s.count("POST /v3/log"); got != 0 {
		t.Fatalf("log appends = %d, want 0", got)
	}
}

// TestRecoveryCancelAppendsAfterApproval verifies the happy path end to end.
func TestRecoveryCancelAppendsAfterApproval(t *testing.T) {
	fx, s, dir, dev, rec := cancelSetup(t)
	p := &fakePrompter{gui: true, yesno: []bool{true}}
	text := cancelText(fx, rec, fxNowMS+59000)
	s.duties.Approvals = []client.DutyApprovalV3{dutyFor(fx, "apc1", "cancel-recover", text)}

	var out bytes.Buffer
	if err := recoveryCancel(context.Background(), dir, dev, s.url(), p, &out, cancelDeps()); err != nil {
		t.Fatalf("recoveryCancel err = %v, want nil", err)
	}

	var req struct {
		Kind       string `json:"kind"`
		RecoverSeq uint64 `json:"recover_seq"`
	}
	decodeJSON(t, s.body("POST /v3/requests", 0), &req)
	if req.Kind != "cancel-recover" || req.RecoverSeq != rec.Seq {
		t.Fatalf("request = %+v, want cancel-recover seq %d", req, rec.Seq)
	}

	if got := s.count("POST /v3/log"); got != 1 {
		t.Fatalf("log appends = %d, want 1", got)
	}
	last := s.fx.entries[len(s.fx.entries)-1]
	if last.Type != "cancel-recover" || last.Signer != "m1" {
		t.Fatalf("last entry = type %q signer %q, want cancel-recover by m1", last.Type, last.Signer)
	}

	ts, err := core.ApplyLog(core.NewTrustState(), s.fx.entries, fakeVerifier{}, fxNowMS+60000)
	if err != nil {
		t.Fatalf("ApplyLog err = %v", err)
	}
	if !ts.Recoveries[rec.Seq].Cancelled {
		t.Fatalf("recovery %d not cancelled", rec.Seq)
	}

	if got := s.count("POST /v3/approvals/executed"); got != 1 {
		t.Fatalf("executed reports = %d, want 1", got)
	}
	if !strings.Contains(out.String(), "https://app.test/#/a/apc1") {
		t.Fatalf("output missing approval link: %q", out.String())
	}
}

// TestRecoveryCancelNeedsPasskey ensures a forged assertion is rejected.
func TestRecoveryCancelNeedsPasskey(t *testing.T) {
	fx, s, dir, dev, rec := cancelSetup(t)
	p := &fakePrompter{gui: true, yesno: []bool{true}}
	text := cancelText(fx, rec, fxNowMS+59000)
	d := dutyFor(fx, "apc1", "cancel-recover", text)
	d.Signature = core.EncodeBase64([]byte("forged-signature-bytes-000000000"))
	s.duties.Approvals = []client.DutyApprovalV3{d}

	var out bytes.Buffer
	if err := recoveryCancel(context.Background(), dir, dev, s.url(), p, &out, cancelDeps()); err == nil {
		t.Fatal("recoveryCancel accepted a forged signature")
	}
	if got := s.count("POST /v3/log"); got != 0 {
		t.Fatalf("log appends = %d, want 0", got)
	}
}

// TestRecoveryCancelRejectsOtherRecoverySeq ensures a duty for a different recovery is refused.
func TestRecoveryCancelRejectsOtherRecoverySeq(t *testing.T) {
	fx, s, dir, dev, rec := cancelSetup(t)
	p := &fakePrompter{gui: true, yesno: []bool{true}}
	text := fx.canonical("lionkey-cancel-recover-v1", map[string]string{
		"vault":       fx.ts.VaultID,
		"rp":          fxRP,
		"recover-seq": strconv.FormatUint(rec.Seq+5, 10),
		"machine":     "m3",
		"issued":      strconv.FormatInt(fxNowMS+59000, 10),
		"nonce":       fx.nextNonce(),
	})
	s.duties.Approvals = []client.DutyApprovalV3{dutyFor(fx, "apc1", "cancel-recover", text)}

	var out bytes.Buffer
	if err := recoveryCancel(context.Background(), dir, dev, s.url(), p, &out, cancelDeps()); err == nil {
		t.Fatal("recoveryCancel accepted a foreign recover-seq")
	}
	if got := s.count("POST /v3/log"); got != 0 {
		t.Fatalf("log appends = %d, want 0", got)
	}
}

// TestRecoveryCancelNoPending verifies the no-pending-recovery refusal.
func TestRecoveryCancelNoPending(t *testing.T) {
	useFakeVerifier(t)
	fx := newVaultFixture(t, "m1")
	fx.setRecovery("m1")
	s := newFakeV3(t, fx)
	dir, dev := installMember(t, s, "m1")
	p := &fakePrompter{gui: true, yesno: []bool{true}}

	var out bytes.Buffer
	if err := recoveryCancel(context.Background(), dir, dev, s.url(), p, &out, cancelDeps()); err == nil {
		t.Fatal("recoveryCancel succeeded with no pending recovery")
	}
	if !strings.Contains(out.String(), "沒有等待中的恢復") {
		t.Fatalf("output missing 沒有等待中的恢復: %q", out.String())
	}
	if p.askedCount() != 0 {
		t.Fatalf("askedCount = %d, want 0", p.askedCount())
	}
}

func TestRecoveryCancelRejectsAreReported(t *testing.T) {
	deps := recoverDeps{now: func() time.Time { return time.UnixMilli(fxNowMS + 60000) }, pollInterval: time.Millisecond, timeout: 2 * time.Second}
	t.Run("forged signature", func(t *testing.T) {
		fx, s, dir, dev, rec := cancelSetup(t)
		p := &fakePrompter{gui: true, yesno: []bool{true}}
		duty := dutyFor(fx, "apc1", "cancel-recover", cancelText(fx, rec, fxNowMS+59000))
		duty.Signature = core.EncodeBase64([]byte("forged-signature-bytes-000000000"))
		s.duties.Approvals = []client.DutyApprovalV3{duty}
		var out bytes.Buffer
		if err := recoveryCancel(context.Background(), dir, dev, s.url(), p, &out, deps); err == nil {
			t.Fatal("expected recoveryCancel to reject a forged assertion")
		}
		if n := s.count("POST /v3/log"); n != 0 {
			t.Fatalf("no log entry should be appended, got %d", n)
		}
		if n := s.count("POST /v3/approvals/executed"); n != 1 {
			t.Fatalf("expected exactly one rejection report, got %d", n)
		}
		var report map[string]string
		decodeJSON(t, s.body("POST /v3/approvals/executed", 0), &report)
		if report["result"] != "rejected" {
			t.Fatalf("report result = %q, want rejected", report["result"])
		}
	})
	t.Run("other recover-seq", func(t *testing.T) {
		fx, s, dir, dev, rec := cancelSetup(t)
		p := &fakePrompter{gui: true, yesno: []bool{true}}
		text := fx.canonical("lionkey-cancel-recover-v1", map[string]string{
			"vault":       fx.ts.VaultID,
			"rp":          fxRP,
			"recover-seq": strconv.FormatUint(rec.Seq+5, 10),
			"machine":     "m3",
			"issued":      strconv.FormatInt(fxNowMS+59000, 10),
			"nonce":       fx.nextNonce(),
		})
		duty := dutyFor(fx, "apc1", "cancel-recover", text)
		s.duties.Approvals = []client.DutyApprovalV3{duty}
		var out bytes.Buffer
		if err := recoveryCancel(context.Background(), dir, dev, s.url(), p, &out, deps); err == nil {
			t.Fatal("expected recoveryCancel to reject a mismatched recover-seq")
		}
		if n := s.count("POST /v3/log"); n != 0 {
			t.Fatalf("no log entry should be appended, got %d", n)
		}
		if n := s.count("POST /v3/approvals/executed"); n != 1 {
			t.Fatalf("expected exactly one rejection report, got %d", n)
		}
		var report map[string]string
		decodeJSON(t, s.body("POST /v3/approvals/executed", 0), &report)
		if report["result"] != "rejected" {
			t.Fatalf("report result = %q, want rejected", report["result"])
		}
	})
}

func TestRecoveryCancelRequestedSequence(t *testing.T) {
	_, s, dir, dev, rec := cancelSetup(t)
	p := &fakePrompter{gui: true, yesno: []bool{false}}
	var out bytes.Buffer
	if err := recoveryCancelSeq(context.Background(), dir, dev, s.url(), p, &out, cancelDeps(), rec.Seq+1); err == nil {
		t.Fatal("wrong sequence accepted")
	}
	if got := s.count("POST /v3/requests"); got != 0 {
		t.Fatalf("wrong sequence created %d requests", got)
	}
	if err := recoveryCancelSeq(context.Background(), dir, dev, s.url(), p, &out, cancelDeps(), rec.Seq); err != nil {
		t.Fatalf("valid pending sequence: %v", err)
	}
	if !strings.Contains(out.String(), "沒有取消") {
		t.Fatalf("valid sequence did not reach confirmation: %q", out.String())
	}
}
