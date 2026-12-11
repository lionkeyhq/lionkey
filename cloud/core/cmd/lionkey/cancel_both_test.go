package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"testing"
	"time"

	core "lionkey.com.tw/core"
	"lionkey.com.tw/core/client"
)

// cancelAgentSetup is cancelSetup with the agent clock fixed at fxNowMS+60000.
func cancelAgentSetup(t *testing.T) (*vaultFixture, *fakeV3, string, client.Device, core.LogEntry, int64) {
	t.Helper()
	fx, s, dir, dev, rec := cancelSetup(t)
	now := fxNowMS + 60000
	setNow(t, now)
	return fx, s, dir, dev, rec, now
}

// confirmLocally records a human cancel confirmation for approval id in dir's state file.
func confirmLocally(t *testing.T, dir, id string, seq uint64) {
	t.Helper()
	store := client.NewFileStateStore(dir)
	state, err := store.Load()
	if err != nil {
		t.Fatalf("load state: %v", err)
	}
	if state.CancelConfirmed == nil {
		state.CancelConfirmed = map[string]uint64{}
	}
	state.CancelConfirmed[id] = seq
	if err := store.Save(state); err != nil {
		t.Fatalf("save state: %v", err)
	}
}

// confirmed returns dir's state.CancelConfirmed.
func confirmed(t *testing.T, dir string) map[string]uint64 {
	t.Helper()
	state, err := client.NewFileStateStore(dir).Load()
	if err != nil {
		t.Fatalf("load state: %v", err)
	}
	return state.CancelConfirmed
}

// cancelledOnServer applies s.fx.entries and reports whether rec is cancelled.
func cancelledOnServer(t *testing.T, s *fakeV3, rec core.LogEntry) bool {
	t.Helper()
	ts, err := core.ApplyLog(core.NewTrustState(), s.fx.entries, fakeVerifier{}, fxNowMS+core.RecoveryDelayMS)
	if err != nil {
		t.Fatalf("apply log: %v", err)
	}
	pr := ts.Recoveries[rec.Seq]
	return pr != nil && pr.Cancelled
}

func setCancelDuty(t *testing.T, fx *vaultFixture, s *fakeV3, rec core.LogEntry, id string) client.DutyApprovalV3 {
	t.Helper()
	row := dutyFor(fx, id, "cancel-recover", cancelText(fx, rec, fxNowMS+59000))
	s.duties.Approvals = []client.DutyApprovalV3{row}
	return row
}

func TestCancelRecoverAgentRefusesPasskeyAlone(t *testing.T) {
	fx, s, dir, dev, rec, _ := cancelAgentSetup(t)
	setCancelDuty(t, fx, s, rec, "apc1")
	p := &fakePrompter{gui: true}
	runAgentPass(t, dir, dev, fxNowMS+60000, p)
	if got := s.count("POST /v3/log"); got != 0 {
		t.Fatalf("log appends = %d, want 0", got)
	}
	if got := s.count("POST /v3/approvals/executed"); got != 0 {
		t.Fatalf("reports = %d, want 0", got)
	}
	if cancelledOnServer(t, s, rec) {
		t.Fatal("recovery cancelled on server; want not cancelled")
	}
}

func TestCancelRecoverAgentRefusesHumanAlone(t *testing.T) {
	fx, s, dir, dev, rec, _ := cancelAgentSetup(t)
	row := setCancelDuty(t, fx, s, rec, "apc1")
	row.Signature = core.EncodeBase64([]byte("forged-signature-bytes-000000000"))
	s.duties.Approvals = []client.DutyApprovalV3{row}
	confirmLocally(t, dir, "apc1", rec.Seq)
	p := &fakePrompter{gui: true}
	runAgentPass(t, dir, dev, fxNowMS+60000, p)
	if got := s.count("POST /v3/log"); got != 0 {
		t.Fatalf("log appends = %d, want 0", got)
	}
	if got := s.count("POST /v3/approvals/executed"); got != 1 {
		t.Fatalf("reports = %d, want 1", got)
	}
	result, reason := lastReport(t, s)
	if result != "rejected" {
		t.Fatalf("last report = %q, want rejected", result)
	}
	if reason == "" {
		t.Fatal("rejected report has empty reason")
	}
	if _, ok := confirmed(t, dir)["apc1"]; ok {
		t.Fatal("local confirmation was not removed")
	}
	if cancelledOnServer(t, s, rec) {
		t.Fatal("recovery cancelled on server; want not cancelled")
	}
}

func TestCancelRecoverAgentNeedsMatchingConfirmation(t *testing.T) {
	fx, s, dir, dev, rec, _ := cancelAgentSetup(t)
	setCancelDuty(t, fx, s, rec, "apc1")
	confirmLocally(t, dir, "other-id", rec.Seq)
	p := &fakePrompter{gui: true}
	runAgentPass(t, dir, dev, fxNowMS+60000, p)
	if got := s.count("POST /v3/log"); got != 0 {
		t.Fatalf("log appends = %d, want 0", got)
	}
	if got := s.count("POST /v3/approvals/executed"); got != 0 {
		t.Fatalf("reports = %d, want 0", got)
	}
	if cancelledOnServer(t, s, rec) {
		t.Fatal("recovery cancelled on server; want not cancelled")
	}
}

func TestCancelRecoverAgentWithBoth(t *testing.T) {
	fx, s, dir, dev, rec, _ := cancelAgentSetup(t)
	setCancelDuty(t, fx, s, rec, "apc1")
	confirmLocally(t, dir, "apc1", rec.Seq)
	p := &fakePrompter{gui: true}
	runAgentPass(t, dir, dev, fxNowMS+60000, p)
	if got := s.count("POST /v3/log"); got != 1 {
		t.Fatalf("log appends = %d, want 1", got)
	}
	entries := s.fx.entries
	if len(entries) == 0 {
		t.Fatal("no server log entries")
	}
	last := entries[len(entries)-1]
	if last.Type != "cancel-recover" {
		t.Fatalf("last entry type = %q, want cancel-recover", last.Type)
	}
	if last.Signer != "m1" {
		t.Fatalf("last entry signer = %q, want m1", last.Signer)
	}
	if !cancelledOnServer(t, s, rec) {
		t.Fatal("recovery not cancelled on server")
	}
	result, reason := lastReport(t, s)
	if result != "done" || reason != "" {
		t.Fatalf("last report = %q %q, want done", result, reason)
	}
	if _, ok := confirmed(t, dir)["apc1"]; ok {
		t.Fatal("local confirmation was not removed")
	}
}

func TestCancelRecoverAgentRejectsWrongSeq(t *testing.T) {
	fx, s, dir, dev, rec, _ := cancelAgentSetup(t)
	setCancelDuty(t, fx, s, rec, "apc1")
	confirmLocally(t, dir, "apc1", rec.Seq+5)
	p := &fakePrompter{gui: true}
	runAgentPass(t, dir, dev, fxNowMS+60000, p)
	if got := s.count("POST /v3/log"); got != 0 {
		t.Fatalf("log appends = %d, want 0", got)
	}
	result, reason := lastReport(t, s)
	if result != "rejected" || reason != "not_pending" {
		t.Fatalf("last report = %q %q, want rejected not_pending", result, reason)
	}
	if _, ok := confirmed(t, dir)["apc1"]; ok {
		t.Fatal("local confirmation was not removed")
	}
	if cancelledOnServer(t, s, rec) {
		t.Fatal("recovery cancelled on server; want not cancelled")
	}
}

func TestRecoveryCancelTimeoutLeavesConfirmationForAgent(t *testing.T) {
	fx, s, dir, dev, rec, _ := cancelAgentSetup(t)
	s.duties.Approvals = nil
	ctx := context.Background()
	var out bytes.Buffer
	clock := fxNowMS + 60000
	err := recoveryCancel(ctx, dir, dev, s.url(), &fakePrompter{gui: true, yesno: []bool{true}}, &out, recoverDeps{
		now:          func() time.Time { clock += 10; return time.UnixMilli(clock) },
		pollInterval: time.Millisecond,
		timeout:      20 * time.Millisecond,
	})
	if err == nil {
		t.Fatal("recoveryCancel returned nil error; want timeout error")
	}
	if !strings.Contains(out.String(), "背景程式會完成取消") {
		t.Fatalf("output missing agent hint: %q", out.String())
	}
	if got := confirmed(t, dir)["apc1"]; got != rec.Seq {
		t.Fatalf("confirmed[apc1] = %d, want %d", got, rec.Seq)
	}
	if got := s.count("POST /v3/log"); got != 0 {
		t.Fatalf("log appends = %d, want 0", got)
	}
	setCancelDuty(t, fx, s, rec, "apc1")
	setNow(t, fxNowMS+60000)
	p := &fakePrompter{gui: true}
	runAgentPass(t, dir, dev, fxNowMS+60000, p)
	if got := s.count("POST /v3/log"); got != 1 {
		t.Fatalf("log appends = %d, want 1", got)
	}
	if !cancelledOnServer(t, s, rec) {
		t.Fatal("recovery not cancelled on server")
	}
	if _, ok := confirmed(t, dir)["apc1"]; ok {
		t.Fatal("local confirmation was not removed")
	}
}

func TestRecoveryCancelDeclinedRecordsNothing(t *testing.T) {
	_, s, dir, dev, _, _ := cancelAgentSetup(t)
	s.duties.Approvals = nil
	ctx := context.Background()
	var out bytes.Buffer
	err := recoveryCancel(ctx, dir, dev, s.url(), &fakePrompter{gui: true, yesno: []bool{false}}, &out, recoverDeps{
		now:          func() time.Time { return time.UnixMilli(fxNowMS + 60000) },
		pollInterval: time.Millisecond,
		timeout:      20 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("recoveryCancel error: %v", err)
	}
	if got := s.count("POST /v3/requests"); got != 0 {
		t.Fatalf("requests = %d, want 0", got)
	}
	if m := confirmed(t, dir); len(m) != 0 {
		t.Fatalf("cancel confirmations = %v, want none", m)
	}
}

func TestRecoveryCancelForegroundWithBoth(t *testing.T) {
	fx, s, dir, dev, rec, _ := cancelAgentSetup(t)
	setCancelDuty(t, fx, s, rec, "apc1")
	ctx := context.Background()
	var out bytes.Buffer
	err := recoveryCancel(ctx, dir, dev, s.url(), &fakePrompter{gui: true, yesno: []bool{true}}, &out, recoverDeps{
		now:          func() time.Time { return time.UnixMilli(fxNowMS + 60000) },
		pollInterval: time.Millisecond,
		timeout:      5 * time.Second,
	})
	if err != nil {
		t.Fatalf("recoveryCancel error: %v", err)
	}
	if got := s.count("POST /v3/log"); got != 1 {
		t.Fatalf("log appends = %d, want 1", got)
	}
	if _, ok := confirmed(t, dir)["apc1"]; ok {
		t.Fatal("local confirmation was not removed")
	}
	if !strings.Contains(out.String(), "已經取消這次恢復。") {
		t.Fatalf("output missing cancel message: %q", out.String())
	}
	if !cancelledOnServer(t, s, rec) {
		t.Fatal("recovery not cancelled on server")
	}
}

// TestCheckCancelApprovalRefusals covers each refusal of checkCancelApproval directly.
func TestCheckCancelApprovalRefusals(t *testing.T) {
	useFakeVerifier(t)
	fx := newVaultFixture(t, "m1")
	rk := fx.setRecovery("m1")
	m3 := newTestDevice(t, "m3", "thief", "")
	rec := fx.recoverMachine(rk, m3, nil, fxNowMS)
	ts := fx.ts
	if r := ts.Recoveries[rec.Seq]; r == nil {
		ts2, err := core.ApplyLog(core.NewTrustState(), fx.entries, fakeVerifier{}, fxNowMS+60000)
		if err != nil {
			t.Fatal(err)
		}
		ts = ts2
	}
	now := fxNowMS + 60000
	text := func(over map[string]string) string {
		v := map[string]string{"vault": ts.VaultID, "rp": fxRP, "recover-seq": strconv.FormatUint(rec.Seq, 10), "machine": "m3", "issued": strconv.FormatInt(now-1000, 10), "nonce": fx.nextNonce()}
		for k, x := range over {
			v[k] = x
		}
		return fx.canonical("lionkey-cancel-recover-v1", v)
	}
	reason := func(err error) string {
		var rej *actionRejected
		if errors.As(err, &rej) {
			return rej.reason
		}
		return "not-rejected: " + fmt.Sprint(err)
	}
	empty := &client.State{}
	ok := dutyFor(fx, "a", "cancel-recover", text(nil))
	if _, _, err := checkCancelApproval(ts, empty, ok, rec.Seq, now); err != nil {
		t.Fatalf("valid row refused: %v", err)
	}
	cases := []struct {
		name string
		row  client.DutyApprovalV3
		seq  uint64
		now  int64
		st   *client.State
		want string
	}{
		{"other machine", dutyFor(fx, "a", "cancel-recover", text(map[string]string{"machine": "m1"})), rec.Seq, now, empty, "mismatch"},
		{"issued at effective", dutyFor(fx, "a", "cancel-recover", text(map[string]string{"issued": strconv.FormatInt(fxNowMS+core.RecoveryDelayMS, 10)})), rec.Seq, fxNowMS + core.RecoveryDelayMS - 1, empty, "stale"},
		{"too old", dutyFor(fx, "a", "cancel-recover", text(map[string]string{"issued": strconv.FormatInt(now-25*3600*1000, 10)})), rec.Seq, now, empty, "stale"},
		{"future", dutyFor(fx, "a", "cancel-recover", text(map[string]string{"issued": strconv.FormatInt(now+6*60*1000, 10)})), rec.Seq, now, empty, "stale"},
		{"after effective", ok, rec.Seq, fxNowMS + core.RecoveryDelayMS, empty, "not_pending"},
		{"replay", ok, rec.Seq, now, &client.State{SeenNonces: map[string]int64{mustField(t, ok.Text, "nonce"): now}}, "replay"},
		{"wrong kind", func() client.DutyApprovalV3 { r := ok; r.Kind = "grant"; return r }(), rec.Seq, now, empty, "kind"},
	}
	for _, c := range cases {
		if _, _, err := checkCancelApproval(ts, c.st, c.row, c.seq, c.now); reason(err) != c.want {
			t.Errorf("%s: got %s, want %s", c.name, reason(err), c.want)
		}
	}
	cancelled := ts
	cancelled.Recoveries = map[uint64]*core.PendingRecovery{rec.Seq: {Seq: rec.Seq, Machine: "m3", Issued: fxNowMS, Effective: fxNowMS + core.RecoveryDelayMS, Cancelled: true}}
	if _, _, err := checkCancelApproval(cancelled, empty, ok, rec.Seq, now); reason(err) != "not_pending" {
		t.Errorf("cancelled recovery: got %s", reason(err))
	}
}

// mustField returns one field of a canonical text.
func mustField(t *testing.T, text, key string) string {
	t.Helper()
	_, f, err := core.ParseCanonical(text)
	if err != nil {
		t.Fatal(err)
	}
	return f[key]
}
