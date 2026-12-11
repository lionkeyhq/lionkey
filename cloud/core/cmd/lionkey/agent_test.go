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

// dutyFor builds a DutyApprovalV3 whose credential fields come from fx.assert(text).
func dutyFor(fx *vaultFixture, id, kind, text string) client.DutyApprovalV3 {
	a := fx.assert(text)
	return client.DutyApprovalV3{ID: id, Kind: kind, Text: text, CredentialID: a.CredentialID, AuthenticatorData: a.AuthenticatorData, ClientDataJSON: a.ClientDataJSON, Signature: a.Signature}
}

// agentSetup builds the standard two-machine fixture, fake server and installed member for agent tests.
func agentSetup(t *testing.T) (*vaultFixture, *fakeV3, string, client.Device, int64) {
	t.Helper()
	useFakeVerifier(t)
	fx := newVaultFixture(t, "m1")
	fx.setRecovery("m1")
	fx.enroll("m1", "m2", "second")
	s := newFakeV3(t, fx)
	dir, dev := installMember(t, s, "m1")
	now := fxNowMS + 60000
	setNow(t, now)
	s.sync.Items = []client.MachineItemV3{fxItem(t, fx, "m1", "m1", "m1", "i1", "1", "openai:api", []byte("sk-1"), nil)}
	return fx, s, dir, dev, now
}

// lastReport returns the result and reason of the most recent approval report.
func lastReport(t *testing.T, s *fakeV3) (result, reason string) {
	t.Helper()
	n := s.count("POST /v3/approvals/executed")
	var r struct {
		Result string `json:"result"`
		Reason string `json:"reason"`
	}
	decodeJSON(t, s.body("POST /v3/approvals/executed", n-1), &r)
	return r.Result, r.Reason
}

// num renders an int64 in decimal without pulling in strconv.
func num(n int64) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var b [24]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		b[i] = '-'
	}
	return string(b[i:])
}

// runAgent runs one agentPass call with the given duties and checks it returns nil.
func runAgentPass(t *testing.T, dir string, dev client.Device, now int64, p humanPrompter) *bytes.Buffer {
	t.Helper()
	var out bytes.Buffer
	if err := agentPass(context.Background(), dir, dev, "", &out, time.UnixMilli(now), p); err != nil {
		t.Fatalf("agentPass: %v", err)
	}
	return &out
}

// wantReport fails unless the latest report matches result and reason.
func wantReport(t *testing.T, s *fakeV3, result, reason string) {
	t.Helper()
	got, gotReason := lastReport(t, s)
	if got != result || gotReason != reason {
		t.Fatalf("report = %q %q, want %q %q", got, gotReason, result, reason)
	}
}

func TestAgentGrantUsesPinnedEncKey(t *testing.T) {
	fx, s, dir, dev, now := agentSetup(t)
	items := [][2]string{{"i1", "openai:api"}}
	s.duties.Approvals = []client.DutyApprovalV3{dutyFor(fx, "appr1", "grant", fx.grantText("m2", items, now-1000))}
	runAgentPass(t, dir, dev, now, nil)
	if n := s.count("POST /v3/grants"); n != 1 {
		t.Fatalf("grants posted = %d, want 1", n)
	}
	var g struct {
		ItemID     string  `json:"item_id"`
		Version    string  `json:"version"`
		DeviceID   string  `json:"device_id"`
		WrappedDEK string  `json:"wrapped_dek"`
		Sig        string  `json:"sig"`
		ApprovalID *string `json:"approval_id"`
	}
	decodeJSON(t, s.body("POST /v3/grants", 0), &g)
	if g.DeviceID != "m2" || g.ApprovalID == nil || *g.ApprovalID != "appr1" {
		t.Fatalf("grant body = %+v", g)
	}
	k2 := devKeys(t, fx.devices["m2"])
	dek, err := core.UnwrapForDevice(k2.EncryptionPrivate, g.WrappedDEK, "dek", "m2", "i1", "1")
	if err != nil {
		t.Fatalf("unwrap for m2: %v", err)
	}
	pt, err := core.OpenItem(dek, s.sync.Items[0].Ciphertext, "i1", "1")
	if err != nil || string(pt) != "sk-1" {
		t.Fatalf("open item: %v %q", err, pt)
	}
	k1 := devKeys(t, fx.devices["m1"])
	if err := core.VerifyGrant(k1.SigningPublic, "i1", "1", "m2", g.WrappedDEK, b64(t, g.Sig)); err != nil {
		t.Fatalf("verify grant sig: %v", err)
	}
	wantReport(t, s, "done", "")
}

func TestAgentRefusesUnpinnedTarget(t *testing.T) {
	fx, s, dir, dev, now := agentSetup(t)
	text := fx.canonical("lionkey-approval-v2", map[string]string{
		"requested_by": "m5",
		"kind":         "grant",
		"vault":        fx.ts.VaultID,
		"rp":           fxRP,
		"target":       "m9",
		"target-fp":    "0123456789abcdef",
		"target-words": core.JoinWords([]string{core.Word(0), core.Word(1), core.Word(2), core.Word(3)}),
		"items":        "i1=openai:api",
		"lasts":        "until-revoked",
		"issued":       num(now - 1000),
		"nonce":        fx.nextNonce(),
	})
	s.duties.Approvals = []client.DutyApprovalV3{dutyFor(fx, "appr1", "grant", text)}
	runAgentPass(t, dir, dev, now, nil)
	wantReport(t, s, "rejected", "unknown_target")
	if n := s.count("POST /v3/grants"); n != 0 {
		t.Fatalf("grants posted = %d, want 0", n)
	}
}

func TestAgentRefusesRevokedGrant(t *testing.T) {
	useFakeVerifier(t)
	fx := newVaultFixture(t, "m1")
	fx.setRecovery("m1")
	fx.enroll("m1", "m2", "second")
	fx.revokeGrant("m1", "m2", [][2]string{{"i1", "openai:api"}}, fxNowMS+60000)
	s := newFakeV3(t, fx)
	dir, dev := installMember(t, s, "m1")
	now := fxNowMS + 60000
	setNow(t, now)
	s.sync.Items = []client.MachineItemV3{fxItem(t, fx, "m1", "m1", "m1", "i1", "1", "openai:api", []byte("sk-1"), nil)}
	s.duties.Approvals = []client.DutyApprovalV3{dutyFor(fx, "appr1", "grant", fx.grantText("m2", [][2]string{{"i1", "openai:api"}}, now-1000))}
	runAgentPass(t, dir, dev, now, nil)
	wantReport(t, s, "rejected", "revoked_grant")
	if n := s.count("POST /v3/grants"); n != 0 {
		t.Fatalf("grants posted = %d, want 0", n)
	}
}

func TestAgentRejectsStaleAndReplay(t *testing.T) {
	fx, s, dir, dev, now := agentSetup(t)
	items := [][2]string{{"i1", "openai:api"}}
	setDuty := func(d client.DutyApprovalV3) {
		s.duties.Approvals = []client.DutyApprovalV3{d}
	}
	setDuty(dutyFor(fx, "apprS", "grant", fx.grantText("m2", items, now-25*60*60*1000)))
	runAgentPass(t, dir, dev, now, nil)
	wantReport(t, s, "rejected", "stale")
	fresh := dutyFor(fx, "appr2", "grant", fx.grantText("m2", items, now-1000))
	setDuty(fresh)
	runAgentPass(t, dir, dev, now, nil)
	wantReport(t, s, "done", "")
	if n := s.count("POST /v3/grants"); n != 1 {
		t.Fatalf("grants after first fresh pass = %d, want 1", n)
	}
	runAgentPass(t, dir, dev, now, nil)
	wantReport(t, s, "rejected", "replay")
	if n := s.count("POST /v3/grants"); n != 1 {
		t.Fatalf("grants after replay = %d, want 1", n)
	}
}

func TestAgentRejectsApprovalWithOldSnapshotLabel(t *testing.T) {
	fx, s, dir, dev, now := agentSetup(t)
	relabelEntry(fx, "m1", "i1", "openai:api", "openai:work")
	s.duties.Approvals = []client.DutyApprovalV3{dutyFor(fx, "appr-label", "grant", fx.grantText("m2", [][2]string{{"i1", "openai:api"}}, now-1000))}
	runAgentPass(t, dir, dev, now, nil)
	wantReport(t, s, "rejected", "label")
	if n := s.count("POST /v3/grants"); n != 0 {
		t.Fatalf("grants posted = %d, want 0", n)
	}
}

func TestAgentSelfGrantSetsAIAllowed(t *testing.T) {
	fx, s, dir, dev, now := agentSetup(t)
	s.duties.Approvals = []client.DutyApprovalV3{dutyFor(fx, "appr1", "grant", fx.grantText("m1", [][2]string{{"i1", "openai:api"}}, now-1000))}
	runAgentPass(t, dir, dev, now, nil)
	wantReport(t, s, "done", "")
	if n := s.count("POST /v3/grants"); n != 0 {
		t.Fatalf("grants posted = %d, want 0", n)
	}
	st, err := client.NewFileStateStore(dir).Load()
	if err != nil {
		t.Fatal(err)
	}
	if !st.AIAllowed["i1"] {
		t.Fatalf("AIAllowed[i1] = false, want true")
	}
}

func TestAgentRefusesCrossGrantWithoutKit(t *testing.T) {
	useFakeVerifier(t)
	fx := newVaultFixture(t, "m1")
	fx.setRecovery("m1")
	fx.enroll("m1", "m2", "second")
	ts := fx.ts.Clone()
	ts.RecoveryPub = nil
	now := time.UnixMilli(fxNowMS + 60000)
	items := [][2]string{{"i1", "openai:api"}}
	state := client.NewEnrollmentState("", false)
	cross := dutyFor(fx, "appr1", "grant", fx.grantText("m2", items, fxNowMS+59000))
	_, err := verifyApproval(ts, "m1", cross, &state, now)
	var ar *actionRejected
	if !errors.As(err, &ar) || ar.reason != "recovery_kit_required" {
		t.Fatalf("cross grant err = %v, want recovery_kit_required", err)
	}
	self := dutyFor(fx, "appr2", "grant", fx.grantText("m1", items, fxNowMS+59000))
	if _, err := verifyApproval(ts, "m1", self, &state, now); err != nil {
		t.Fatalf("self grant should be accepted, got %v", err)
	}
}

func TestAgentForkStops(t *testing.T) {
	_, s, dir, dev, now := agentSetup(t)
	s.fx.entries = s.fx.entries[:len(s.fx.entries)-1]
	var out bytes.Buffer
	err := agentPass(context.Background(), dir, dev, "", &out, time.UnixMilli(now), nil)
	var fork *client.ForkError
	if !errors.As(err, &fork) {
		t.Fatalf("err = %v, want *client.ForkError", err)
	}
	if n := s.count("GET /v3/machine/duties"); n != 0 {
		t.Fatalf("duties fetched %d times after fork, want 0", n)
	}
}

func TestAgentFillsRecoveryWrapsAfterSetRecovery(t *testing.T) {
	useFakeVerifier(t)
	fx := newVaultFixture(t, "m1")
	row := fxItem(t, fx, "m1", "m1", "m1", "i1", "1", "openai:api", []byte("sk-1"), nil)
	rk := fx.setRecovery("m1")
	s := newFakeV3(t, fx)
	dir, dev := installMember(t, s, "m1")
	now := fxNowMS + 60000
	setNow(t, now)
	s.sync.Items = []client.MachineItemV3{row}
	s.duties.RecoveryWrapsNeeded = []client.RecoveryWrapNeedV3{{ItemID: "i1", Version: "1"}}
	runAgentPass(t, dir, dev, now, nil)
	if n := s.count("POST /v3/items/recovery-wrap"); n != 1 {
		t.Fatalf("recovery wraps posted = %d, want 1", n)
	}
	var w struct {
		ItemID       string `json:"item_id"`
		Version      string `json:"version"`
		RecoveryWrap string `json:"recovery_wrap"`
	}
	decodeJSON(t, s.body("POST /v3/items/recovery-wrap", 0), &w)
	if w.ItemID != "i1" || w.Version != "1" {
		t.Fatalf("wrap body = %+v", w)
	}
	dek, err := core.UnwrapFromRecovery(rk.EncPriv, w.RecoveryWrap, "i1", "1")
	if err != nil {
		t.Fatalf("unwrap from recovery: %v", err)
	}
	pt, err := core.OpenItem(dek, row.Ciphertext, "i1", "1")
	if err != nil || string(pt) != "sk-1" {
		t.Fatalf("open item: %v %q", err, pt)
	}
}

func TestAgentNeverCancelsRecovery(t *testing.T) {
	useFakeVerifier(t)
	fx := newVaultFixture(t, "m1")
	rk := fx.setRecovery("m1")
	m3 := newTestDevice(t, "m3", "thief", "")
	fx.recoverMachine(rk, m3, nil, fxNowMS)
	s := newFakeV3(t, fx)
	dir, dev := installMember(t, s, "m1")
	now := fxNowMS + 60000
	setNow(t, now)
	p := &fakePrompter{gui: true}
	before := s.logLen()
	out := runAgentPass(t, dir, dev, now, p)
	if len(p.asked) != 1 || out.Len() != 0 || s.logLen() != before {
		t.Fatalf("unexpected dialog, output or log append: %q", out.String())
	}
	runAgentPass(t, dir, dev, now, p)
	if len(p.asked) != 1 {
		t.Fatalf("second pass dialog count = %d, want 1", len(p.asked))
	}
	s.duties.Approvals = []client.DutyApprovalV3{{ID: "apprC", Kind: "cancel-recover", Text: "whatever"}}
	runAgentPass(t, dir, dev, now, p)
	if n := s.count("POST /v3/approvals/executed"); n != 0 {
		t.Fatalf("cancel-recover reported %d times, want 0", n)
	}
}

func TestAgentRevokeMachineAppendsEntry(t *testing.T) {
	fx, s, dir, dev, now := agentSetup(t)
	s.duties.Approvals = []client.DutyApprovalV3{dutyFor(fx, "appr5", "revoke-machine", fx.revokeMachineText("m2", now-1000))}
	runAgentPass(t, dir, dev, now, nil)
	if n := s.count("POST /v3/log"); n != 1 {
		t.Fatalf("log posts = %d, want 1", n)
	}
	last := s.fx.entries[len(s.fx.entries)-1]
	if last.Type != "revoke-machine" || last.Signer != "m1" {
		t.Fatalf("last entry = %+v", last)
	}
	wantReport(t, s, "done", "")
}

func TestAgentRefusesGrantRevokedAtSameInstant(t *testing.T) {
	useFakeVerifier(t)
	fx := newVaultFixture(t, "m1")
	fx.setRecovery("m1")
	fx.enroll("m1", "m2", "second")
	fx.revokeGrant("m1", "m2", [][2]string{{"i1", "openai:api"}}, fxNowMS+30000)
	s := newFakeV3(t, fx)
	dir, dev := installMember(t, s, "m1")
	now := fxNowMS + 60000
	setNow(t, now)
	s.sync.Items = []client.MachineItemV3{fxItem(t, fx, "m1", "m1", "m1", "i1", "1", "openai:api", []byte("sk-1"), nil)}
	items := [][2]string{{"i1", "openai:api"}}
	s.duties.Approvals = []client.DutyApprovalV3{dutyFor(fx, "d1", "grant", fx.grantText("m2", items, fxNowMS+30000))}
	p := &fakePrompter{gui: true, yesno: []bool{true}}
	runAgentPass(t, dir, dev, now, p)
	wantReport(t, s, "rejected", "revoked_grant")
	if got := s.count("POST /v3/grants"); got != 0 {
		t.Fatalf("POST /v3/grants called %d times, want 0", got)
	}
}

func freezeDialogSetup(t *testing.T, freezes int) (*fakeV3, string, client.Device, int64, core.LogEntry) {
	t.Helper()
	useFakeVerifier(t)
	fx := newVaultFixture(t, "m1")
	rk := fx.setRecovery("m1")
	rec := fx.recoverMachine(rk, newTestDevice(t, "m3", "new computer", ""), nil, fxNowMS)
	for i := 0; i < freezes; i++ {
		text := fx.canonical("lionkey-freeze-recover-v1", map[string]string{
			"vault": fx.ts.VaultID, "rp": fx.ts.RPID, "recover-seq": num(int64(rec.Seq)),
			"machine": "m3", "issued": num(fxNowMS + 500), "nonce": fx.nextNonce(),
		})
		fx.add(core.LogEntry{Type: "freeze-recover", Text: text}, "m1")
	}
	s := newFakeV3(t, fx)
	dir, dev := installMember(t, s, "m1")
	now := fxNowMS + 60000
	setNow(t, now)
	return s, dir, dev, now, rec
}

func TestFreezeDialogAppendsFreeze(t *testing.T) {
	s, dir, dev, now, rec := freezeDialogSetup(t, 0)
	p := &fakePrompter{gui: true, yesno: []bool{true}}
	runAgentPass(t, dir, dev, now, p)
	if s.count("POST /v3/log") != 1 {
		t.Fatal("expected one log entry")
	}
	e := s.fx.entries[len(s.fx.entries)-1]
	if e.Type != "freeze-recover" || e.Signer != dev.DeviceID || !strings.Contains(e.Text, "recover-seq: "+num(int64(rec.Seq))+"\n") || !strings.Contains(e.Text, "machine: m3\n") {
		t.Fatalf("unexpected entry: %+v", e)
	}
}

func TestFreezeDialogItWasMeDoesNotFreeze(t *testing.T) {
	s, dir, dev, now, _ := freezeDialogSetup(t, 0)
	p := &fakePrompter{gui: true, yesno: []bool{false}}
	runAgentPass(t, dir, dev, now, p)
	if len(p.asked) != 1 || s.count("POST /v3/log") != 0 {
		t.Fatalf("answering 是我 must not freeze: asked=%d posts=%d", len(p.asked), s.count("POST /v3/log"))
	}
}

func TestFreezeDialogNotForOwnRecovery(t *testing.T) {
	s, dir, dev, now, _ := freezeDialogSetup(t, 0)
	dev.DeviceID = "m3"
	s.fx.ts.Machines["m3"].ActiveFrom = now - 1
	s.fx.ts.Machines["m3"].ViaRecovery = false
	snap := machineSnapshotV3{trust: s.fx.ts, state: client.State{}, dir: dir, device: dev}
	p := &fakePrompter{gui: true, yesno: []bool{true}}
	if err := notifyPendingRecoveries(context.Background(), &snap, nil, p, time.UnixMilli(now)); err != nil {
		t.Fatal(err)
	}
	if len(p.asked) != 0 || s.count("POST /v3/log") != 0 {
		t.Fatal("prompted for own recovery")
	}
}

func TestFreezeDialogOncePerDay(t *testing.T) {
	_, dir, dev, now, _ := freezeDialogSetup(t, 0)
	p := &fakePrompter{gui: true, yesno: []bool{false}}
	runAgentPass(t, dir, dev, now, p)
	p2 := &fakePrompter{gui: true, yesno: []bool{false}}
	runAgentPass(t, dir, dev, now+int64(time.Hour/time.Millisecond), p2)
	if len(p.asked) != 1 || len(p2.asked) != 0 {
		t.Fatal("reminder was not persisted")
	}
	runAgentPass(t, dir, dev, now+int64(24*time.Hour/time.Millisecond), p2)
	if len(p2.asked) != 1 {
		t.Fatal("daily reminder missing")
	}
}

func TestFreezeAtCapRequestsPhoneApproval(t *testing.T) {
	s, dir, dev, now, rec := freezeDialogSetup(t, 2)
	s.reqResp = client.ApprovalRequestResponseV3{ApprovalID: "apf1", URL: "https://app.test/#/a/apf1"}
	p := &fakePrompter{gui: true, yesno: []bool{true}}
	runAgentPass(t, dir, dev, now, p)
	if s.count("POST /v3/requests") != 1 || s.count("POST /v3/log") != 0 {
		t.Fatal("expected one approval request and no log entry")
	}
	var req client.ApprovalRequestV3
	decodeJSON(t, s.body("POST /v3/requests", 0), &req)
	if req.Kind != "freeze-recover" || req.RecoverSeq != rec.Seq || req.Text != "" {
		t.Fatalf("unexpected request: %+v", req)
	}
	if p.showCount() != 1 || !strings.Contains(p.shows[0], s.reqResp.URL) {
		t.Fatal("approval link not shown")
	}
}

func TestFreezeAtCapApprovalSurvivesAgentRestart(t *testing.T) {
	s, dir, dev, now, rec := freezeDialogSetup(t, 2)
	s.reqResp = client.ApprovalRequestResponseV3{ApprovalID: "apf1", URL: "https://app.test/#/a/apf1"}
	p := &fakePrompter{gui: true, yesno: []bool{true}}
	runAgentPass(t, dir, dev, now, p)
	if s.count("POST /v3/requests") != 1 || s.count("POST /v3/log") != 0 {
		t.Fatal("expected one phone approval request and no log entry")
	}
	var req client.ApprovalRequestV3
	decodeJSON(t, s.body("POST /v3/requests", 0), &req)
	if req.Kind != "freeze-recover" || req.RecoverSeq != rec.Seq {
		t.Fatalf("unexpected request: %+v", req)
	}

	text := s.fx.canonical("lionkey-freeze-recover-v1", map[string]string{
		"vault": s.fx.ts.VaultID, "rp": s.fx.ts.RPID, "recover-seq": num(int64(rec.Seq)),
		"machine": "m3", "issued": num(now - 1000), "nonce": s.fx.nextNonce(),
	})
	duty := dutyFor(s.fx, s.reqResp.ApprovalID, "freeze-recover", text)
	s.duties.Approvals = []client.DutyApprovalV3{duty}
	// Each pass loads a fresh snapshot from the state on disk.
	runAgentPass(t, dir, dev, now, nil)
	if n := s.count("POST /v3/log"); n != 1 {
		t.Fatalf("log posts = %d, want 1", n)
	}
	last := s.fx.entries[len(s.fx.entries)-1]
	if last.Type != "freeze-recover" || last.Text != text || last.Approval == nil {
		t.Fatalf("unexpected entry: %+v", last)
	}
	if last.Approval.CredentialID != duty.CredentialID || last.Approval.AuthenticatorData != duty.AuthenticatorData ||
		last.Approval.ClientDataJSON != duty.ClientDataJSON || last.Approval.Signature != duty.Signature {
		t.Fatalf("unexpected approval: %+v", last.Approval)
	}
	wantReport(t, s, "done", "")
}

func TestFreezeDutyRejectsCancelApprovalHeader(t *testing.T) {
	s, dir, dev, now, rec := freezeDialogSetup(t, 2)
	text := cancelText(s.fx, rec, now-1000)
	s.duties.Approvals = []client.DutyApprovalV3{dutyFor(s.fx, "apf1", "freeze-recover", text)}
	store := client.NewFileStateStore(dir)
	state, err := store.Load()
	if err != nil {
		t.Fatal(err)
	}
	state.CancelConfirmed = map[string]uint64{"apf1": rec.Seq}
	if err := store.Save(state); err != nil {
		t.Fatal(err)
	}
	runAgentPass(t, dir, dev, now, nil)
	if n := s.count("POST /v3/log"); n != 0 {
		t.Fatalf("log posts = %d, want 0", n)
	}
	wantReport(t, s, "rejected", "kind")
}

func TestFreezeApprovedDutyAppendsWithApproval(t *testing.T) {
	for _, mismatch := range []bool{false, true} {
		t.Run(strconv.FormatBool(mismatch), func(t *testing.T) {
			s, dir, dev, now, rec := freezeDialogSetup(t, 2)
			machine := "m3"
			if mismatch {
				machine = "m1"
			}
			text := s.fx.canonical("lionkey-freeze-recover-v1", map[string]string{
				"vault": s.fx.ts.VaultID, "rp": s.fx.ts.RPID, "recover-seq": num(int64(rec.Seq)),
				"machine": machine, "issued": num(now - 1000), "nonce": s.fx.nextNonce(),
			})
			s.duties.Approvals = []client.DutyApprovalV3{dutyFor(s.fx, "apf1", "freeze-recover", text)}
			store := client.NewFileStateStore(dir)
			state, err := store.Load()
			if err != nil {
				t.Fatal(err)
			}
			state.CancelConfirmed = map[string]uint64{"apf1": rec.Seq}
			if err := store.Save(state); err != nil {
				t.Fatal(err)
			}
			runAgentPass(t, dir, dev, now, nil)
			if mismatch {
				if s.count("POST /v3/log") != 0 {
					t.Fatal("mismatched duty appended")
				}
				wantReport(t, s, "rejected", "mismatch")
				return
			}
			if s.count("POST /v3/log") != 1 {
				t.Fatal("approved freeze not appended")
			}
			last := s.fx.entries[len(s.fx.entries)-1]
			if last.Type != "freeze-recover" || last.Text != text || last.Approval == nil {
				t.Fatalf("unexpected entry: %+v", last)
			}
		})
	}
}

func TestFreezeDialogSkipsUnavailableOrFinished(t *testing.T) {
	s, dir, dev, now, rec := freezeDialogSetup(t, 0)
	tests := []struct {
		name      string
		gui       bool
		cancelled bool
		effective int64
		revoked   bool
	}{
		{"no GUI", false, false, now + 1, false},
		{"cancelled", true, true, now + 1, false},
		{"settled", true, false, now, false},
		{"inactive member", true, false, now + 1, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r := s.fx.ts.Recoveries[rec.Seq]
			r.Cancelled, r.Effective = tc.cancelled, tc.effective
			s.fx.ts.Machines[dev.DeviceID].Revoked = tc.revoked
			snap := machineSnapshotV3{trust: s.fx.ts, dir: dir, device: dev}
			p := &fakePrompter{gui: tc.gui, yesno: []bool{true}}
			if err := notifyPendingRecoveries(context.Background(), &snap, nil, p, time.UnixMilli(now)); err != nil {
				t.Fatal(err)
			}
			if len(p.asked) != 0 || p.showCount() != 0 || s.count("POST /v3/log") != 0 {
				t.Fatal("unexpected dialog or log append")
			}
		})
	}
}

func TestPendingRecoveryRecordedForMenubarWithoutGUI(t *testing.T) {
	_, dir, dev, now, _ := freezeDialogSetup(t, 0)
	runAgentPass(t, dir, dev, now, &fakePrompter{gui: false})
	st, err := client.NewFileStateStore(dir).Load()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(st.PendingRecovery, "生效") {
		t.Fatalf("pending recovery not recorded for the menu bar: %q", st.PendingRecovery)
	}
	// After the recovery took effect the line is cleared.
	runAgentPass(t, dir, dev, now+core.RecoveryDelayMS+1, &fakePrompter{gui: false})
	st, err = client.NewFileStateStore(dir).Load()
	if err != nil {
		t.Fatal(err)
	}
	if st.PendingRecovery != "" {
		t.Fatalf("pending recovery line not cleared: %q", st.PendingRecovery)
	}
}

func TestVerifyApprovalRejectsV1GrantAndRevoke(t *testing.T) {
	useFakeVerifier(t)
	fx := newVaultFixture(t, "m1")
	now := time.UnixMilli(fxNowMS + 60000)
	state := client.NewEnrollmentState("", false)
	for _, kind := range []string{"grant", "revoke-machine"} {
		text := fx.grantText("m1", [][2]string{{"i1", "openai:api"}}, fxNowMS+59000)
		if kind == "revoke-machine" {
			text = fx.revokeMachineText("m1", fxNowMS+59000)
		}
		_, fields, err := core.ParseCanonical(text)
		if err != nil {
			t.Fatal(err)
		}
		delete(fields, "requested_by")
		legacy, err := core.BuildCanonical(core.ApprovalHeader, fields)
		if err != nil {
			t.Fatal(err)
		}
		row := dutyFor(fx, "legacy", kind, legacy)
		if _, err := verifyApproval(fx.ts, "m1", row, &state, now); err == nil {
			t.Fatalf("v1 %s accepted", kind)
		}
	}
}
