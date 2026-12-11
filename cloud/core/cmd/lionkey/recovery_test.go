package main

import (
	"bytes"
	"context"
	"io"
	"net/http"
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

// recoverItemsJSON holds the canned /v3/recovery/items reply built by recoverServer.
var recoverItemsJSON string

// kitRand makes recoveryRand deterministic: 16 bytes of 3 (the fixture code) then 16 bytes of 4 (salt).
func kitRand(t *testing.T) {
	setNow(t, fxNowMS+60000)
	t.Helper()
	old := recoveryRand
	recoveryRand = io.MultiReader(bytes.NewReader(bytes.Repeat([]byte{3}, 16)), bytes.NewReader(bytes.Repeat([]byte{4}, 16)))
	t.Cleanup(func() { recoveryRand = old })
}

// last4 returns the last 4 characters of the code without dashes.
func last4(code string) string {
	s := strings.ReplaceAll(code, "-", "")
	return s[len(s)-4:]
}

// recoverServer builds a fixture (m1) with a recovery kit and one recoverable item, a fake server with recover/start and recovery/items routes, and a fresh empty LIONKEY_HOME.
func recoverServer(t *testing.T) (*vaultFixture, *fakeV3, core.RecoveryKeys, string, []byte) {
	t.Helper()
	useFakeVerifier(t)
	fx := newVaultFixture(t, "m1")
	rk := fx.setRecovery("m1")
	dek, err := core.NewDEK()
	if err != nil {
		t.Fatal(err)
	}
	ct, err := core.SealItem(dek, []byte("sk-1"), "i1", "1")
	if err != nil {
		t.Fatal(err)
	}
	k := devKeys(t, fx.devices["m1"])
	sig, err := core.SignItem(k.SigningPrivate, "i1", "1", ct, "openai:api")
	if err != nil {
		t.Fatal(err)
	}
	wrap, err := core.WrapToRecovery(rk.EncPub, dek, "i1", "1")
	if err != nil {
		t.Fatal(err)
	}
	recoverItemsJSON = `{"items":[{"item_id":"i1","version":"1","label":"openai:api","ciphertext":"` + ct +
		`","recovery_wrap":"` + wrap + `","item_sig":"` + core.EncodeBase64(sig) + `","item_signed_by":"m1"}]}`
	s := newFakeV3(t, fx)
	s.handle("POST /v3/recover/start", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"device_id":"m5"}`))
	})
	s.handle("GET /v3/recovery/items", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(recoverItemsJSON))
	})
	dir := filepath.Join(t.TempDir(), "lk")
	t.Setenv("LIONKEY_HOME", dir)
	setNow(t, fxNowMS+60000)
	setRPEnv(t)
	return fx, s, rk, dir, dek
}

// TestRecoveryKitNotOnStdout checks the code is shown only in the dialog and never printed.
func TestRecoveryKitNotOnStdout(t *testing.T) {
	useFakeVerifier(t)
	fx := newVaultFixture(t, "m1")
	s := newFakeV3(t, fx)
	dir, dev := installMember(t, s, "m1")
	kitRand(t)
	code := fxRecoveryCode(t)
	p := &fakePrompter{gui: true, choices: []string{"紙本恢復碼"}, secrets: []string{last4(code)}}
	var out bytes.Buffer
	if _, err := createRecoveryKit(context.Background(), dir, dev, "", fx.ts, p, &out, time.UnixMilli(fxNowMS+60000)); err != nil {
		t.Fatal(err)
	}
	o := out.String()
	if strings.Contains(o, code) || strings.Contains(o, strings.ReplaceAll(code, "-", "")) || strings.Contains(o, code[len(code)-8:]) {
		t.Errorf("stdout leaks the recovery code")
	}
	if len(p.shows) == 0 || !strings.Contains(p.shows[0], code) {
		t.Errorf("prompter did not show the code")
	}
	entries := s.fx.entries
	if got := entries[len(entries)-1].Type; got != "set-recovery" {
		t.Errorf("last entry type = %q, want set-recovery", got)
	}
}

// TestRecoveryKitOnce checks a second kit is refused without any dialog or network write.
func TestRecoveryKitOnce(t *testing.T) {
	useFakeVerifier(t)
	fx := newVaultFixture(t, "m1")
	fx.setRecovery("m1")
	s := newFakeV3(t, fx)
	dir, dev := installMember(t, s, "m1")
	p := &fakePrompter{gui: true}
	var out bytes.Buffer
	if _, err := createRecoveryKit(context.Background(), dir, dev, "", fx.ts, p, &out, time.UnixMilli(fxNowMS+60000)); err == nil {
		t.Fatal("expected error when a recovery kit already exists")
	}
	if s.count("POST /v3/log") != 0 {
		t.Errorf("unexpected log append")
	}
	if p.showCount() != 0 {
		t.Errorf("unexpected dialog shown")
	}
}

// TestRecoveryKitWrongConfirmAppendsNothing checks three wrong confirmations abort cleanly.
func TestRecoveryKitWrongConfirmAppendsNothing(t *testing.T) {
	useFakeVerifier(t)
	fx := newVaultFixture(t, "m1")
	s := newFakeV3(t, fx)
	dir, dev := installMember(t, s, "m1")
	kitRand(t)
	p := &fakePrompter{gui: true, choices: []string{"紙本恢復碼"}, secrets: []string{"AAAA", "BBBB", "CCCC"}}
	var out bytes.Buffer
	if _, err := createRecoveryKit(context.Background(), dir, dev, "", fx.ts, p, &out, time.UnixMilli(fxNowMS+60000)); err == nil {
		t.Fatal("expected error after three wrong confirmations")
	}
	if s.count("POST /v3/log") != 0 {
		t.Errorf("unexpected log append")
	}
}

// TestRecoveryKitFillsExistingItems checks items held before the kit get a recovery wrap.
func TestRecoveryKitFillsExistingItems(t *testing.T) {
	useFakeVerifier(t)
	fx := newVaultFixture(t, "m1")
	s := newFakeV3(t, fx)
	row := fxItem(t, fx, "m1", "m1", "m1", "i1", "1", "openai:api", []byte("sk-1"), nil)
	s.sync.Items = []client.MachineItemV3{row}
	dir, dev := installMember(t, s, "m1")
	kitRand(t)
	code := fxRecoveryCode(t)
	p := &fakePrompter{gui: true, choices: []string{"紙本恢復碼"}, secrets: []string{last4(code)}}
	var out bytes.Buffer
	if _, err := createRecoveryKit(context.Background(), dir, dev, "", fx.ts, p, &out, time.UnixMilli(fxNowMS+60000)); err != nil {
		t.Fatal(err)
	}
	if s.count("POST /v3/items/recovery-wrap") != 1 {
		t.Fatalf("recovery-wrap calls = %d, want 1", s.count("POST /v3/items/recovery-wrap"))
	}
	var body map[string]string
	decodeJSON(t, s.body("POST /v3/items/recovery-wrap", 0), &body)
	wrap := body["wrap"]
	if wrap == "" {
		wrap = body["recovery_wrap"]
	}
	if wrap == "" {
		t.Fatal("recovery-wrap body has no wrap")
	}
	keys, err := core.DeriveRecoveryKeys(code, bytes.Repeat([]byte{4}, 16))
	if err != nil {
		t.Fatal(err)
	}
	dek, err := core.UnwrapFromRecovery(keys.EncPriv, wrap, "i1", "1")
	if err != nil {
		t.Fatalf("unwrap: %v", err)
	}
	pt, err := core.OpenItem(dek, row.Ciphertext, "i1", "1")
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if string(pt) != "sk-1" {
		t.Errorf("recovered value = %q, want sk-1", pt)
	}
}

// TestRecoverAnchorsByRecoveryPub checks a wrong code never persists anything locally or on the server.
func TestRecoverAnchorsByRecoveryPub(t *testing.T) {
	_, s, _, dir, _ := recoverServer(t)
	p := &fakePrompter{gui: true, choices: []string{"紙本恢復碼"}, secrets: []string{"AAAA-BBBB", "x", "y"}}
	var out bytes.Buffer
	if err := recoverStart(context.Background(), dir, s.url(), "newmac", p, &out, time.UnixMilli(fxNowMS+60000)); err == nil {
		t.Fatal("expected error with a wrong recovery code")
	}
	if s.count("POST /v3/log") != 0 {
		t.Errorf("unexpected log append")
	}
	if _, err := os.Stat(filepath.Join(dir, "device.json")); err == nil {
		t.Errorf("device file should not exist")
	}
}

// TestRecoverStartIsPending checks the recover-machine entry and that finish refuses before 72h.
func TestRecoverStartIsPending(t *testing.T) {
	fx, s, _, dir, _ := recoverServer(t)
	code := fxRecoveryCode(t)
	nowMS := fxNowMS + 60000
	p := &fakePrompter{gui: true, choices: []string{"紙本恢復碼"}, secrets: []string{code}, yesno: []bool{true}}
	var out bytes.Buffer
	if err := recoverStart(context.Background(), dir, s.url(), "newmac", p, &out, time.UnixMilli(nowMS)); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), T_RECOVER_STARTED) {
		t.Errorf("missing started message: %q", out.String())
	}
	e := fx.entries[len(fx.entries)-1]
	if e.Type != "recover-machine" || e.Signer != "recovery" {
		t.Errorf("entry type/signer = %q/%q, want recover-machine/recovery", e.Type, e.Signer)
	}
	_, vals, err := core.ParseCanonical(e.Text)
	if err != nil {
		t.Fatal(err)
	}
	issued, err := strconv.ParseInt(vals["issued"], 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	if issued != int64(nowMS) {
		t.Errorf("issued = %d, want %d", issued, nowMS)
	}
	if vals["effective"] != strconv.FormatInt(issued+core.RecoveryDelayMS, 10) {
		t.Errorf("effective = %q, want %d", vals["effective"], issued+core.RecoveryDelayMS)
	}
	if vals["revoke"] != "m1" {
		t.Errorf("revoke = %q, want m1", vals["revoke"])
	}
	if vals["machine"] != "m5" {
		t.Errorf("machine = %q, want m5", vals["machine"])
	}
	fx.ts, err = core.ApplyLog(core.NewTrustState(), fx.entries, fakeVerifier{}, fxNowMS+120000)
	if err != nil {
		t.Fatal(err)
	}
	dev, err := client.NewKeyStore(dir).Load()
	if err != nil {
		t.Fatal(err)
	}
	var out2 bytes.Buffer
	deps := recoverDeps{now: func() time.Time { return time.UnixMilli(nowMS + 3600000) }, pollInterval: time.Millisecond, timeout: time.Second}
	p2 := &fakePrompter{gui: true, choices: []string{"紙本恢復碼"}, secrets: []string{code}}
	if err := recoverFinish(context.Background(), dir, dev, s.url(), p2, &out2, deps); err == nil {
		t.Fatal("expected error before the 72h mark")
	}
	if !strings.Contains(out2.String(), "還沒到時間") {
		t.Errorf("missing not-yet message: %q", out2.String())
	}
	if s.count("GET /v3/recovery/items") != 0 {
		t.Errorf("recovery items should not be fetched yet")
	}
}

// recoverAllTheWay runs a full successful recovery flow and returns the server, home dir, code and recovery keys.
func recoverAllTheWay(t *testing.T) (*fakeV3, string, string, core.RecoveryKeys) {
	t.Helper()
	_, s, rk, dir, _ := recoverServer(t)
	code := fxRecoveryCode(t)
	nowMS := fxNowMS + 60000
	p := &fakePrompter{gui: true, choices: []string{"紙本恢復碼"}, secrets: []string{code}, yesno: []bool{true}}
	var out bytes.Buffer
	if err := recoverStart(context.Background(), dir, s.url(), "newmac", p, &out, time.UnixMilli(nowMS)); err != nil {
		t.Fatal(err)
	}
	var attempts atomic.Int32
	s.handle("GET /v3/recovery/items", func(w http.ResponseWriter, r *http.Request) {
		if attempts.Add(1) == 1 {
			w.WriteHeader(http.StatusForbidden)
			w.Write([]byte(`{"error":"forbidden"}`))
			return
		}
		w.Write([]byte(recoverItemsJSON))
	})
	dev, err := client.NewKeyStore(dir).Load()
	if err != nil {
		t.Fatal(err)
	}
	deps := recoverDeps{now: func() time.Time { return time.UnixMilli(nowMS + core.RecoveryDelayMS + 1000) }, pollInterval: time.Millisecond, timeout: 5 * time.Second}
	var out2 bytes.Buffer
	p2 := &fakePrompter{gui: true, choices: []string{"紙本恢復碼"}, secrets: []string{code}}
	if err := recoverFinish(context.Background(), dir, dev, s.url(), p2, &out2, deps); err != nil {
		t.Fatalf("recoverFinish: %v", err)
	}
	if !strings.Contains(out2.String(), "伺服器還在啟用這台電腦") {
		t.Errorf("missing activation message: %q", out2.String())
	}
	if !strings.Contains(out2.String(), "已恢復 1 把金鑰") {
		t.Errorf("missing restored count: %q", out2.String())
	}
	return s, dir, code, rk
}

// TestRecoverFinishAfter72h checks the full finish: retry on 403, re-issue the revoked author's item, self-wrap.
func TestRecoverFinishAfter72h(t *testing.T) {
	s, dir, _, rk := recoverAllTheWay(t)
	defer rk.Zero()
	if s.count("PUT /v3/items") != 1 {
		t.Errorf("PUT /v3/items calls = %d, want 1", s.count("PUT /v3/items"))
	}
	if s.count("POST /v3/grants") != 1 {
		t.Errorf("POST /v3/grants calls = %d, want 1", s.count("POST /v3/grants"))
	}
	dev, err := client.NewKeyStore(dir).Load()
	if err != nil {
		t.Fatal(err)
	}
	k := devKeys(t, dev)
	var put client.PutItemRequestV3
	decodeJSON(t, s.body("PUT /v3/items", 0), &put)
	if put.RecoverySignPub != core.EncodeBase64(rk.SignPub) {
		t.Fatalf("recovery sign pub = %q, want current kit", put.RecoverySignPub)
	}
	if put.Version != "2" {
		t.Errorf("new version = %q, want 2", put.Version)
	}
	if put.ID != "i1" {
		t.Errorf("item id = %q, want i1", put.ID)
	}
	if err := core.VerifyItem(k.SigningPublic, put.ID, put.Version, put.Ciphertext, put.Label, b64(t, put.Sig)); err != nil {
		t.Fatalf("new item signature: %v", err)
	}
	var g client.GrantRequestV3
	decodeJSON(t, s.body("POST /v3/grants", 0), &g)
	if g.DeviceID != "m5" {
		t.Errorf("grant device = %q, want m5", g.DeviceID)
	}
	if g.ApprovalID != nil {
		t.Errorf("grant approval = %v, want nil", *g.ApprovalID)
	}
	dek, err := core.UnwrapForDevice(k.EncryptionPrivate, g.WrappedDEK, "dek", "m5", put.ID, put.Version)
	if err != nil {
		t.Fatalf("unwrap self-grant: %v", err)
	}
	pt, err := core.OpenItem(dek, put.Ciphertext, put.ID, put.Version)
	if err != nil {
		t.Fatalf("open re-issued item: %v", err)
	}
	if string(pt) != "sk-1" {
		t.Errorf("recovered value = %q, want sk-1", pt)
	}
}

// TestRecoverFinishCancelled checks a cancel-recover entry stops the finish before any item fetch.
func TestRecoverFinishCancelled(t *testing.T) {
	fx, s, _, dir, _ := recoverServer(t)
	code := fxRecoveryCode(t)
	nowMS := fxNowMS + 60000
	p := &fakePrompter{gui: true, choices: []string{"紙本恢復碼"}, secrets: []string{code}, yesno: []bool{false}}
	var out bytes.Buffer
	if err := recoverStart(context.Background(), dir, s.url(), "newmac", p, &out, time.UnixMilli(nowMS)); err != nil {
		t.Fatal(err)
	}
	rec := fx.entries[len(fx.entries)-1]
	var err error
	fx.ts, err = core.ApplyLog(core.NewTrustState(), fx.entries, fakeVerifier{}, fxNowMS+120000)
	if err != nil {
		t.Fatal(err)
	}
	text := fx.canonical("lionkey-cancel-recover-v1", map[string]string{
		"vault":       fx.ts.VaultID,
		"rp":          fxRP,
		"recover-seq": strconv.FormatUint(rec.Seq, 10),
		"machine":     "m5",
		"issued":      strconv.FormatInt(fxNowMS+60000, 10),
		"nonce":       fx.nextNonce(),
	})
	a := fx.assert(text)
	fx.add(core.LogEntry{Type: "cancel-recover", Text: text, Approval: &a}, "m1")
	dev, err := client.NewKeyStore(dir).Load()
	if err != nil {
		t.Fatal(err)
	}
	deps := recoverDeps{now: func() time.Time { return time.UnixMilli(nowMS + core.RecoveryDelayMS + 1000) }, pollInterval: time.Millisecond, timeout: time.Second}
	var out2 bytes.Buffer
	p2 := &fakePrompter{gui: true, choices: []string{"紙本恢復碼"}, secrets: []string{code}}
	if err := recoverFinish(context.Background(), dir, dev, s.url(), p2, &out2, deps); err == nil {
		t.Fatal("expected error for a cancelled recovery")
	}
	if !strings.Contains(out2.String(), "這次恢復已被取消") {
		t.Errorf("missing cancelled message: %q", out2.String())
	}
	if s.count("GET /v3/recovery/items") != 0 {
		t.Errorf("recovery items should not be fetched")
	}
}

// TestRecoverCodeNotStored checks no file under the home dir leaks the code or the recovery keys.
func TestRecoverCodeNotStored(t *testing.T) {
	_, dir, code, rk := recoverAllTheWay(t)
	plain := strings.ReplaceAll(code, "-", "")
	banned := []string{
		code, plain,
		string(rk.EncPriv), core.EncodeBase64(rk.EncPriv),
		string(rk.SignPriv[:32]), core.EncodeBase64(rk.SignPriv[:32]),
	}
	err := filepath.WalkDir(dir, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		for _, bad := range banned {
			if bytes.Contains(b, []byte(bad)) {
				t.Errorf("%s stores a recovery secret", path)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// TestRecoverPasskeysUnsupported checks the v1 --passkeys flag is rejected.
func TestRecoverPasskeysUnsupported(t *testing.T) {
	var out bytes.Buffer
	if err := runRecover([]string{"--passkeys"}, strings.NewReader(""), &out); err == nil {
		t.Fatal("expected error")
	}
	if !strings.Contains(out.String(), "v1 不支援重設 passkey") {
		t.Errorf("missing unsupported message: %q", out.String())
	}
}

func TestRecoverRejectsWellFormedWrongCode(t *testing.T) {
	_, s, _, dir, _ := recoverServer(t)
	wrong, err := core.NewRecoveryCode(bytes.NewReader(bytes.Repeat([]byte{5}, 16)))
	if err != nil {
		t.Fatal(err)
	}
	p := &fakePrompter{gui: true, choices: []string{"紙本恢復碼"}, secrets: []string{wrong, wrong, wrong}, yesno: []bool{true}}
	var out bytes.Buffer
	if err := recoverStart(context.Background(), dir, s.url(), "newmac", p, &out, time.UnixMilli(fxNowMS+60000)); err == nil {
		t.Fatal("expected recoverStart to fail with a wrong recovery code")
	}
	if n := s.count("POST /v3/log"); n != 0 {
		t.Fatalf("no log entries should be appended, got %d", n)
	}
	if _, err := os.Stat(filepath.Join(dir, "device.json")); err == nil {
		t.Fatal("device.json must not be written when the code is wrong")
	}
	if n := p.askedCount(); n != 4 { // the paper/card choice (R1) plus 3 secret prompts
		t.Fatalf("expected the recovery choice and exactly 3 secret prompts, got %d dialogs", n)
	}
}

func TestCheckRecoveryKitApproval(t *testing.T) {
	useFakeVerifier(t)
	fx := newVaultFixture(t, "m1")
	text := fx.canonical("lionkey-recovery-v1", map[string]string{
		"vault": fx.ts.VaultID, "salt": core.EncodeBase64(make([]byte, 16)),
		"recovery-pub": core.EncodeBase64(make([]byte, 32)), "recovery-sign-pub": core.EncodeBase64(make([]byte, 32)), "issued": strconv.FormatInt(fxNowMS, 10),
	})
	a := fx.assert(text)
	row := client.DutyApprovalV3{Kind: "set-recovery", Text: text, CredentialID: a.CredentialID, AuthenticatorData: a.AuthenticatorData, ClientDataJSON: a.ClientDataJSON, Signature: a.Signature}
	if _, err := checkRecoveryKitApproval(fx.ts, row, text, fxNowMS); err != nil {
		t.Fatal(err)
	}
	row.Text += "changed"
	if _, err := checkRecoveryKitApproval(fx.ts, row, text, fxNowMS); err == nil {
		t.Fatal("accepted changed text")
	}
	row.Text = text
	row.Signature = "invalid"
	if _, err := checkRecoveryKitApproval(fx.ts, row, text, fxNowMS); err == nil {
		t.Fatal("accepted invalid passkey assertion")
	}
}
