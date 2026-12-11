package main

import (
	"bytes"
	"context"
	"encoding/json"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	core "lionkey.com.tw/core"
	"lionkey.com.tw/core/client"
)

func drillRotate(t *testing.T, fx *vaultFixture) (string, core.RecoveryKeys, core.LogEntry) {
	t.Helper()
	code, err := core.NewRecoveryCode(bytes.NewReader(bytes.Repeat([]byte{8}, 16)))
	if err != nil {
		t.Fatal(err)
	}
	salt := bytes.Repeat([]byte{6}, 16)
	keys, err := core.DeriveRecoveryKeys(code, salt)
	if err != nil {
		t.Fatal(err)
	}
	text := fx.canonical("lionkey-recovery-v1", map[string]string{"vault": fx.ts.VaultID, "salt": core.EncodeBase64(salt), "recovery-pub": core.EncodeBase64(keys.EncPub), "recovery-sign-pub": core.EncodeBase64(keys.SignPub), "issued": strconv.FormatInt(fxNowMS, 10), "prev-recovery-sign-pub": core.EncodeBase64(fx.ts.RecoverySignPub), "effective": strconv.FormatInt(fxNowMS+core.RecoveryDelayMS, 10)})
	approval := fx.assert(text)
	return code, keys, fx.add(core.LogEntry{Type: "set-recovery", Text: text, Approval: &approval}, "m1")
}

func drillStart(t *testing.T, s *fakeV3, dir, code string, now int64, succeeds bool) {
	t.Helper()
	p := &fakePrompter{gui: true, choices: []string{"紙本恢復碼"}, secrets: []string{code, code, code}, yesno: []bool{true, true}}
	var out bytes.Buffer
	err := recoverStart(context.Background(), dir, s.url(), "newmac", p, &out, time.UnixMilli(now))
	if succeeds && err != nil {
		t.Fatalf("recoverStart: %v", err)
	}
	if !succeeds && err == nil {
		t.Fatal("wrong kit was accepted")
	}
}

func TestDrillRotationCancelRecovery(t *testing.T) {
	previous := recoverItemsJSON
	t.Cleanup(func() { recoverItemsJSON = previous })
	fx, s, _, dir, _ := recoverServer(t)
	fx.enroll("m1", "m2", "second")
	code, _, rotation := drillRotate(t, fx)
	text := fx.canonical("lionkey-cancel-recover-v1", map[string]string{"vault": fx.ts.VaultID, "rp": fxRP, "recover-seq": strconv.FormatUint(rotation.Seq, 10), "machine": "m1", "issued": strconv.FormatInt(fxNowMS, 10), "nonce": fx.nextNonce()})
	approval := fx.assert(text)
	fx.add(core.LogEntry{Type: "cancel-recover", Text: text, Approval: &approval}, "m2")
	now := fxNowMS + core.RecoveryDelayMS + 60000
	drillStart(t, s, filepath.Join(t.TempDir(), "wrong"), code, now, false)
	drillStart(t, s, dir, fxRecoveryCode(t), now, true)
	dev, err := client.NewKeyStore(dir).Load()
	if err != nil {
		t.Fatal(err)
	}
	p := &fakePrompter{gui: true, choices: []string{"紙本恢復碼"}, secrets: []string{fxRecoveryCode(t)}}
	deps := recoverDeps{now: func() time.Time { return time.UnixMilli(now + core.RecoveryDelayMS + 1000) }, pollInterval: time.Millisecond, timeout: time.Second}
	var out bytes.Buffer
	if err := recoverFinish(context.Background(), dir, dev, s.url(), p, &out, deps); err != nil {
		t.Fatal(err)
	}
}

func TestDrillRotationSettledRecovery(t *testing.T) {
	previous := recoverItemsJSON
	t.Cleanup(func() { recoverItemsJSON = previous })
	fx, s, _, dir, dek := recoverServer(t)
	code, keys, _ := drillRotate(t, fx)
	var payload struct {
		Items []map[string]any `json:"items"`
	}
	if err := json.Unmarshal([]byte(recoverItemsJSON), &payload); err != nil {
		t.Fatal(err)
	}
	old := payload.Items[0]["recovery_wrap"].(string)
	wrap, err := core.WrapToRecovery(keys.EncPub, dek, "i1", "1")
	if err != nil {
		t.Fatal(err)
	}
	payload.Items[0]["recovery_wrap"] = wrap
	raw, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	recoverItemsJSON = string(raw)
	if bytes.Contains(raw, []byte(old)) {
		t.Fatal("old wrap included in fake response")
	}
	now := fxNowMS + core.RecoveryDelayMS + 60000
	drillStart(t, s, filepath.Join(t.TempDir(), "wrong"), fxRecoveryCode(t), now, false)
	drillStart(t, s, dir, code, now, true)
	dev, err := client.NewKeyStore(dir).Load()
	if err != nil {
		t.Fatal(err)
	}
	p := &fakePrompter{gui: true, choices: []string{"紙本恢復碼"}, secrets: []string{code}}
	deps := recoverDeps{now: func() time.Time { return time.UnixMilli(now + core.RecoveryDelayMS + 1000) }, pollInterval: time.Millisecond, timeout: time.Second}
	var out bytes.Buffer
	if err := recoverFinish(context.Background(), dir, dev, s.url(), p, &out, deps); err != nil {
		t.Fatal(err)
	}
	var put client.PutItemRequestV3
	decodeJSON(t, s.body("PUT /v3/items", 0), &put)
	var grant client.GrantRequestV3
	decodeJSON(t, s.body("POST /v3/grants", 0), &grant)
	dk := devKeys(t, dev)
	newDEK, err := core.UnwrapForDevice(dk.EncryptionPrivate, grant.WrappedDEK, "dek", dev.DeviceID, put.ID, put.Version)
	if err != nil {
		t.Fatal(err)
	}
	value, err := core.OpenItem(newDEK, put.Ciphertext, put.ID, put.Version)
	if err != nil || string(value) != "sk-1" {
		t.Fatalf("restored value %q: %v", value, err)
	}
}
