package main

import (
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"testing"

	core "lionkey.com.tw/core"
	client "lionkey.com.tw/core/client"
)

// fxItem builds a sync row: value sealed under a fresh DEK, item signed by author, DEK wrapped to holder's enc key, grant signed by grantor (over holder id), optional approval.
func fxItem(t *testing.T, fx *vaultFixture, author, holder, grantor, id, version, label string, value []byte, approval *client.ApprovalRecordV3) client.MachineItemV3 {
	t.Helper()
	dek, err := core.NewDEK()
	if err != nil {
		t.Fatalf("NewDEK: %v", err)
	}
	ct, err := core.SealItem(dek, value, id, version)
	if err != nil {
		t.Fatalf("SealItem: %v", err)
	}
	ak := devKeys(t, fx.devices[author])
	sig, err := core.SignItem(ak.SigningPrivate, id, version, ct, label)
	if err != nil {
		t.Fatalf("SignItem: %v", err)
	}
	hk := devKeys(t, fx.devices[holder])
	wrap, err := core.WrapToDevice(hk.EncryptionPublic, dek, "dek", holder, id, version)
	if err != nil {
		t.Fatalf("WrapToDevice: %v", err)
	}
	gk := devKeys(t, fx.devices[grantor])
	gsig, err := core.SignGrant(gk.SigningPrivate, id, version, holder, wrap)
	if err != nil {
		t.Fatalf("SignGrant: %v", err)
	}
	return client.MachineItemV3{
		ItemID: id, Version: version, Label: label, Ciphertext: ct, RecoveryWrap: "none",
		ItemSig: core.EncodeBase64(sig), ItemSignedBy: author,
		WrappedDEK: wrap, GrantSig: core.EncodeBase64(gsig), GrantSignedBy: grantor,
		Approval: approval,
	}
}

// approvalRecord makes an ApprovalRecordV3 from the fixture's assertion signer.
func approvalRecord(fx *vaultFixture, id, text string) *client.ApprovalRecordV3 {
	a := fx.assert(text)
	return &client.ApprovalRecordV3{ID: id, Text: text, CredentialID: a.CredentialID, AuthenticatorData: a.AuthenticatorData, ClientDataJSON: a.ClientDataJSON, Signature: a.Signature}
}

// v3Setup builds the standard two-machine vault fixture used by most snapshot tests.
func v3Setup(t *testing.T) (*vaultFixture, client.Device, client.State, int64) {
	t.Helper()
	useFakeVerifier(t)
	fx := newVaultFixture(t, "m1")
	fx.setRecovery("m1")
	fx.enroll("m1", "m2", "second")
	return fx, fx.devices["m2"], client.NewEnrollmentState("", false), fxNowMS + 60000
}

// TestSnapshotV3RejectsUnpinnedSigner verifies a row signed by an unknown machine is skipped.
func TestSnapshotV3RejectsUnpinnedSigner(t *testing.T) {
	fx, me, state, now := v3Setup(t)
	m9 := newTestDevice(t, "m9", "nine", "")
	fx.devices["m9"] = m9
	row := fxItem(t, fx, "m9", "m2", "m9", "i1", "1", "openai:api", []byte("v"), nil)
	delete(fx.devices, "m9")
	items, needs, err := verifyMachineItemsV3(fx.ts, me, client.MachineSyncResponseV3{Items: []client.MachineItemV3{row}}, &state, fakeVerifier{}, now)
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if len(items) != 0 {
		t.Fatalf("unpinned signer accepted: %v", items)
	}
	if needs["i1"] != "openai:api" {
		t.Fatalf("row not flagged in needs: %v", needs)
	}
}

// TestSnapshotV3RejectsGrantWithoutApproval verifies a member grant needs a valid approval.
func TestSnapshotV3RejectsGrantWithoutApproval(t *testing.T) {
	fx, me, state, now := v3Setup(t)
	row := fxItem(t, fx, "m1", "m2", "m1", "i1", "1", "openai:api", []byte("v"), nil)
	items, needs, err := verifyMachineItemsV3(fx.ts, me, client.MachineSyncResponseV3{Items: []client.MachineItemV3{row}}, &state, fakeVerifier{}, now)
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if len(items) != 0 || needs["i1"] != "openai:api" {
		t.Fatalf("grant without approval accepted: items=%v needs=%v", items, needs)
	}
	text := fx.grantText("m2", [][2]string{{"i1", "openai:api"}}, now-1000)
	row2 := fxItem(t, fx, "m1", "m2", "m1", "i1", "1", "openai:api", []byte("v"), approvalRecord(fx, "appr1", text))
	state2 := client.NewEnrollmentState("", false)
	items2, needs2, err := verifyMachineItemsV3(fx.ts, me, client.MachineSyncResponseV3{Items: []client.MachineItemV3{row2}}, &state2, fakeVerifier{}, now)
	if err != nil {
		t.Fatalf("verify with approval: %v", err)
	}
	if len(needs2) != 0 || len(items2) != 1 {
		t.Fatalf("approved row refused: items=%v needs=%v", items2, needs2)
	}
	if !itemUsableByAI(state2, row2, "m2") {
		t.Fatalf("approved grant should be usable by AI")
	}
}

// TestSnapshotV3RejectsApprovalForOtherTarget verifies an approval naming another target is refused.
func TestSnapshotV3RejectsApprovalForOtherTarget(t *testing.T) {
	fx, me, state, now := v3Setup(t)
	text := fx.grantText("m1", [][2]string{{"i1", "openai:api"}}, now-1000)
	row := fxItem(t, fx, "m1", "m2", "m1", "i1", "1", "openai:api", []byte("v"), approvalRecord(fx, "appr1", text))
	items, needs, err := verifyMachineItemsV3(fx.ts, me, client.MachineSyncResponseV3{Items: []client.MachineItemV3{row}}, &state, fakeVerifier{}, now)
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if len(items) != 0 || needs["i1"] != "openai:api" {
		t.Fatalf("approval for other target accepted: items=%v needs=%v", items, needs)
	}
}

// TestSnapshotV3AuthorshipRule verifies the item author pin and the recovery exception.
func TestSnapshotV3AuthorshipRule(t *testing.T) {
	useFakeVerifier(t)
	fx := newVaultFixture(t, "m1")
	rk := fx.setRecovery("m1")
	fx.enroll("m1", "m2", "second")
	me := fx.devices["m2"]
	now := fxNowMS + 60000
	state := client.NewEnrollmentState("", false)
	state.ItemAuthors = map[string]string{"i1": "m1"}
	row := fxItem(t, fx, "m2", "m2", "m2", "i1", "1", "openai:api", []byte("v"), nil)
	items, needs, err := verifyMachineItemsV3(fx.ts, me, client.MachineSyncResponseV3{Items: []client.MachineItemV3{row}}, &state, fakeVerifier{}, now)
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if len(items) != 0 || needs["i1"] != "openai:api" {
		t.Fatalf("authorship pin bypassed by active machine: items=%v needs=%v", items, needs)
	}
	fx.revokeMachine("m2", "m1")
	m3 := newTestDevice(t, "m3", "rec", "")
	fx.devices["m3"] = m3
	fx.recoverMachine(rk, m3, nil, fxNowMS)
	state2 := client.NewEnrollmentState("", false)
	state2.ItemAuthors = map[string]string{"i1": "m1"}
	row2 := fxItem(t, fx, "m3", "m3", "m3", "i1", "1", "openai:api", []byte("v"), nil)
	items2, needs2, err := verifyMachineItemsV3(fx.ts, m3, client.MachineSyncResponseV3{Items: []client.MachineItemV3{row2}}, &state2, fakeVerifier{}, fxNowMS+core.RecoveryDelayMS+1000)
	if err != nil {
		t.Fatalf("verify recovered: %v", err)
	}
	if len(needs2) != 0 || len(items2) != 1 {
		t.Fatalf("recovered author refused: items=%v needs=%v", items2, needs2)
	}
	if state2.ItemAuthors["i1"] != "m3" {
		t.Fatalf("ItemAuthors not updated: %v", state2.ItemAuthors)
	}
}

// TestSnapshotV3Rollback verifies a version rollback is a fatal verification error.
func TestSnapshotV3Rollback(t *testing.T) {
	fx, me, state, now := v3Setup(t)
	state.Items = map[string]string{"i1": "5"}
	row := fxItem(t, fx, "m2", "m2", "m2", "i1", "4", "openai:api", []byte("v"), nil)
	_, _, err := verifyMachineItemsV3(fx.ts, me, client.MachineSyncResponseV3{Items: []client.MachineItemV3{row}}, &state, fakeVerifier{}, now)
	var ve *verificationError
	if !errors.As(err, &ve) {
		t.Fatalf("rollback must be a *verificationError, got %v", err)
	}
}

// TestSnapshotV3FirstAcceptanceFreshness verifies the freshness window for a first-seen approval.
func TestSnapshotV3FirstAcceptanceFreshness(t *testing.T) {
	fx, me, state, now := v3Setup(t)
	stale := fx.grantText("m2", [][2]string{{"i1", "openai:api"}}, now-25*3600*1000)
	row := fxItem(t, fx, "m1", "m2", "m1", "i1", "1", "openai:api", []byte("v"), approvalRecord(fx, "appr1", stale))
	items, needs, err := verifyMachineItemsV3(fx.ts, me, client.MachineSyncResponseV3{Items: []client.MachineItemV3{row}}, &state, fakeVerifier{}, now)
	if err != nil {
		t.Fatalf("verify stale: %v", err)
	}
	if len(items) != 0 || needs["i1"] != "openai:api" {
		t.Fatalf("stale approval accepted: items=%v needs=%v", items, needs)
	}
	if len(state.GrantPins) != 0 {
		t.Fatalf("GrantPins set on refusal: %v", state.GrantPins)
	}
	fresh := fx.grantText("m2", [][2]string{{"i1", "openai:api"}}, now-3600*1000)
	row2 := fxItem(t, fx, "m1", "m2", "m1", "i1", "1", "openai:api", []byte("v"), approvalRecord(fx, "appr1", fresh))
	items2, needs2, err := verifyMachineItemsV3(fx.ts, me, client.MachineSyncResponseV3{Items: []client.MachineItemV3{row2}}, &state, fakeVerifier{}, now)
	if err != nil {
		t.Fatalf("verify fresh: %v", err)
	}
	if len(needs2) != 0 || len(items2) != 1 {
		t.Fatalf("fresh approval refused: items=%v needs=%v", items2, needs2)
	}
	if state.GrantPins["i1"] != "appr1" {
		t.Fatalf("GrantPins not set: %v", state.GrantPins)
	}
}

// TestSnapshotV3PinnedApprovalLaterVersion verifies a pinned approval skips freshness, but only for its own id.
func TestSnapshotV3PinnedApprovalLaterVersion(t *testing.T) {
	fx, me, state, _ := v3Setup(t)
	state.GrantPins = map[string]string{"i1": "appr1"}
	text := fx.grantText("m2", [][2]string{{"i1", "openai:api"}}, fxNowMS)
	row := fxItem(t, fx, "m1", "m2", "m1", "i1", "2", "openai:api", []byte("v"), approvalRecord(fx, "appr1", text))
	items, needs, err := verifyMachineItemsV3(fx.ts, me, client.MachineSyncResponseV3{Items: []client.MachineItemV3{row}}, &state, fakeVerifier{}, fxNowMS+48*3600*1000)
	if err != nil {
		t.Fatalf("verify pinned: %v", err)
	}
	if len(needs) != 0 || len(items) != 1 {
		t.Fatalf("pinned approval refused: items=%v needs=%v", items, needs)
	}
	row2 := fxItem(t, fx, "m1", "m2", "m1", "i1", "3", "openai:api", []byte("v"), approvalRecord(fx, "appr2", text))
	items2, needs2, err := verifyMachineItemsV3(fx.ts, me, client.MachineSyncResponseV3{Items: []client.MachineItemV3{row2}}, &state, fakeVerifier{}, fxNowMS+48*3600*1000)
	if err != nil {
		t.Fatalf("verify other approval: %v", err)
	}
	if len(items2) != 0 || needs2["i1"] != "openai:api" {
		t.Fatalf("stale unpinned approval accepted: items=%v needs=%v", items2, needs2)
	}
}

// TestSnapshotV3RevokeClearsPin verifies a revoke-grant entry rejects the item and clears the pin.
func TestSnapshotV3RevokeClearsPin(t *testing.T) {
	fx, me, state, now := v3Setup(t)
	state.GrantPins = map[string]string{"i1": "appr1"}
	text := fx.grantText("m2", [][2]string{{"i1", "openai:api"}}, fxNowMS-1000)
	row := fxItem(t, fx, "m1", "m2", "m1", "i1", "1", "openai:api", []byte("v"), approvalRecord(fx, "appr1", text))
	fx.revokeGrant("m1", "m2", [][2]string{{"i1", "openai:api"}}, fxNowMS)
	items, needs, err := verifyMachineItemsV3(fx.ts, me, client.MachineSyncResponseV3{Items: []client.MachineItemV3{row}}, &state, fakeVerifier{}, now)
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if len(items) != 0 || needs["i1"] != "openai:api" {
		t.Fatalf("revoked grant accepted: items=%v needs=%v", items, needs)
	}
	if _, ok := state.GrantPins["i1"]; ok {
		t.Fatalf("GrantPins not cleared: %v", state.GrantPins)
	}
}

// TestRunRefusesNotAllowed verifies loadRunValues refuses items the AI may not use until allowed.
func TestRunRefusesNotAllowed(t *testing.T) {
	fx, _, _, now := v3Setup(t)
	s := newFakeV3(t, fx)
	dir, _ := installMember(t, s, "m2")
	setNow(t, now)
	s.sync.Items = []client.MachineItemV3{fxItem(t, fx, "m2", "m2", "m2", "i1", "1", "openai:api", []byte("sk-secret"), nil)}
	_, err := loadRunValues([]envMapping{{label: "openai:api", env: "K"}}, "")
	if err == nil || !strings.Contains(err.Error(), "lionkey allow") {
		t.Fatalf("expected 'lionkey allow' refusal, got %v", err)
	}
	store := client.NewFileStateStore(dir)
	st, err := store.Load()
	if err != nil {
		t.Fatalf("load state: %v", err)
	}
	if st.AIAllowed == nil {
		st.AIAllowed = map[string]bool{}
	}
	st.AIAllowed["i1"] = true
	if err := store.Save(st); err != nil {
		t.Fatalf("save state: %v", err)
	}
	vals, err := loadRunValues([]envMapping{{label: "openai:api", env: "K"}}, "")
	if err != nil {
		t.Fatalf("loadRunValues after allow: %v", err)
	}
	if string(vals["K"]) != "sk-secret" {
		t.Fatalf("wrong value: %q", vals["K"])
	}
}

// TestMCPRequestKeyReturnsLink verifies the request_key tool returns the approval link.
func TestMCPRequestKeyReturnsLink(t *testing.T) {
	fx, _, _, now := v3Setup(t)
	s := newFakeV3(t, fx)
	installMember(t, s, "m2")
	setNow(t, now)
	s.reqResp = client.ApprovalRequestResponseV3{ApprovalID: "appr7", URL: "https://app.test/#/a/appr7"}
	deps := defaultMCPDeps("")
	text, isErr, known := callMCPTool("request_key", json.RawMessage(`{"label":"openai:api","reason":"deploy"}`), deps)
	if !known {
		t.Fatalf("request_key unknown")
	}
	if isErr {
		t.Fatalf("request_key error: %s", text)
	}
	if !strings.Contains(text, "https://app.test/#/a/appr7") || !strings.Contains(text, "核准後再呼叫 list_keys") {
		t.Fatalf("bad reply text: %s", text)
	}
	if got := s.count("POST /v3/requests"); got != 1 {
		t.Fatalf("request count = %d", got)
	}
	var req struct {
		Kind   string `json:"kind"`
		Label  string `json:"label"`
		Reason string `json:"reason"`
	}
	decodeJSON(t, s.body("POST /v3/requests", 0), &req)
	if req.Kind != "grant" || req.Label != "openai:api" || req.Reason != "deploy" {
		t.Fatalf("bad request body: %+v", req)
	}
}

// TestMCPListKeysV3NeedsApproval verifies list_keys splits usable and needs-approval items.
func TestMCPListKeysV3NeedsApproval(t *testing.T) {
	fx, _, _, now := v3Setup(t)
	s := newFakeV3(t, fx)
	dir, _ := installMember(t, s, "m2")
	setNow(t, now)
	s.sync.Items = []client.MachineItemV3{
		fxItem(t, fx, "m2", "m2", "m2", "i1", "1", "a:usable", []byte("v1"), nil),
		fxItem(t, fx, "m2", "m2", "m2", "i2", "1", "b:held", []byte("v2"), nil),
	}
	store := client.NewFileStateStore(dir)
	st, err := store.Load()
	if err != nil {
		t.Fatalf("load state: %v", err)
	}
	if st.AIAllowed == nil {
		st.AIAllowed = map[string]bool{}
	}
	st.AIAllowed["i1"] = true
	if err := store.Save(st); err != nil {
		t.Fatalf("save state: %v", err)
	}
	deps := defaultMCPDeps("")
	text, isErr, known := callMCPTool("list_keys", json.RawMessage(`{}`), deps)
	if !known {
		t.Fatalf("list_keys unknown")
	}
	if isErr {
		t.Fatalf("list_keys error: %s", text)
	}
	var out struct {
		Keys []struct {
			Label string `json:"label"`
		} `json:"keys"`
		NeedsApproval []string `json:"needs_approval"`
	}
	if err := json.Unmarshal([]byte(text), &out); err != nil {
		t.Fatalf("bad list_keys JSON: %v (%s)", err, text)
	}
	if len(out.Keys) != 1 || out.Keys[0].Label != "a:usable" {
		t.Fatalf("bad keys: %+v", out.Keys)
	}
	if len(out.NeedsApproval) != 1 || out.NeedsApproval[0] != "b:held" {
		t.Fatalf("bad needs_approval: %v", out.NeedsApproval)
	}
}

// TestSnapshotV3TargetMustBeMe checks that a grant approval whose target is another machine is refused.
func TestSnapshotV3TargetMustBeMe(t *testing.T) {
	useFakeVerifier(t)
	fx := newVaultFixture(t, "m1")
	fx.setRecovery("m1")
	fx.enroll("m1", "m2", "second")
	me := fx.devices["m2"]
	state := client.NewEnrollmentState("", false)
	now := fxNowMS + 60000
	m2Keys := devKeys(t, me)
	m2Words, err := core.MachineWords(m2Keys.EncryptionPublic, m2Keys.SigningPublic)
	if err != nil {
		t.Fatalf("MachineWords: %v", err)
	}
	text := fx.canonical(core.ApprovalHeaderV2, map[string]string{
		"kind": "grant", "vault": fx.ts.VaultID, "rp": fxRP, "requested_by": "web:12345678", "target": "m1",
		"target-fp": machineFP(m2Keys.SigningPublic), "target-words": core.JoinWords(m2Words),
		"items": "i1=openai:api", "lasts": "until-revoked",
		"issued": strconv.FormatInt(now-1000, 10), "nonce": fx.nextNonce(),
	})
	row := fxItem(t, fx, "m1", "m2", "m1", "i1", "1", "openai:api", []byte("sk-test-123"), approvalRecord(fx, "appr1", text))
	items, needs, err := verifyMachineItemsV3(fx.ts, me, client.MachineSyncResponseV3{Items: []client.MachineItemV3{row}}, &state, fakeVerifier{}, now)
	if err != nil {
		t.Fatalf("verifyMachineItemsV3: %v", err)
	}
	if len(items) != 0 {
		t.Fatalf("expected no accepted items, got %v", items)
	}
	if needs["i1"] != "openai:api" {
		t.Fatalf("expected i1 to be refused (target not me), got needs=%v", needs)
	}
	if _, ok := state.Items["i1"]; ok {
		t.Fatalf("i1 must not be accepted into state.Items")
	}
}

// TestSnapshotV3AuthorPinNotReplacedByOrdinaryMember checks that a non-recovery machine cannot take over a revoked author's item.
func TestSnapshotV3AuthorPinNotReplacedByOrdinaryMember(t *testing.T) {
	useFakeVerifier(t)
	fx := newVaultFixture(t, "m1")
	fx.setRecovery("m1")
	fx.enroll("m1", "m2", "second")
	me := fx.devices["m2"]
	state := client.NewEnrollmentState("", false)
	state.ItemAuthors = map[string]string{"i1": "m1"}
	now := fxNowMS + 60000
	fx.enroll("m1", "m3", "third")
	fx.revokeMachine("m2", "m1")
	row := fxItem(t, fx, "m2", "m2", "m2", "i1", "1", "openai:api", []byte("sk-test-123"), nil)
	items, needs, err := verifyMachineItemsV3(fx.ts, me, client.MachineSyncResponseV3{Items: []client.MachineItemV3{row}}, &state, fakeVerifier{}, now)
	if err != nil {
		t.Fatalf("verifyMachineItemsV3: %v", err)
	}
	if len(items) != 0 {
		t.Fatalf("expected no accepted items, got %v", items)
	}
	if needs["i1"] != "openai:api" {
		t.Fatalf("expected i1 refused: only a via-recovery machine may take over a revoked author, got needs=%v", needs)
	}
	if _, ok := state.Items["i1"]; ok {
		t.Fatalf("i1 must not be accepted into state.Items")
	}
}

// TestSnapshotV3RevokeAtSameInstant checks that a revoke-grant issued at the same millisecond as the approval rejects the item and clears the pin.
func TestSnapshotV3RevokeAtSameInstant(t *testing.T) {
	useFakeVerifier(t)
	fx := newVaultFixture(t, "m1")
	fx.setRecovery("m1")
	fx.enroll("m1", "m2", "second")
	me := fx.devices["m2"]
	state := client.NewEnrollmentState("", false)
	now := fxNowMS + 60000
	text := fx.grantText("m2", [][2]string{{"i1", "openai:api"}}, fxNowMS)
	fx.revokeGrant("m1", "m2", [][2]string{{"i1", "openai:api"}}, fxNowMS)
	state.GrantPins = map[string]string{"i1": "appr1"}
	row := fxItem(t, fx, "m1", "m2", "m1", "i1", "1", "openai:api", []byte("sk-test-123"), approvalRecord(fx, "appr1", text))
	items, needs, err := verifyMachineItemsV3(fx.ts, me, client.MachineSyncResponseV3{Items: []client.MachineItemV3{row}}, &state, fakeVerifier{}, now)
	if err != nil {
		t.Fatalf("verifyMachineItemsV3: %v", err)
	}
	if len(items) != 0 {
		t.Fatalf("expected no accepted items, got %v", items)
	}
	if needs["i1"] != "openai:api" {
		t.Fatalf("expected i1 refused by same-instant revoke, got needs=%v", needs)
	}
	if _, ok := state.GrantPins["i1"]; ok {
		t.Fatalf("expected GrantPins[i1] to be removed after revoke")
	}
	if _, ok := state.Items["i1"]; ok {
		t.Fatalf("i1 must not be accepted into state.Items")
	}
}
