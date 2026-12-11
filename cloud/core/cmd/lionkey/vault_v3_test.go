package main

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"

	core "lionkey.com.tw/core"
	"lionkey.com.tw/core/client"
)

// stdAddSetup builds the standard v3 fixture with a recovery kit, fake server and installed member.
func stdAddSetup(t *testing.T, first string) (*vaultFixture, *fakeV3, string, client.Device, core.RecoveryKeys) {
	t.Helper()
	useFakeVerifier(t)
	fx := newVaultFixture(t, first)
	rk := fx.setRecovery(first)
	s := newFakeV3(t, fx)
	dir, dev := installMember(t, s, first)
	setNow(t, fxNowMS+60000)
	return fx, s, dir, dev, rk
}

// TestAddV3NeverEchoesValue checks the secret value never reaches stdout in plain or base64 form.
func TestAddV3NeverEchoesValue(t *testing.T) {
	_, s, dir, dev, rk := stdAddSetup(t, "m1")
	defer rk.Zero()
	secret := "sk-THE-SECRET-123"
	p := &fakePrompter{gui: true, secrets: []string{secret}, yesno: []bool{true}}
	var out bytes.Buffer
	if err := addItemV3(context.Background(), dir, dev, addV3Options{label: "openai:api", api: s.url()}, strings.NewReader(""), p, &out); err != nil {
		t.Fatalf("addItemV3: %v", err)
	}
	if strings.Contains(out.String(), secret) {
		t.Fatalf("output leaks secret value")
	}
	if strings.Contains(out.String(), core.EncodeBase64([]byte(secret))) {
		t.Fatalf("output leaks base64 of secret value")
	}
	if !strings.Contains(out.String(), "label: openai:api") {
		t.Fatalf("missing label line: %q", out.String())
	}
	if !strings.Contains(out.String(), "version: 1") {
		t.Fatalf("missing version line: %q", out.String())
	}
}

// TestAddV3UsesPrompterNotStdin verifies the value comes from the prompter, not piped stdin.
func TestAddV3UsesPrompterNotStdin(t *testing.T) {
	_, s, dir, dev, rk := stdAddSetup(t, "m1")
	defer rk.Zero()
	p := &fakePrompter{gui: true, secrets: []string{"from-dialog"}, yesno: []bool{true}}
	var out bytes.Buffer
	in := strings.NewReader("from-stdin")
	if err := addItemV3(context.Background(), dir, dev, addV3Options{label: "openai:api", api: s.url()}, in, p, &out); err != nil {
		t.Fatalf("addItemV3: %v", err)
	}
	var put client.PutItemRequestV3
	decodeJSON(t, s.body("PUT /v3/items", 0), &put)
	var g client.GrantRequestV3
	decodeJSON(t, s.body("POST /v3/grants", 0), &g)
	keys, err := dev.Keys()
	if err != nil {
		t.Fatal(err)
	}
	dek, err := core.UnwrapForDevice(keys.EncryptionPrivate, g.WrappedDEK, "dek", "m1", g.ItemID, g.Version)
	if err != nil {
		t.Fatalf("unwrap: %v", err)
	}
	pt, err := core.OpenItem(dek, put.Ciphertext, put.ID, put.Version)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if string(pt) != "from-dialog" {
		t.Fatalf("stored value = %q, want from-dialog", string(pt))
	}
	// No prompter and no --stdin: refuse without touching the server.
	before := s.count("PUT /v3/items")
	var out2 bytes.Buffer
	err = addItemV3(context.Background(), dir, dev, addV3Options{label: "other:key", api: s.url()}, strings.NewReader(""), nil, &out2)
	if !errors.Is(err, errNoHuman) {
		t.Fatalf("err = %v, want errNoHuman", err)
	}
	if s.count("PUT /v3/items") != before {
		t.Fatalf("unexpected PUT /v3/items call")
	}
}

// TestAddV3RefusesOtherAuthor checks overwriting a label authored by another machine is refused.
func TestAddV3RefusesOtherAuthor(t *testing.T) {
	useFakeVerifier(t)
	fx := newVaultFixture(t, "m1")
	rk := fx.setRecovery("m1")
	defer rk.Zero()
	fx.enroll("m1", "m2", "second")
	s := newFakeV3(t, fx)
	dir, dev := installMember(t, s, "m1")
	s.sync.Items = []client.MachineItemV3{fxItem(t, fx, "m2", "m1", "m1", "i1", "1", "openai:api", []byte("old"), nil)}
	setNow(t, fxNowMS+60000)
	ss := client.NewFileStateStore(dir)
	st, err := ss.Load()
	if err != nil {
		t.Fatal(err)
	}
	st.ItemAuthors = map[string]string{"i1": "m2"}
	if err := ss.Save(st); err != nil {
		t.Fatal(err)
	}
	p := &fakePrompter{gui: true, secrets: []string{"newval"}, yesno: []bool{true}}
	var out bytes.Buffer
	err = addItemV3(context.Background(), dir, dev, addV3Options{label: "openai:api", api: s.url()}, strings.NewReader(""), p, &out)
	var ve *verificationError
	if !errors.As(err, &ve) {
		t.Fatalf("err = %v (%T), want *verificationError", err, err)
	}
	if s.count("PUT /v3/items") != 0 {
		t.Fatalf("unexpected PUT /v3/items call")
	}
}

// TestAddV3WrapsToRecoveryWhenSet checks the recovery wrap when a kit exists and "none" when not.
func TestAddV3WrapsToRecoveryWhenSet(t *testing.T) {
	_, s, dir, dev, rk := stdAddSetup(t, "m1")
	defer rk.Zero()
	p := &fakePrompter{gui: true, secrets: []string{"recoverable-secret"}, yesno: []bool{true}}
	var out bytes.Buffer
	if err := addItemV3(context.Background(), dir, dev, addV3Options{label: "openai:api", api: s.url()}, strings.NewReader(""), p, &out); err != nil {
		t.Fatalf("addItemV3: %v", err)
	}
	var put client.PutItemRequestV3
	decodeJSON(t, s.body("PUT /v3/items", 0), &put)
	if put.RecoverySignPub != core.EncodeBase64(rk.SignPub) {
		t.Fatalf("recovery sign pub = %q, want current kit", put.RecoverySignPub)
	}
	if put.RecoveryWrap == "none" {
		t.Fatalf("recovery wrap = none, want a wrap")
	}
	dek, err := core.UnwrapFromRecovery(rk.EncPriv, put.RecoveryWrap, put.ID, put.Version)
	if err != nil {
		t.Fatalf("unwrap from recovery: %v", err)
	}
	pt, err := core.OpenItem(dek, put.Ciphertext, put.ID, put.Version)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if string(pt) != "recoverable-secret" {
		t.Fatalf("recovery-opened value = %q", string(pt))
	}
	// Fresh fixture without a recovery kit: no wrap.
	useFakeVerifier(t)
	fx2 := newVaultFixture(t, "k1")
	s2 := newFakeV3(t, fx2)
	dir2, dev2 := installMember(t, s2, "k1")
	setNow(t, fxNowMS+60000)
	p2 := &fakePrompter{gui: true, secrets: []string{"plain-secret"}, yesno: []bool{true}}
	var out2 bytes.Buffer
	if err := addItemV3(context.Background(), dir2, dev2, addV3Options{label: "openai:api", api: s2.url()}, strings.NewReader(""), p2, &out2); err != nil {
		t.Fatalf("addItemV3 (no kit): %v", err)
	}
	var put2 client.PutItemRequestV3
	decodeJSON(t, s2.body("PUT /v3/items", 0), &put2)
	if put2.RecoveryWrap != "none" {
		t.Fatalf("recovery wrap = %q, want none", put2.RecoveryWrap)
	}
}

// TestAddV3SelfWrapOpensWithMyKey checks the self-grant signatures and AI permission bookkeeping.
func TestAddV3SelfWrapOpensWithMyKey(t *testing.T) {
	_, s, dir, dev, rk := stdAddSetup(t, "m1")
	defer rk.Zero()
	keys, err := dev.Keys()
	if err != nil {
		t.Fatal(err)
	}
	p := &fakePrompter{gui: true, secrets: []string{"my-secret"}, yesno: []bool{true}}
	var out bytes.Buffer
	if err := addItemV3(context.Background(), dir, dev, addV3Options{label: "openai:api", api: s.url()}, strings.NewReader(""), p, &out); err != nil {
		t.Fatalf("addItemV3: %v", err)
	}
	var put client.PutItemRequestV3
	decodeJSON(t, s.body("PUT /v3/items", 0), &put)
	var g client.GrantRequestV3
	decodeJSON(t, s.body("POST /v3/grants", 0), &g)
	if g.DeviceID != "m1" {
		t.Fatalf("grant device = %q, want m1", g.DeviceID)
	}
	if g.ApprovalID != nil {
		t.Fatalf("grant approval_id = %v, want nil", *g.ApprovalID)
	}
	if err := core.VerifyGrant(keys.SigningPublic, g.ItemID, g.Version, "m1", g.WrappedDEK, b64(t, g.Sig)); err != nil {
		t.Fatalf("VerifyGrant: %v", err)
	}
	if err := core.VerifyItem(keys.SigningPublic, put.ID, put.Version, put.Ciphertext, put.Label, b64(t, put.Sig)); err != nil {
		t.Fatalf("VerifyItem: %v", err)
	}
	ss := client.NewFileStateStore(dir)
	st, err := ss.Load()
	if err != nil {
		t.Fatal(err)
	}
	if !st.AIAllowed[put.ID] {
		t.Fatalf("AIAllowed[%s] = false, want true", put.ID)
	}
	if st.ItemAuthors[put.ID] != "m1" {
		t.Fatalf("ItemAuthors[%s] = %q, want m1", put.ID, st.ItemAuthors[put.ID])
	}
	// Declining AI use: not allowed, and the user is told how to allow it.
	p2 := &fakePrompter{gui: true, secrets: []string{"second-secret"}, yesno: []bool{false}}
	var out2 bytes.Buffer
	if err := addItemV3(context.Background(), dir, dev, addV3Options{label: "anthropic:key", api: s.url()}, strings.NewReader(""), p2, &out2); err != nil {
		t.Fatalf("addItemV3 (decline): %v", err)
	}
	if !strings.Contains(out2.String(), "lionkey allow") {
		t.Fatalf("output missing allow hint: %q", out2.String())
	}
	var put2 client.PutItemRequestV3
	decodeJSON(t, s.body("PUT /v3/items", 1), &put2)
	st2, err := ss.Load()
	if err != nil {
		t.Fatal(err)
	}
	if st2.AIAllowed[put2.ID] {
		t.Fatalf("AIAllowed[%s] = true, want false", put2.ID)
	}
}

// TestAllowCreatesSelfGrantRequest checks allowItemV3 posts a grant request and relays the link.
func TestAllowCreatesSelfGrantRequest(t *testing.T) {
	usePrompter(t, &fakePrompter{yesno: []bool{true}})
	_, s, dir, dev, rk := stdAddSetup(t, "m1")
	defer rk.Zero()
	s.reqResp = client.ApprovalRequestResponseV3{ApprovalID: "appr9", URL: "https://app.test/#/a/appr9"}
	var out bytes.Buffer
	if err := allowItemV3(context.Background(), dir, dev, "openai:api", "", &out, true); err != nil {
		t.Fatalf("allowItemV3: %v", err)
	}
	if !strings.Contains(out.String(), "TELL THE USER:") {
		t.Fatalf("missing tell-user prefix: %q", out.String())
	}
	if !strings.Contains(out.String(), "https://app.test/#/a/appr9") {
		t.Fatalf("missing link: %q", out.String())
	}
	var req client.ApprovalRequestV3
	decodeJSON(t, s.body("POST /v3/requests", 0), &req)
	if req.Kind != "grant" || req.Label != "openai:api" || req.TargetID != "" {
		t.Fatalf("request = %+v", req)
	}
	// Server says a recovery kit is required first.
	s.fail("POST /v3/requests", 409, "recovery_kit_required")
	var out2 bytes.Buffer
	if err := allowItemV3(context.Background(), dir, dev, "openai:api", "", &out2, true); err == nil {
		t.Fatalf("expected error on recovery_kit_required")
	}
	if !strings.Contains(out2.String(), "lionkey recovery-kit") {
		t.Fatalf("missing recovery-kit hint: %q", out2.String())
	}
}
