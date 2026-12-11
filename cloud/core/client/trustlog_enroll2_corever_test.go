package client

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strconv"
	"testing"

	core "lionkey.com.tw/core"
)

// Shared constants for the enroll2 core-verifier tests.
const (
	enroll2Now     int64 = 1700000000000
	enroll2Staging       = "staging-app.lionkey.com.tw"
)

// enroll2Pub returns the Ed25519 public key bytes of k.
func enroll2Pub(k ed25519.PrivateKey) []byte { return k.Public().(ed25519.PublicKey) }

// enroll2Canonical builds a canonical log text, failing t on error.
func enroll2Canonical(t *testing.T, header string, v map[string]string) string {
	t.Helper()
	s, err := core.BuildCanonical(header, v)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// enroll2CorePrefix builds a two-entry trust log (genesis, set-recovery) with a real ES256 passkey pinned.
func enroll2CorePrefix(t *testing.T) (core.TrustState, ed25519.PrivateKey, func([]byte) []byte) {
	t.Helper()
	cose, passkeySign := es256Signer(t)
	member := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{1}, 32))
	enc := bytes.Repeat([]byte{5}, 32)
	code, err := core.NewRecoveryCode(bytes.NewReader(bytes.Repeat([]byte{8}, 64)))
	if err != nil {
		t.Fatal(err)
	}
	salt := bytes.Repeat([]byte{3}, 16)
	keys, err := core.DeriveRecoveryKeys(code, salt)
	if err != nil {
		t.Fatal(err)
	}
	digest := func(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }
	state := core.NewTrustState()
	apply := func(e core.LogEntry) {
		if state.Initialized {
			e.Seq, e.Prev = state.Seq+1, state.Head
		} else {
			e.Prev = "-"
		}
		if err := core.SignEntry(&e, "m1", member); err != nil {
			t.Fatal(err)
		}
		var err error
		state, err = core.ApplyEntry(state, e, CoreVerifier{}, enroll2Now)
		if err != nil {
			t.Fatal(err)
		}
	}
	v := map[string]string{"machine": "m1", "name-sha256": digest([]byte("m1")), "enc-pub": core.EncodeBase64(enc),
		"sign-pub": core.EncodeBase64(enroll2Pub(member)), "rp": enroll2Staging, "origin": "https://" + enroll2Staging,
		"passkey-id": "credential", "passkey-cose-sha256": digest(cose),
		"registration-challenge": core.EncodeBase64(make([]byte, 32)), "created": strconv.FormatInt(enroll2Now, 10)}
	apply(core.LogEntry{Type: "genesis", Text: enroll2Canonical(t, "lionkey-genesis-v1", v),
		Passkeys: []core.Passkey{{ID: "credential", COSE: core.EncodeBase64(cose)}}})
	v = map[string]string{"vault": state.VaultID, "salt": core.EncodeBase64(salt),
		"recovery-pub": core.EncodeBase64(keys.EncPub), "recovery-sign-pub": core.EncodeBase64(keys.SignPub),
		"issued": strconv.FormatInt(enroll2Now, 10)}
	text := enroll2Canonical(t, "lionkey-recovery-v1", v)
	o := assertionOptions{typ: "webauthn.get", origin: "https://" + enroll2Staging, challenge: ActionChallenge(text), rp: enroll2Staging, flags: 0x05}
	a := buildAssertion(t, o, passkeySign)
	approval := &core.Assertion{CredentialID: "credential", AuthenticatorData: core.EncodeBase64(a.authData), ClientDataJSON: core.EncodeBase64(a.clientData), Signature: core.EncodeBase64(a.signature)}
	apply(core.LogEntry{Type: "set-recovery", Text: text, Approval: approval})
	return state, member, passkeySign
}

// enroll2Text builds the lionkey-approval-v1 canonical text for machine m2.
func enroll2Text(t *testing.T, state core.TrustState, member ed25519.PrivateKey, transport, commitHex, nonceMB64 string) string {
	t.Helper()
	newEnc := bytes.Repeat([]byte{6}, 32)
	newMember := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{2}, 32))
	words, err := core.MachineWords(newEnc, enroll2Pub(newMember))
	if err != nil {
		t.Fatal(err)
	}
	h := sha256.Sum256([]byte("m2"))
	return enroll2Canonical(t, "lionkey-approval-v1", map[string]string{"kind": "enroll2", "vault": state.VaultID,
		"rp": enroll2Staging, "ceremony": "ceremony", "transport": transport, "machine": "m2",
		"name-sha256": hex.EncodeToString(h[:]), "enc-pub": core.EncodeBase64(newEnc),
		"sign-pub": core.EncodeBase64(enroll2Pub(newMember)), "machine-words": core.JoinWords(words),
		"commit": commitHex, "nonce-m": nonceMB64, "verifier": "m1", "issued": strconv.FormatInt(enroll2Now, 10),
		"expires": strconv.FormatInt(enroll2Now+600000, 10)})
}

// enroll2Entry builds the unsigned enroll entry for m2 plus its approval text and SAS code.
func enroll2Entry(t *testing.T, state core.TrustState, member ed25519.PrivateKey, transport string) (core.LogEntry, string, string) {
	t.Helper()
	newEnc := bytes.Repeat([]byte{6}, 32)
	newMember := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{2}, 32))
	bundle, err := core.PKBundle(newEnc, enroll2Pub(newMember))
	if err != nil {
		t.Fatal(err)
	}
	rN := bytes.Repeat([]byte{9}, 32)
	nonceM := bytes.Repeat([]byte{10}, 16)
	commit, err := core.EnrollCommit(bundle, rN)
	if err != nil {
		t.Fatal(err)
	}
	tb, err := core.TransportByte(transport)
	if err != nil {
		t.Fatal(err)
	}
	sas6, _, err := core.EnrollSASv2(tb, bundle, rN, nonceM, enroll2Pub(member), state.VaultID, "ceremony")
	if err != nil {
		t.Fatal(err)
	}
	text := enroll2Text(t, state, member, transport, hex.EncodeToString(commit), core.EncodeBase64(nonceM))
	return core.LogEntry{Type: "enroll", Seq: state.Seq + 1, Prev: state.Head, Text: text, Extra: core.EncodeBase64(rN)}, text, sas6
}

// enroll2Approval builds a b64url-encoded passkey assertion over the given action and origin.
func enroll2Approval(t *testing.T, sign func([]byte) []byte, action, origin string, flags byte) *core.Assertion {
	t.Helper()
	a := buildAssertion(t, assertionOptions{typ: "webauthn.get", origin: origin, challenge: ActionChallenge(action),
		rp: enroll2Staging, flags: flags}, sign)
	return &core.Assertion{CredentialID: "credential", AuthenticatorData: core.EncodeBase64(a.authData),
		ClientDataJSON: core.EncodeBase64(a.clientData), Signature: core.EncodeBase64(a.signature)}
}

// TestEnroll2CoreVerifierAccepts runs the E2E-8 enroll2 path with the real verifier for both transports.
func TestEnroll2CoreVerifierAccepts(t *testing.T) {
	for _, transport := range []string{"lan", "relay"} {
		t.Run(transport, func(t *testing.T) {
			state, member, sign := enroll2CorePrefix(t)
			e, text, sas6 := enroll2Entry(t, state, member, transport)
			preimage, err := core.EnrollChallengePreimage(text, sas6)
			if err != nil {
				t.Fatal(err)
			}
			e.Approval = enroll2Approval(t, sign, preimage, "https://"+enroll2Staging, 0x05)
			if err := core.SignEntry(&e, "m1", member); err != nil {
				t.Fatal(err)
			}
			next, err := core.ApplyEntry(state, e, CoreVerifier{}, enroll2Now)
			if err != nil {
				t.Fatal(err)
			}
			if next.Machines["m2"] == nil || next.Machines["m2"].AddedSeq != e.Seq {
				t.Fatalf("m2 not enrolled correctly: %+v", next.Machines["m2"])
			}
			_, fields, err := core.VerifyApprovalPreimage(state, CoreVerifier{}, text, preimage, *e.Approval, enroll2Now)
			if err != nil {
				t.Fatal(err)
			}
			if fields["kind"] != "enroll2" {
				t.Fatalf("kind = %q, want enroll2", fields["kind"])
			}
		})
	}
}

// TestEnroll2CoreVerifierRejects checks each approval failure against the real verifier.
func TestEnroll2CoreVerifierRejects(t *testing.T) {
	badCode := func(sas6 string) string {
		if sas6 == "000000" {
			return "000001"
		}
		return "000000"
	}
	pre := func(t *testing.T, text, code string) string {
		p, err := core.EnrollChallengePreimage(text, code)
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	bundleOf := func(t *testing.T) []byte {
		b, err := core.PKBundle(bytes.Repeat([]byte{6}, 32), enroll2Pub(ed25519.NewKeyFromSeed(bytes.Repeat([]byte{2}, 32))))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	cases := []struct {
		name        string
		allowCommit bool
		run         func(t *testing.T, state core.TrustState, member ed25519.PrivateKey, sign func([]byte) []byte, e core.LogEntry, text, sas6 string, try func(core.LogEntry) error) error
	}{
		{"wrong-code", false, func(t *testing.T, _ core.TrustState, _ ed25519.PrivateKey, sign func([]byte) []byte, e core.LogEntry, text, sas6 string, try func(core.LogEntry) error) error {
			e.Approval = enroll2Approval(t, sign, pre(t, text, badCode(sas6)), "https://"+enroll2Staging, 0x05)
			return try(e)
		}},
		{"old-style-challenge", false, func(t *testing.T, _ core.TrustState, _ ed25519.PrivateKey, sign func([]byte) []byte, e core.LogEntry, text, _ string, try func(core.LogEntry) error) error {
			e.Approval = enroll2Approval(t, sign, text, "https://"+enroll2Staging, 0x05)
			return try(e)
		}},
		{"relay-code-for-lan", false, func(t *testing.T, state core.TrustState, member ed25519.PrivateKey, sign func([]byte) []byte, e core.LogEntry, text, _ string, try func(core.LogEntry) error) error {
			tb, err := core.TransportByte("relay")
			if err != nil {
				t.Fatal(err)
			}
			sasRelay, _, err := core.EnrollSASv2(tb, bundleOf(t), bytes.Repeat([]byte{9}, 32), bytes.Repeat([]byte{10}, 16), enroll2Pub(member), state.VaultID, "ceremony")
			if err != nil {
				t.Fatal(err)
			}
			e.Approval = enroll2Approval(t, sign, pre(t, text, sasRelay), "https://"+enroll2Staging, 0x05)
			return try(e)
		}},
		{"no-user-verification", false, func(t *testing.T, _ core.TrustState, _ ed25519.PrivateKey, sign func([]byte) []byte, e core.LogEntry, text, sas6 string, try func(core.LogEntry) error) error {
			e.Approval = enroll2Approval(t, sign, pre(t, text, sas6), "https://"+enroll2Staging, 0x01)
			return try(e)
		}},
		{"wrong-origin", false, func(t *testing.T, _ core.TrustState, _ ed25519.PrivateKey, sign func([]byte) []byte, e core.LogEntry, text, sas6 string, try func(core.LogEntry) error) error {
			e.Approval = enroll2Approval(t, sign, pre(t, text, sas6), "https://evil.example", 0x05)
			return try(e)
		}},
		{"commit-changed-after-approval", true, func(t *testing.T, state core.TrustState, member ed25519.PrivateKey, sign func([]byte) []byte, e core.LogEntry, text, sas6 string, try func(core.LogEntry) error) error {
			commit2, err := core.EnrollCommit(bundleOf(t), bytes.Repeat([]byte{11}, 32))
			if err != nil {
				t.Fatal(err)
			}
			e.Approval = enroll2Approval(t, sign, pre(t, text, sas6), "https://"+enroll2Staging, 0x05)
			e.Text = enroll2Text(t, state, member, "lan", hex.EncodeToString(commit2), core.EncodeBase64(bytes.Repeat([]byte{10}, 16)))
			return try(e)
		}},
		{"unpinned-second-key", false, func(t *testing.T, _ core.TrustState, _ ed25519.PrivateKey, _ func([]byte) []byte, e core.LogEntry, text, sas6 string, try func(core.LogEntry) error) error {
			_, sign2 := es256Signer(t)
			e.Approval = enroll2Approval(t, sign2, pre(t, text, sas6), "https://"+enroll2Staging, 0x05)
			return try(e)
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			state, member, sign := enroll2CorePrefix(t)
			e, text, sas6 := enroll2Entry(t, state, member, "lan")
			try := func(e core.LogEntry) error {
				if err := core.SignEntry(&e, "m1", member); err != nil {
					t.Fatal(err)
				}
				_, err := core.ApplyEntry(state, e, CoreVerifier{}, enroll2Now)
				return err
			}
			err := c.run(t, state, member, sign, e, text, sas6, try)
			if err == nil {
				t.Fatalf("case %q: expected error", c.name)
			}
			var le *core.LogError
			if !errors.As(err, &le) {
				t.Fatalf("case %q: got %T %v, want *core.LogError", c.name, err, err)
			}
			if le.Reason == "commit" && c.allowCommit {
				return
			}
			if le.Reason != "approval" {
				t.Fatalf("case %q: reason = %q, want approval", c.name, le.Reason)
			}
		})
	}
}
