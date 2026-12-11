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

func TestTrustLogWithCoreVerifier(t *testing.T) {
	const now int64 = 1700000000000
	const staging = "staging-app.lionkey.com.tw"
	cose, passkeySign := es256Signer(t) // coseES256 uses the CBOR encoder.
	member := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{1}, 32))
	newMember := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{2}, 32))
	recovered := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{4}, 32))
	enc := bytes.Repeat([]byte{5}, 32)
	newEnc := bytes.Repeat([]byte{6}, 32)
	recoverEnc := bytes.Repeat([]byte{7}, 32)
	code, err := core.NewRecoveryCode(bytes.NewReader(bytes.Repeat([]byte{8}, 64)))
	if err != nil {
		t.Fatal(err)
	}
	salt := bytes.Repeat([]byte{3}, 16)
	keys, err := core.DeriveRecoveryKeys(code, salt)
	if err != nil {
		t.Fatal(err)
	}
	canonical := func(header string, values map[string]string) string {
		t.Helper()
		text, err := core.BuildCanonical(header, values)
		if err != nil {
			t.Fatal(err)
		}
		return text
	}
	digest := func(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }
	pub := func(k ed25519.PrivateKey) []byte { return k.Public().(ed25519.PublicKey) }
	machine := func(id string, e []byte, k ed25519.PrivateKey) map[string]string {
		return map[string]string{"machine": id, "name-sha256": digest([]byte(id)), "enc-pub": core.EncodeBase64(e), "sign-pub": core.EncodeBase64(pub(k))}
	}
	assertion := func(text, rp string) *core.Assertion {
		o := assertionOptions{typ: "webauthn.get", origin: "https://" + rp, challenge: ActionChallenge(text), rp: rp, flags: 0x05}
		a := buildAssertion(t, o, passkeySign)
		return &core.Assertion{CredentialID: "credential", AuthenticatorData: core.EncodeBase64(a.authData), ClientDataJSON: core.EncodeBase64(a.clientData), Signature: core.EncodeBase64(a.signature)}
	}
	buildPrefix := func(rp string) (core.TrustState, core.LogEntry) {
		state := core.NewTrustState()
		apply := func(e core.LogEntry, signer string, key ed25519.PrivateKey) core.LogEntry {
			t.Helper()
			if state.Initialized {
				e.Seq = state.Seq + 1
				e.Prev = state.Head
			} else {
				e.Prev = "-"
			}
			if err := core.SignEntry(&e, signer, key); err != nil {
				t.Fatal(err)
			}
			state, err = core.ApplyEntry(state, e, CoreVerifier{}, now)
			if err != nil {
				t.Fatal(err)
			}
			return e
		}
		v := machine("m1", enc, member)
		v["rp"], v["origin"] = rp, "https://"+rp
		v["passkey-id"], v["passkey-cose-sha256"] = "credential", digest(cose)
		v["registration-challenge"], v["created"] = core.EncodeBase64(make([]byte, 32)), strconv.FormatInt(now, 10)
		apply(core.LogEntry{Type: "genesis", Text: canonical("lionkey-genesis-v1", v), Passkeys: []core.Passkey{{ID: "credential", COSE: core.EncodeBase64(cose)}}}, "m1", member)
		v = map[string]string{"vault": state.VaultID, "salt": core.EncodeBase64(salt), "recovery-pub": core.EncodeBase64(keys.EncPub), "recovery-sign-pub": core.EncodeBase64(keys.SignPub), "issued": strconv.FormatInt(now, 10)}
		recoveryText := canonical("lionkey-recovery-v1", v)
		apply(core.LogEntry{Type: "set-recovery", Text: recoveryText, Approval: assertion(recoveryText, rp)}, "m1", member)
		bundle, err := core.PKBundle(newEnc, pub(newMember))
		if err != nil {
			t.Fatal(err)
		}
		rn, nonce := bytes.Repeat([]byte{9}, 32), bytes.Repeat([]byte{10}, 16)
		commit, err := core.EnrollCommit(bundle, rn)
		if err != nil {
			t.Fatal(err)
		}
		_, sas, _, err := core.EnrollSAS(bundle, rn, nonce, pub(member), state.VaultID)
		if err != nil {
			t.Fatal(err)
		}
		words, err := core.MachineWords(newEnc, pub(newMember))
		if err != nil {
			t.Fatal(err)
		}
		v = machine("m2", newEnc, newMember)
		v["kind"], v["vault"], v["rp"] = "enroll", state.VaultID, rp
		v["ceremony"], v["machine-words"], v["commit"] = "ceremony", core.JoinWords(words), hex.EncodeToString(commit)
		v["nonce-m"], v["verifier"], v["sas"] = core.EncodeBase64(nonce), "m1", core.JoinWords(sas)
		v["issued"], v["expires"] = strconv.FormatInt(now, 10), strconv.FormatInt(now+900000, 10)
		text := canonical("lionkey-approval-v1", v)
		e := core.LogEntry{Seq: state.Seq + 1, Prev: state.Head, Type: "enroll", Text: text, Extra: core.EncodeBase64(rn), Approval: assertion(text, rp)}
		if err := core.SignEntry(&e, "m1", member); err != nil {
			t.Fatal(err)
		}
		return state, e
	}
	state, enroll := buildPrefix(staging)
	beforeEnroll := state
	state, err = core.ApplyEntry(state, enroll, CoreVerifier{}, now)
	if err != nil {
		t.Fatal(err)
	}
	v := machine("r1", recoverEnc, recovered)
	v["vault"], v["revoke"], v["issued"], v["effective"] = state.VaultID, "m1", strconv.FormatInt(now, 10), strconv.FormatInt(now+core.RecoveryDelayMS, 10)
	recovery := core.LogEntry{Seq: state.Seq + 1, Prev: state.Head, Type: "recover-machine", Text: canonical("lionkey-recover-machine-v1", v)}
	if err := core.SignEntry(&recovery, "recovery", keys.SignPriv); err != nil {
		t.Fatal(err)
	}
	state, err = core.ApplyEntry(state, recovery, CoreVerifier{}, now)
	if err != nil {
		t.Fatal(err)
	}
	v = map[string]string{"vault": state.VaultID, "rp": staging, "recover-seq": strconv.FormatUint(recovery.Seq, 10), "machine": "r1", "issued": strconv.FormatInt(now, 10), "nonce": core.EncodeBase64(bytes.Repeat([]byte{11}, 16))}
	text := canonical("lionkey-cancel-recover-v1", v)
	cancel := core.LogEntry{Seq: state.Seq + 1, Prev: state.Head, Type: "cancel-recover", Text: text, Approval: assertion(text, staging)}
	if err := core.SignEntry(&cancel, "m1", member); err != nil {
		t.Fatal(err)
	}
	if _, err := core.ApplyEntry(state, cancel, CoreVerifier{}, now); err != nil {
		t.Fatal(err)
	}
	checkApproval := func(err error) {
		t.Helper()
		var le *core.LogError
		if !errors.As(err, &le) || le.Reason != "approval" {
			t.Fatalf("got %v, want approval", err)
		}
	}
	t.Run("modified signature", func(t *testing.T) {
		bad := enroll
		a := *enroll.Approval
		sig, err := core.DecodeBase64(a.Signature)
		if err != nil {
			t.Fatal(err)
		}
		sig[len(sig)-1] ^= 1
		a.Signature = core.EncodeBase64(sig)
		bad.Approval = &a
		if err := core.SignEntry(&bad, "m1", member); err != nil {
			t.Fatal(err)
		}
		_, err = core.ApplyEntry(beforeEnroll, bad, CoreVerifier{}, now)
		checkApproval(err)
	})
	t.Run("different RP", func(t *testing.T) {
		other, entry := buildPrefix("app.lionkey.com.tw")
		entry.Approval = enroll.Approval
		if err := core.SignEntry(&entry, "m1", member); err != nil {
			t.Fatal(err)
		}
		_, err := core.ApplyEntry(other, entry, CoreVerifier{}, now)
		checkApproval(err)
	})
}
