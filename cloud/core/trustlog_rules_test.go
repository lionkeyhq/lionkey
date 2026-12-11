package core

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"testing"
)

type testLog struct {
	t         testing.TB
	now       int64
	entries   []LogEntry
	state     TrustState
	keys      map[string]ed25519.PrivateKey
	encPubs   map[string][]byte
	recovery  RecoveryKeys
	passkeyID string
	cose      []byte
}

func newTestLog(t testing.TB) *testLog {
	t.Helper()
	code, err := NewRecoveryCode(bytes.NewReader(bytes.Repeat([]byte{7}, 64)))
	if err != nil {
		t.Fatal(err)
	}
	recovery, err := DeriveRecoveryKeys(code, bytes.Repeat([]byte{3}, 16))
	if err != nil {
		t.Fatal(err)
	}
	l := &testLog{t: t, now: 1700000000000, state: NewTrustState(), keys: make(map[string]ed25519.PrivateKey), encPubs: make(map[string][]byte), recovery: recovery, passkeyID: "passkey", cose: []byte("cose:test")}
	for _, id := range []string{"m1", "m2", "m3", "r1", "r2", "recovery", "unknown"} {
		l.key(id)
	}
	return l
}

func (l *testLog) key(id string) {
	l.t.Helper()
	if _, ok := l.keys[id]; ok {
		return
	}
	seed := sha256.Sum256([]byte("sign:" + id))
	enc := sha256.Sum256([]byte("enc:" + id))
	l.keys[id] = ed25519.NewKeyFromSeed(seed[:])
	l.encPubs[id] = append([]byte(nil), enc[:]...)
}
func (l *testLog) nonce(tag string) []byte {
	h := sha256.Sum256([]byte(fmt.Sprintf("%s:%d", tag, len(l.entries))))
	return h[:16]
}
func (l *testLog) canonical(header string, values map[string]string) string {
	l.t.Helper()
	text, err := BuildCanonical(header, values)
	if err != nil {
		l.t.Fatal(err)
	}
	return text
}
func (l *testLog) machineValues(id string) map[string]string {
	l.key(id)
	return map[string]string{"machine": id, "name-sha256": logHash(id), "enc-pub": EncodeBase64(l.encPubs[id]), "sign-pub": EncodeBase64(l.keys[id].Public().(ed25519.PublicKey))}
}
func (l *testLog) sign(e *LogEntry, signer string) {
	l.t.Helper()
	e.Seq = 0
	e.Prev = "-"
	if l.state.Initialized {
		e.Seq = l.state.Seq + 1
		e.Prev = l.state.Head
	}
	key := l.keys[signer]
	if signer == "recovery" {
		key = l.recovery.SignPriv
	}
	if err := SignEntry(e, signer, key); err != nil {
		l.t.Fatal(err)
	}
}
func (l *testLog) apply(e LogEntry) error {
	next, err := ApplyEntry(l.state, e, fakeVerifier{}, l.now)
	if err == nil {
		l.state = next
		l.entries = append(l.entries, e)
	}
	return err
}
func (l *testLog) approve(text string) *Assertion {
	h := sha256.Sum256(append(append([]byte(nil), l.cose...), []byte(text)...))
	return &Assertion{CredentialID: l.passkeyID, AuthenticatorData: "AA", ClientDataJSON: "AA", Signature: EncodeBase64(h[:])}
}
func (l *testLog) genesis() LogEntry {
	v := l.machineValues("m1")
	v["rp"] = "example.com"
	v["origin"] = "https://example.com"
	v["passkey-id"] = l.passkeyID
	v["passkey-cose-sha256"] = logHash(string(l.cose))
	v["registration-challenge"] = EncodeBase64(make([]byte, 32))
	v["created"] = strconv.FormatInt(l.now, 10)
	e := LogEntry{Type: "genesis", Text: l.canonical("lionkey-genesis-v1", v), Passkeys: []Passkey{{ID: l.passkeyID, COSE: EncodeBase64(l.cose)}}}
	l.sign(&e, "m1")
	return e
}
func (l *testLog) setRecovery(signer string) LogEntry {
	v := map[string]string{"vault": l.state.VaultID, "salt": EncodeBase64(bytes.Repeat([]byte{3}, 16)), "recovery-pub": EncodeBase64(l.recovery.EncPub), "recovery-sign-pub": EncodeBase64(l.recovery.SignPub), "issued": strconv.FormatInt(l.now, 10)}
	e := LogEntry{Type: "set-recovery", Text: l.canonical("lionkey-recovery-v1", v)}
	e.Approval = l.approve(e.Text)
	l.sign(&e, signer)
	return e
}
func (l *testLog) enrollText(verifier, machine string, issued int64, rN, nonceM []byte) string {
	l.t.Helper()
	v := l.machineValues(machine)
	bundle, err := PKBundle(l.encPubs[machine], l.keys[machine].Public().(ed25519.PublicKey))
	if err != nil {
		l.t.Fatal(err)
	}
	commit, err := EnrollCommit(bundle, rN)
	if err != nil {
		l.t.Fatal(err)
	}
	_, sas, _, err := EnrollSAS(bundle, rN, nonceM, l.keys[verifier].Public().(ed25519.PublicKey), l.state.VaultID)
	if err != nil {
		l.t.Fatal(err)
	}
	words, err := MachineWords(l.encPubs[machine], l.keys[machine].Public().(ed25519.PublicKey))
	if err != nil {
		l.t.Fatal(err)
	}
	v["kind"] = "enroll"
	v["vault"] = l.state.VaultID
	v["rp"] = l.state.RPID
	v["ceremony"] = "ceremony"
	v["machine-words"] = JoinWords(words)
	v["commit"] = hex.EncodeToString(commit)
	v["nonce-m"] = EncodeBase64(nonceM)
	v["verifier"] = verifier
	v["sas"] = JoinWords(sas)
	v["issued"] = strconv.FormatInt(issued, 10)
	v["expires"] = strconv.FormatInt(issued+900000, 10)
	return l.canonical(ApprovalHeader, v)
}
func (l *testLog) enroll(verifier, machine string) LogEntry {
	rN := sha256.Sum256([]byte("rn:" + machine))
	text := l.enrollText(verifier, machine, l.now, rN[:], l.nonce("enroll"))
	e := LogEntry{Type: "enroll", Text: text, Extra: EncodeBase64(rN[:]), Approval: l.approve(text)}
	l.sign(&e, verifier)
	return e
}
func (l *testLog) revokeMachine(signer, target string, issued int64) LogEntry {
	l.key(target)
	pub := l.keys[target].Public().(ed25519.PublicKey)
	fp := sha256.Sum256(pub)
	words, err := MachineWords(l.encPubs[target], pub)
	if err != nil {
		l.t.Fatal(err)
	}
	v := map[string]string{"kind": "revoke-machine", "vault": l.state.VaultID, "rp": l.state.RPID, "target": target, "target-fp": hex.EncodeToString(fp[:8]), "target-words": JoinWords(words), "issued": strconv.FormatInt(issued, 10), "nonce": EncodeBase64(l.nonce("revoke-machine"))}
	text := l.canonical(ApprovalHeader, v)
	e := LogEntry{Type: "revoke-machine", Text: text, Approval: l.approve(text)}
	l.sign(&e, signer)
	return e
}
func (l *testLog) revokeGrant(signer, target, items string, issued int64) LogEntry {
	l.key(target)
	fp := sha256.Sum256(l.keys[target].Public().(ed25519.PublicKey))
	v := map[string]string{"kind": "revoke-grant", "vault": l.state.VaultID, "rp": l.state.RPID, "target": target, "target-fp": hex.EncodeToString(fp[:8]), "items": items, "issued": strconv.FormatInt(issued, 10), "nonce": EncodeBase64(l.nonce("revoke-grant"))}
	text := l.canonical(ApprovalHeader, v)
	e := LogEntry{Type: "revoke-grant", Text: text, Approval: l.approve(text)}
	l.sign(&e, signer)
	return e
}
func (l *testLog) recoverMachine(machine string, revoke []string, issued int64) LogEntry {
	v := l.machineValues(machine)
	v["vault"] = l.state.VaultID
	v["revoke"] = strings.Join(revoke, ",")
	if len(revoke) == 0 {
		v["revoke"] = "-"
	}
	v["issued"] = strconv.FormatInt(issued, 10)
	v["effective"] = strconv.FormatInt(issued+RecoveryDelayMS, 10)
	e := LogEntry{Type: "recover-machine", Text: l.canonical("lionkey-recover-machine-v1", v)}
	l.sign(&e, "recovery")
	return e
}
func (l *testLog) cancelRecover(signer string, recoverSeq uint64, machine string, issued int64) LogEntry {
	v := map[string]string{"vault": l.state.VaultID, "rp": l.state.RPID, "recover-seq": strconv.FormatUint(recoverSeq, 10), "machine": machine, "issued": strconv.FormatInt(issued, 10), "nonce": EncodeBase64(l.nonce("cancel"))}
	text := l.canonical("lionkey-cancel-recover-v1", v)
	e := LogEntry{Type: "cancel-recover", Text: text, Approval: l.approve(text)}
	l.sign(&e, signer)
	return e
}
func (l *testLog) change(e *LogEntry, key, value string) {
	l.t.Helper()
	h, v, err := ParseCanonical(e.Text)
	if err != nil {
		l.t.Fatal(err)
	}
	v[key] = value
	e.Text = l.canonical(h, v)
	if e.Approval != nil {
		e.Approval = l.approve(e.Text)
	}
	l.sign(e, e.Signer)
}
func (l *testLog) mustApply(e LogEntry) {
	l.t.Helper()
	if err := l.apply(e); err != nil {
		l.t.Fatal(err)
	}
}
func wantReason(t testing.TB, err error, reason string) {
	t.Helper()
	var le *LogError
	if !errors.As(err, &le) || le.Reason != reason {
		t.Fatalf("got %v, want reason %q", err, reason)
	}
}

func TestSetRecoveryNeedsPasskey(t *testing.T) {
	for _, tc := range []struct {
		name     string
		approval string
		want     string
	}{
		{"missing", "missing", "approval"},
		{"invalid", "invalid", "approval"},
		{"valid", "valid", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l := newTestLog(t)
			l.mustApply(l.genesis())
			e := l.setRecovery("m1")
			if tc.approval == "missing" {
				e.Approval = nil
			} else {
				e.Approval = l.approve(e.Text)
				if tc.approval == "invalid" {
					e.Approval.Signature = EncodeBase64(make([]byte, 32))
				}
			}
			l.sign(&e, "m1")
			err := l.apply(e)
			if tc.want != "" {
				wantReason(t, err, tc.want)
			} else if err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestVerifyApproval(t *testing.T) {
	l := newTestLog(t)
	l.mustApply(l.genesis())
	enroll := l.enroll("m1", "m2")
	t.Run("valid enroll", func(t *testing.T) {
		header, values, err := VerifyApproval(l.state, fakeVerifier{}, enroll.Text, *enroll.Approval, l.now)
		if err != nil || header != ApprovalHeader || values["kind"] != "enroll" || values["vault"] != l.state.VaultID || values["rp"] != l.state.RPID || values["machine"] != "m2" {
			t.Fatalf("header %q values %v error %v", header, values, err)
		}
	})
	for _, tc := range []struct{ name, key, value string }{
		{"wrong vault", "vault", strings.Repeat("0", 64)},
		{"wrong rp", "rp", "other.example.com"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			changed := enroll
			l.change(&changed, tc.key, tc.value)
			if _, _, err := VerifyApproval(l.state, fakeVerifier{}, changed.Text, *changed.Approval, l.now); err == nil {
				t.Fatal("accepted mismatched " + tc.key)
			}
		})
	}
	t.Run("untrusted passkey", func(t *testing.T) {
		a := *enroll.Approval
		a.CredentialID = "untrusted"
		if _, _, err := VerifyApproval(l.state, fakeVerifier{}, enroll.Text, a, l.now); !errors.Is(err, ErrUntrustedPasskey) {
			t.Fatalf("got %v, want ErrUntrustedPasskey", err)
		}
	})
	t.Run("recovery header", func(t *testing.T) {
		e := l.setRecovery("m1")
		if _, _, err := VerifyApproval(l.state, fakeVerifier{}, e.Text, *l.approve(e.Text), l.now); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("valid cancel", func(t *testing.T) {
		e := l.cancelRecover("m1", 1, "r1", l.now)
		header, values, err := VerifyApproval(l.state, fakeVerifier{}, e.Text, *e.Approval, l.now)
		if err != nil || header != "lionkey-cancel-recover-v1" || values["machine"] != "r1" {
			t.Fatalf("header %q values %v error %v", header, values, err)
		}
	})
	t.Run("bad signature", func(t *testing.T) {
		a := *enroll.Approval
		a.Signature = "AA"
		if _, _, err := VerifyApproval(l.state, fakeVerifier{}, enroll.Text, a, l.now); err == nil {
			t.Fatal("accepted bad signature")
		}
	})
	t.Run("nil verifier", func(t *testing.T) {
		if _, _, err := VerifyApproval(l.state, nil, enroll.Text, *enroll.Approval, l.now); err == nil {
			t.Fatal("accepted nil verifier")
		}
	})
}

func TestEnrollAccepts(t *testing.T) {
	t.Run("enroll and sign", func(t *testing.T) {
		l := newTestLog(t)
		l.mustApply(l.genesis())
		l.mustApply(l.setRecovery("m1"))
		l.mustApply(l.enroll("m1", "m2"))
		if _, ok := l.state.Active("m2", l.now); !ok {
			t.Fatal("m2 inactive")
		}
		l.mustApply(l.revokeGrant("m2", "m1", "item=label", l.now))
	})
}

func TestEnrollRejects(t *testing.T) {
	cases := []struct {
		name, reason string
		setup        func(*testLog)
		change       func(*testLog, *LogEntry)
	}{
		{"wrong r_N", "commit", nil, func(l *testLog, e *LogEntry) {
			e.Extra = EncodeBase64(make([]byte, 32))
			l.sign(e, "m1")
		}},
		{"wrong verifier key for sas", "sas", nil, func(l *testLog, e *LogEntry) {
			rn, _ := DecodeBase64(e.Extra)
			_, v, _ := ParseCanonical(e.Text)
			nonce, _ := DecodeBase64(v["nonce-m"])
			text := l.enrollText("m3", "m2", l.now, rn, nonce)
			_, w, _ := ParseCanonical(text)
			l.change(e, "sas", w["sas"])
		}},
		{"signer differs from verifier", "signer", nil, func(l *testLog, e *LogEntry) { l.sign(e, "m3") }},
		{"verifier revoked", "revoked", func(l *testLog) { l.mustApply(l.revokeMachine("m1", "m1", l.now)) }, nil},
		{"untrusted passkey", "approval", nil, func(l *testLog, e *LogEntry) {
			e.Approval.CredentialID = "untrusted"
			l.sign(e, "m1")
		}},
		{"window too long", "window", nil, func(l *testLog, e *LogEntry) { l.change(e, "expires", strconv.FormatInt(l.now+900001, 10)) }},
		{"empty window", "window", nil, func(l *testLog, e *LogEntry) { l.change(e, "expires", strconv.FormatInt(l.now, 10)) }},
		{"duplicate machine", "duplicate", nil, func(l *testLog, e *LogEntry) { *e = l.enroll("m1", "m1") }},
		{"reserved machine", "duplicate", nil, func(l *testLog, e *LogEntry) { *e = l.enroll("m1", "recovery") }},
		{"duplicate signing key", "duplicate", nil, func(l *testLog, e *LogEntry) {
			l.keys["m2"] = l.keys["m1"]
			*e = l.enroll("m1", "m2")
		}},
		{"future issued", "window", nil, func(l *testLog, e *LogEntry) { l.change(e, "issued", strconv.FormatInt(l.now+360000, 10)) }},
		{"no recovery kit", "recovery_required", nil, nil},
		{"wrong machine words", "words", nil, func(l *testLog, e *LogEntry) {
			words, _ := MachineWords(l.encPubs["m3"], l.keys["m3"].Public().(ed25519.PublicKey))
			l.change(e, "machine-words", JoinWords(words))
		}},
		{"replayed nonce-m", "duplicate", func(l *testLog) { l.mustApply(l.enroll("m1", "m3")) }, func(l *testLog, e *LogEntry) {
			_, old, _ := ParseCanonical(l.entries[len(l.entries)-1].Text)
			l.change(e, "nonce-m", old["nonce-m"])
		}},
		{"missing extra", "commit", nil, func(l *testLog, e *LogEntry) {
			e.Extra = ""
			l.sign(e, "m1")
		}},
		{"missing approval", "approval", nil, func(l *testLog, e *LogEntry) {
			e.Approval = nil
			l.sign(e, "m1")
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			l := newTestLog(t)
			l.mustApply(l.genesis())
			if tc.name != "no recovery kit" {
				l.mustApply(l.setRecovery("m1"))
			}
			if tc.setup != nil {
				tc.setup(l)
			}
			e := l.enroll("m1", "m2")
			if tc.change != nil {
				tc.change(l, &e)
			}
			wantReason(t, l.apply(e), tc.reason)
		})
	}
}

func TestRevokeMachineThenVerifierRejected(t *testing.T) {
	t.Run("revoked verifier", func(t *testing.T) {
		l := newTestLog(t)
		l.mustApply(l.genesis())
		l.mustApply(l.setRecovery("m1"))
		l.mustApply(l.enroll("m1", "m2"))
		l.mustApply(l.revokeMachine("m1", "m2", l.now))
		wantReason(t, l.apply(l.enroll("m2", "m3")), "revoked")
	})
}
func TestRevokeMachineIsLogOrdered(t *testing.T) {
	t.Run("backdated entry", func(t *testing.T) {
		l := newTestLog(t)
		l.mustApply(l.genesis())
		l.mustApply(l.setRecovery("m1"))
		l.mustApply(l.enroll("m1", "m2"))
		l.now += 2000
		l.mustApply(l.revokeMachine("m1", "m2", l.now))
		wantReason(t, l.apply(l.revokeGrant("m2", "m1", "item=label", l.now-1000)), "revoked")
	})
}
func TestRevokeMachineRejects(t *testing.T) {
	cases := []struct {
		name, reason string
		setup        func(*testLog)
		change       func(*testLog, *LogEntry)
	}{
		{"unknown target", "signer", nil, func(l *testLog, e *LogEntry) { *e = l.revokeMachine("m1", "unknown", l.now) }},
		{"already revoked", "revoked", func(l *testLog) { l.mustApply(l.revokeMachine("m1", "m2", l.now)) }, nil},
		{"wrong target fingerprint", "words", nil, func(l *testLog, e *LogEntry) { l.change(e, "target-fp", strings.Repeat("0", 16)) }},
		{"wrong target words", "words", nil, func(l *testLog, e *LogEntry) {
			w, _ := MachineWords(l.encPubs["m3"], l.keys["m3"].Public().(ed25519.PublicKey))
			l.change(e, "target-words", JoinWords(w))
		}},
		{"replayed nonce", "duplicate", func(l *testLog) { l.mustApply(l.revokeGrant("m1", "m1", "item=label", l.now)) }, func(l *testLog, e *LogEntry) {
			_, v, _ := ParseCanonical(l.entries[len(l.entries)-1].Text)
			l.change(e, "nonce", v["nonce"])
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			l := newTestLog(t)
			l.mustApply(l.genesis())
			l.mustApply(l.setRecovery("m1"))
			l.mustApply(l.enroll("m1", "m2"))
			if tc.setup != nil {
				tc.setup(l)
			}
			e := l.revokeMachine("m1", "m2", l.now)
			if tc.change != nil {
				tc.change(l, &e)
			}
			wantReason(t, l.apply(e), tc.reason)
		})
	}
}
func TestSetRecoveryOnce(t *testing.T) {
	t.Run("second set", func(t *testing.T) {
		l := newTestLog(t)
		l.mustApply(l.genesis())
		l.mustApply(l.setRecovery("m1"))
		wantReason(t, l.apply(l.setRecovery("m1")), "recovery")
	})
	t.Run("non-member", func(t *testing.T) {
		l := newTestLog(t)
		l.mustApply(l.genesis())
		wantReason(t, l.apply(l.setRecovery("m2")), "signer")
	})
}
func TestRevokeGrantMax(t *testing.T) {
	t.Run("maximum issued", func(t *testing.T) {
		l := newTestLog(t)
		l.now = 100
		l.mustApply(l.genesis())
		l.now = 300
		for _, issued := range []int64{200, 100, 300} {
			l.mustApply(l.revokeGrant("m1", "m1", "item=label", issued))
			want := int64(200)
			if issued == 300 {
				want = 300
			}
			if got := l.state.GrantRevocations["item|m1"]; got != want {
				t.Fatalf("got %d, want %d", got, want)
			}
		}
	})
}

func TestRecoverMachineDelay(t *testing.T) {
	l := newTestLog(t)
	l.mustApply(l.genesis())
	l.mustApply(l.setRecovery("m1"))
	e := l.recoverMachine("r1", nil, l.now)
	l.change(&e, "effective", strconv.FormatInt(l.now+24*60*60*1000, 10))
	wantReason(t, l.apply(e), "window")
	l.change(&e, "effective", strconv.FormatInt(l.now+72*60*60*1000, 10))
	l.mustApply(e)
}

func TestRecoverMachinePending(t *testing.T) {
	t.Run("activation boundaries", func(t *testing.T) {
		l := newTestLog(t)
		l.mustApply(l.genesis())
		l.mustApply(l.setRecovery("m1"))
		l.mustApply(l.enroll("m1", "m2"))
		at := l.now
		l.mustApply(l.recoverMachine("r1", []string{"m2"}, at))
		if _, ok := l.state.Active("r1", at+RecoveryDelayMS-1); ok {
			t.Fatal("r1 active early")
		}
		if _, ok := l.state.Active("m2", at+RecoveryDelayMS-1); !ok {
			t.Fatal("m2 inactive early")
		}
		if _, ok := l.state.Active("r1", at+RecoveryDelayMS); !ok {
			t.Fatal("r1 inactive")
		}
		if _, ok := l.state.Active("m2", at+RecoveryDelayMS); ok {
			t.Fatal("m2 active")
		}
		if _, ok := l.state.PendingRecovery(at); !ok {
			t.Fatal("missing pending recovery")
		}
		if _, ok := l.state.PendingRecovery(at + RecoveryDelayMS); ok {
			t.Fatal("still pending")
		}
	})
	t.Run("wrong effective", func(t *testing.T) {
		l := newTestLog(t)
		l.mustApply(l.genesis())
		l.mustApply(l.setRecovery("m1"))
		e := l.recoverMachine("r1", nil, l.now)
		l.change(&e, "effective", strconv.FormatInt(l.now+RecoveryDelayMS+1, 10))
		wantReason(t, l.apply(e), "window")
	})
	t.Run("second pending", func(t *testing.T) {
		l := newTestLog(t)
		l.mustApply(l.genesis())
		l.mustApply(l.setRecovery("m1"))
		l.mustApply(l.recoverMachine("r1", nil, l.now))
		wantReason(t, l.apply(l.recoverMachine("r2", nil, l.now)), "pending")
	})
	t.Run("second after maturity", func(t *testing.T) {
		l := newTestLog(t)
		l.mustApply(l.genesis())
		l.mustApply(l.setRecovery("m1"))
		l.mustApply(l.recoverMachine("r1", nil, l.now))
		l.now += RecoveryDelayMS
		l.mustApply(l.recoverMachine("r2", nil, l.now))
	})
	t.Run("member signs recovery", func(t *testing.T) {
		l := newTestLog(t)
		l.mustApply(l.genesis())
		l.mustApply(l.setRecovery("m1"))
		e := l.recoverMachine("r1", nil, l.now)
		l.sign(&e, "m1")
		wantReason(t, l.apply(e), "signer")
	})
	t.Run("recovery signs set", func(t *testing.T) {
		l := newTestLog(t)
		l.mustApply(l.genesis())
		e := l.setRecovery("recovery")
		wantReason(t, l.apply(e), "signer")
	})
	t.Run("no recovery kit", func(t *testing.T) {
		l := newTestLog(t)
		l.mustApply(l.genesis())
		wantReason(t, l.apply(l.recoverMachine("r1", nil, l.now)), "recovery_required")
	})
	t.Run("unknown revoked machine", func(t *testing.T) {
		l := newTestLog(t)
		l.mustApply(l.genesis())
		l.mustApply(l.setRecovery("m1"))
		wantReason(t, l.apply(l.recoverMachine("r1", []string{"unknown"}, l.now)), "recovery")
	})
	t.Run("reserved machine", func(t *testing.T) {
		l := newTestLog(t)
		l.mustApply(l.genesis())
		l.mustApply(l.setRecovery("m1"))
		wantReason(t, l.apply(l.recoverMachine("recovery", nil, l.now)), "duplicate")
	})
	t.Run("reserved genesis machine", func(t *testing.T) {
		l := newTestLog(t)
		e := l.genesis()
		l.change(&e, "machine", "recovery")
		l.sign(&e, "recovery")
		wantReason(t, l.apply(e), "duplicate")
	})
}
func TestCancelRecover(t *testing.T) {
	setup := func(t *testing.T) (*testLog, uint64) {
		l := newTestLog(t)
		l.mustApply(l.genesis())
		l.mustApply(l.setRecovery("m1"))
		l.mustApply(l.enroll("m1", "m2"))
		e := l.recoverMachine("r1", []string{"m2"}, l.now)
		l.mustApply(e)
		return l, e.Seq
	}
	t.Run("cancel before effective", func(t *testing.T) {
		l, seq := setup(t)
		l.mustApply(l.cancelRecover("m1", seq, "r1", l.now))
		if _, ok := l.state.Active("r1", l.now+10*RecoveryDelayMS); ok {
			t.Fatal("cancelled machine active")
		}
		if _, ok := l.state.Active("m2", l.now+10*RecoveryDelayMS); !ok {
			t.Fatal("m2 inactive")
		}
	})
	t.Run("missing approval", func(t *testing.T) {
		l, seq := setup(t)
		e := l.cancelRecover("m1", seq, "r1", l.now)
		e.Approval = nil
		l.sign(&e, "m1")
		wantReason(t, l.apply(e), "approval")
	})
	t.Run("untrusted passkey", func(t *testing.T) {
		l, seq := setup(t)
		e := l.cancelRecover("m1", seq, "r1", l.now)
		e.Approval.CredentialID = "untrusted"
		l.sign(&e, "m1")
		wantReason(t, l.apply(e), "approval")
	})
	t.Run("wrong rp", func(t *testing.T) {
		l, seq := setup(t)
		e := l.cancelRecover("m1", seq, "r1", l.now)
		l.change(&e, "rp", "other.example.com")
		wantReason(t, l.apply(e), "vault")
	})
	t.Run("at effective", func(t *testing.T) {
		l, seq := setup(t)
		l.now += RecoveryDelayMS
		wantReason(t, l.apply(l.cancelRecover("m1", seq, "r1", l.now)), "window")
	})
	t.Run("recovering signer", func(t *testing.T) {
		l, seq := setup(t)
		wantReason(t, l.apply(l.cancelRecover("r1", seq, "r1", l.now)), "revoked")
	})
	t.Run("revoked signer", func(t *testing.T) {
		l, seq := setup(t)
		l.mustApply(l.revokeMachine("m1", "m2", l.now))
		wantReason(t, l.apply(l.cancelRecover("m2", seq, "r1", l.now)), "revoked")
	})
	t.Run("wrong recovery sequence", func(t *testing.T) {
		l, seq := setup(t)
		wantReason(t, l.apply(l.cancelRecover("m1", seq+1, "r1", l.now)), "recovery")
	})
	t.Run("wrong machine", func(t *testing.T) {
		l, seq := setup(t)
		wantReason(t, l.apply(l.cancelRecover("m1", seq, "r2", l.now)), "recovery")
	})
	t.Run("double cancel", func(t *testing.T) {
		l, seq := setup(t)
		l.mustApply(l.cancelRecover("m1", seq, "r1", l.now))
		wantReason(t, l.apply(l.cancelRecover("m1", seq, "r1", l.now)), "duplicate")
	})
	t.Run("nonce replay on another recovery", func(t *testing.T) {
		l, seq := setup(t)
		first := l.cancelRecover("m1", seq, "r1", l.now)
		l.mustApply(first)
		second := l.recoverMachine("r2", nil, l.now)
		l.mustApply(second)
		e := l.cancelRecover("m1", second.Seq, "r2", l.now)
		_, values, _ := ParseCanonical(first.Text)
		l.change(&e, "nonce", values["nonce"])
		wantReason(t, l.apply(e), "duplicate")
	})
}

func (l *testLog) freezeRecover(signer string, recoverSeq uint64, machine string, approval bool) LogEntry {
	v := map[string]string{"vault": l.state.VaultID, "rp": l.state.RPID, "recover-seq": strconv.FormatUint(recoverSeq, 10), "machine": machine, "issued": strconv.FormatInt(l.now, 10), "nonce": EncodeBase64(l.nonce("freeze"))}
	text := l.canonical("lionkey-freeze-recover-v1", v)
	e := LogEntry{Type: "freeze-recover", Text: text}
	if approval {
		e.Approval = l.approve(text)
	}
	l.sign(&e, signer)
	return e
}

func TestFreezeRecoverCap(t *testing.T) {
	l := newTestLog(t)
	l.mustApply(l.genesis())
	l.mustApply(l.setRecovery("m1"))
	rec := l.recoverMachine("r1", []string{"m1"}, l.now)
	l.mustApply(rec)
	original := l.state.Recoveries[rec.Seq].Effective
	for i := 1; i <= 2; i++ {
		l.mustApply(l.freezeRecover("m1", rec.Seq, "r1", false))
		if got := l.state.Recoveries[rec.Seq].Effective; got != original+int64(i)*RecoveryFreezeMS {
			t.Fatalf("effective = %d", got)
		}
	}
	wantReason(t, l.apply(l.freezeRecover("m1", rec.Seq, "r1", false)), "approval")
	bad := l.freezeRecover("m1", rec.Seq, "r1", true)
	bad.Approval.Signature = EncodeBase64(make([]byte, 32))
	l.sign(&bad, "m1")
	wantReason(t, l.apply(bad), "approval")
	l.mustApply(l.freezeRecover("m1", rec.Seq, "r1", true))
	if got := l.state.Recoveries[rec.Seq].Effective; got != original+3*RecoveryFreezeMS {
		t.Fatalf("effective = %d", got)
	}
	if _, ok := l.state.Active("r1", original+2*RecoveryFreezeMS); ok {
		t.Fatal("recovered machine active before extended effective time")
	}
}

func TestFreezeRecoverMissingMachine(t *testing.T) {
	for _, missing := range []bool{true, false} {
		t.Run(fmt.Sprintf("deleted=%t", missing), func(t *testing.T) {
			l := newTestLog(t)
			l.mustApply(l.genesis())
			l.mustApply(l.setRecovery("m1"))
			rec := l.recoverMachine("r1", nil, l.now)
			l.mustApply(rec)
			e := l.freezeRecover("m1", rec.Seq, "r1", false)
			if missing {
				delete(l.state.Machines, "r1")
			} else {
				l.state.Machines["r1"] = nil
			}
			wantReason(t, l.apply(e), "recovery")
		})
	}
}

func TestFreezeAfterCancelRejected(t *testing.T) {
	l := newTestLog(t)
	l.mustApply(l.genesis())
	l.mustApply(l.setRecovery("m1"))
	rec := l.recoverMachine("r1", nil, l.now)
	l.mustApply(rec)
	l.mustApply(l.cancelRecover("m1", rec.Seq, "r1", l.now))
	wantReason(t, l.apply(l.freezeRecover("m1", rec.Seq, "r1", false)), "duplicate")
}

func TestFreezeRequiresActiveSigner(t *testing.T) {
	l := newTestLog(t)
	l.mustApply(l.genesis())
	l.mustApply(l.setRecovery("m1"))
	rec := l.recoverMachine("r1", nil, l.now)
	l.mustApply(rec)
	wantReason(t, l.apply(l.freezeRecover("r1", rec.Seq, "r1", false)), "revoked")
	e := l.freezeRecover("m1", rec.Seq, "r1", false)
	e.Sig = EncodeBase64(make([]byte, ed25519.SignatureSize))
	wantReason(t, l.apply(e), "sig")
}

func TestRecoveryRotationAcceptsApprovedEntry(t *testing.T) {
	l := newTestLog(t)
	l.mustApply(l.genesis())
	l.mustApply(l.setRecovery("m1"))
	newKey := l.keys["m2"].Public().(ed25519.PublicKey)
	text := fmt.Sprintf("lionkey-recovery-v1\nvault: %s\nsalt: %s\nrecovery-pub: %s\nrecovery-sign-pub: %s\nissued: %d\nprev-recovery-sign-pub: %s\neffective: %d\n", l.state.VaultID, EncodeBase64(bytes.Repeat([]byte{4}, 16)), EncodeBase64(l.encPubs["m2"]), EncodeBase64(newKey), l.now, EncodeBase64(l.state.RecoverySignPub), l.now+RecoveryDelayMS)
	e := LogEntry{Type: "set-recovery", Text: text, Approval: l.approve(text)}
	l.sign(&e, "m1")
	if err := l.apply(e); err != nil {
		t.Fatalf("approved rotation rejected: %v", err)
	}
}

func TestRecoveryRotationRejectsWrongPrevAndMissingApproval(t *testing.T) {
	l := newTestLog(t)
	l.mustApply(l.genesis())
	l.mustApply(l.setRecovery("m1"))
	values := map[string]string{"vault": l.state.VaultID, "salt": EncodeBase64(bytes.Repeat([]byte{4}, 16)), "recovery-pub": EncodeBase64(l.encPubs["m2"]), "recovery-sign-pub": EncodeBase64(l.keys["m2"].Public().(ed25519.PublicKey)), "issued": strconv.FormatInt(l.now, 10), "effective": strconv.FormatInt(l.now+RecoveryDelayMS, 10), "prev-recovery-sign-pub": EncodeBase64(l.keys["m3"].Public().(ed25519.PublicKey))}
	text := l.canonical("lionkey-recovery-v1", values)
	e := LogEntry{Type: "set-recovery", Text: text, Approval: l.approve(text)}
	l.sign(&e, "m1")
	wantReason(t, l.apply(e), "recovery")
	values["prev-recovery-sign-pub"] = EncodeBase64(l.state.RecoverySignPub)
	text = l.canonical("lionkey-recovery-v1", values)
	e.Text = text
	e.Approval = nil
	l.sign(&e, "m1")
	wantReason(t, l.apply(e), "approval")
	e.Approval = l.approve(text)
	l.sign(&e, "m1")
	l.mustApply(e)
	e.Text = text
	e.Approval = l.approve(text)
	l.sign(&e, "m1")
	wantReason(t, l.apply(e), "pending")
}

func TestEffectiveRecoveryAtRotationBoundary(t *testing.T) {
	s := NewTrustState()
	s.RecoverySalt, s.RecoveryPub, s.RecoverySignPub = []byte("old salt"), []byte("old pub"), []byte("old sign")
	s.Rotation = &RecoveryRotation{Effective: 100, Salt: []byte("new salt"), RecoveryPub: []byte("new pub"), RecoverySignPub: []byte("new sign")}
	for _, tc := range []struct {
		now  int64
		want string
	}{{99, "old pub"}, {100, "new pub"}, {101, "new pub"}} {
		_, pub, _ := s.EffectiveRecovery(tc.now)
		if string(pub) != tc.want {
			t.Fatalf("at %d: got %q want %q", tc.now, pub, tc.want)
		}
	}
	if string(s.RecoveryPub) != "old pub" || s.Rotation == nil {
		t.Fatal("read mutated replay state")
	}
}

func TestRotationRecoverySignatureBoundary(t *testing.T) {
	for _, tc := range []struct {
		name          string
		offset        int64
		newKey, valid bool
	}{
		{"old before", -1, false, true}, {"new before", -1, true, false},
		{"old after", 0, false, false}, {"new after", 0, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l := newTestLog(t)
			l.mustApply(l.genesis())
			l.mustApply(l.setRecovery("m1"))
			values := map[string]string{"vault": l.state.VaultID, "salt": EncodeBase64(bytes.Repeat([]byte{4}, 16)), "recovery-pub": EncodeBase64(l.encPubs["m2"]), "recovery-sign-pub": EncodeBase64(l.keys["m2"].Public().(ed25519.PublicKey)), "issued": strconv.FormatInt(l.now, 10), "effective": strconv.FormatInt(l.now+RecoveryDelayMS, 10), "prev-recovery-sign-pub": EncodeBase64(l.state.RecoverySignPub)}
			text := l.canonical("lionkey-recovery-v1", values)
			e := LogEntry{Type: "set-recovery", Text: text, Approval: l.approve(text)}
			l.sign(&e, "m1")
			l.mustApply(e)
			l.now += RecoveryDelayMS + tc.offset
			rec := l.recoverMachine("r1", nil, l.now)
			if tc.newKey {
				if err := SignEntry(&rec, "recovery", l.keys["m2"]); err != nil {
					t.Fatal(err)
				}
			}
			err := l.apply(rec)
			if tc.valid && err != nil {
				t.Fatalf("expected success: %v", err)
			}
			if !tc.valid {
				wantReason(t, err, "sig")
			}
		})
	}
}

func TestCancelledRotationNeverBecomesEffective(t *testing.T) {
	l := newTestLog(t)
	l.mustApply(l.genesis())
	l.mustApply(l.setRecovery("m1"))
	l.mustApply(l.enroll("m1", "m2"))
	values := map[string]string{"vault": l.state.VaultID, "salt": EncodeBase64(bytes.Repeat([]byte{4}, 16)), "recovery-pub": EncodeBase64(l.encPubs["m3"]), "recovery-sign-pub": EncodeBase64(l.keys["m3"].Public().(ed25519.PublicKey)), "issued": strconv.FormatInt(l.now, 10), "effective": strconv.FormatInt(l.now+RecoveryDelayMS, 10), "prev-recovery-sign-pub": EncodeBase64(l.state.RecoverySignPub)}
	text := l.canonical("lionkey-recovery-v1", values)
	e := LogEntry{Type: "set-recovery", Text: text, Approval: l.approve(text)}
	l.sign(&e, "m1")
	l.mustApply(e)
	l.mustApply(l.cancelRecover("m2", e.Seq, "m1", l.now))
	l.now += RecoveryDelayMS + 1
	_, pub, sign := l.state.EffectiveRecovery(l.now)
	if !bytes.Equal(pub, l.recovery.EncPub) || !bytes.Equal(sign, l.recovery.SignPub) {
		t.Fatal("cancelled kit became effective")
	}
	rec := l.recoverMachine("r1", nil, l.now)
	if err := SignEntry(&rec, "recovery", l.keys["m3"]); err != nil {
		t.Fatal(err)
	}
	wantReason(t, l.apply(rec), "sig")
	rec = l.recoverMachine("r1", nil, l.now)
	l.mustApply(rec)
}
