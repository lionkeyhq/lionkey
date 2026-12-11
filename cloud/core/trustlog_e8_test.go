package core

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"reflect"
	"strconv"
	"strings"
	"testing"
)

func (l *testLog) enroll2Text(verifier, machine, transport string, issued int64, rN, nonceM []byte) string {
	v := l.machineValues(machine)
	pub := l.keys[machine].Public().(ed25519.PublicKey)
	bundle, err := PKBundle(l.encPubs[machine], pub)
	if err != nil {
		l.t.Fatal(err)
	}
	commit, err := EnrollCommit(bundle, rN)
	if err != nil {
		l.t.Fatal(err)
	}
	words, err := MachineWords(l.encPubs[machine], pub)
	if err != nil {
		l.t.Fatal(err)
	}
	v["kind"], v["vault"], v["rp"] = "enroll2", l.state.VaultID, l.state.RPID
	v["ceremony"], v["transport"], v["machine-words"] = "ceremony", transport, JoinWords(words)
	v["commit"], v["nonce-m"], v["verifier"] = hex.EncodeToString(commit), EncodeBase64(nonceM), verifier
	v["issued"], v["expires"] = strconv.FormatInt(issued, 10), strconv.FormatInt(issued+900000, 10)
	return l.canonical(ApprovalHeader, v)
}
func (l *testLog) approvePreimage(text, code string) *Assertion {
	p, err := EnrollChallengePreimage(text, code)
	if err != nil {
		l.t.Fatal(err)
	}
	return l.approve(p)
}
func (l *testLog) sas6(transport, machine, verifier string, rN, nonceM []byte, ceremony string) string {
	l.key(machine)
	l.key(verifier)
	bundle, err := PKBundle(l.encPubs[machine], l.keys[machine].Public().(ed25519.PublicKey))
	if err != nil {
		l.t.Fatal(err)
	}
	t, err := TransportByte(transport)
	if err != nil {
		l.t.Fatal(err)
	}
	code, _, err := EnrollSASv2(t, bundle, rN, nonceM, l.keys[verifier].Public().(ed25519.PublicKey), l.state.VaultID, ceremony)
	if err != nil {
		l.t.Fatal(err)
	}
	return code
}
func (l *testLog) enroll2(verifier, machine, transport string) LogEntry {
	rn := sha256.Sum256([]byte("rn:" + machine))
	nonce := l.nonce("enroll")
	text := l.enroll2Text(verifier, machine, transport, l.now, rn[:], nonce)
	e := LogEntry{Type: "enroll", Text: text, Extra: EncodeBase64(rn[:]), Approval: l.approvePreimage(text, l.sas6(transport, machine, verifier, rn[:], nonce, "ceremony"))}
	l.sign(&e, verifier)
	return e
}
func (l *testLog) relabel(signer, item, from, to string, issued int64) LogEntry {
	text := l.canonical("lionkey-relabel-v1", map[string]string{"vault": l.state.VaultID, "item": item, "from": from, "to": to, "machine": signer, "issued": strconv.FormatInt(issued, 10)})
	e := LogEntry{Type: "relabel", Text: text}
	l.sign(&e, signer)
	return e
}
func setupE8(t *testing.T) *testLog {
	l := newTestLog(t)
	l.mustApply(l.genesis())
	l.mustApply(l.setRecovery("m1"))
	return l
}
func TestEnroll2Accepts(t *testing.T) {
	for _, transport := range []string{"lan", "relay", "old"} {
		t.Run(transport, func(t *testing.T) {
			l := setupE8(t)
			var e LogEntry
			if transport == "old" {
				e = l.enroll("m1", "m2")
			} else {
				e = l.enroll2("m1", "m2", transport)
			}
			l.mustApply(e)
			_, x, _ := ParseCanonical(e.Text)
			if l.state.Machines["m2"] == nil || l.state.Machines["m2"].AddedSeq != e.Seq || l.state.Nonces[x["nonce-m"]] != e.Seq {
				t.Fatal("missing enrollment state")
			}
		})
	}
}
func TestEnroll2Rejects(t *testing.T) {
	cases := []struct {
		name, reason string
		change       func(*testLog, *LogEntry)
	}{
		{"wrong code", "approval", func(l *testLog, e *LogEntry) {
			e.Approval = l.approvePreimage(e.Text, "999999")
			if e.Approval.Signature == l.enroll2("m1", "m2", "lan").Approval.Signature {
				e.Approval = l.approvePreimage(e.Text, "000000")
			}
		}},
		{"old assertion", "approval", func(l *testLog, e *LogEntry) { e.Approval = l.approve(e.Text) }},
		{"transport", "approval", func(l *testLog, e *LogEntry) {
			l.change(e, "transport", "relay")
			rn, _ := DecodeBase64(e.Extra)
			e.Approval = l.approvePreimage(e.Text, l.sas6("lan", "m2", "m1", rn, l.nonce("enroll"), "ceremony"))
		}},
		{"commit", "commit", func(l *testLog, e *LogEntry) { e.Extra = EncodeBase64(make([]byte, 32)) }},
		{"committed rn", "approval", func(l *testLog, e *LogEntry) {
			rn := sha256.Sum256([]byte("other"))
			e.Text = l.enroll2Text("m1", "m2", "lan", l.now, rn[:], l.nonce("enroll"))
			e.Extra = EncodeBase64(rn[:])
			old := sha256.Sum256([]byte("rn:m2"))
			e.Approval = l.approvePreimage(e.Text, l.sas6("lan", "m2", "m1", old[:], l.nonce("enroll"), "ceremony"))
		}},
		{"verifier key", "approval", func(l *testLog, e *LogEntry) {
			rn, _ := DecodeBase64(e.Extra)
			e.Approval = l.approvePreimage(e.Text, l.sas6("lan", "m2", "m3", rn, l.nonce("enroll"), "ceremony"))
		}},
		{"ceremony", "approval", func(l *testLog, e *LogEntry) {
			rn, _ := DecodeBase64(e.Extra)
			e.Approval = l.approvePreimage(e.Text, l.sas6("lan", "m2", "m1", rn, l.nonce("enroll"), "other"))
		}},
		{"vault", "approval", func(l *testLog, e *LogEntry) {
			rn, _ := DecodeBase64(e.Extra)
			bundle, _ := PKBundle(l.encPubs["m2"], l.keys["m2"].Public().(ed25519.PublicKey))
			code, _, err := EnrollSASv2(TransportLAN, bundle, rn, l.nonce("enroll"), l.state.Machines["m1"].SignPub, strings.Repeat("0", 64), "ceremony")
			if err != nil {
				t.Fatal(err)
			}
			e.Approval = l.approvePreimage(e.Text, code)
		}},
		{"nonce", "approval", func(l *testLog, e *LogEntry) {
			rn, _ := DecodeBase64(e.Extra)
			e.Approval = l.approvePreimage(e.Text, l.sas6("lan", "m2", "m1", rn, make([]byte, 16), "ceremony"))
		}},
		{"no recovery", "recovery_required", func(l *testLog, e *LogEntry) { l.state.RecoveryPub = nil }},
		{"window", "window", func(l *testLog, e *LogEntry) {
			l.change(e, "expires", strconv.FormatInt(l.now+900001, 10))
			rn, _ := DecodeBase64(e.Extra)
			e.Approval = l.approvePreimage(e.Text, l.sas6("lan", "m2", "m1", rn, l.nonce("enroll"), "ceremony"))
		}},
		{"signer", "signer", func(l *testLog, e *LogEntry) { l.sign(e, "m2") }},
		{"unpinned", "approval", func(l *testLog, e *LogEntry) { e.Approval.CredentialID = "unknown" }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			l := setupE8(t)
			e := l.enroll2("m1", "m2", "lan")
			tc.change(l, &e)
			if tc.name != "signer" {
				l.sign(&e, "m1")
			}
			wantReason(t, l.apply(e), tc.reason)
		})
	}
}

func TestEnroll2GroundTextRejected(t *testing.T) {
	l := setupE8(t)
	original := l.enroll2("m1", "m2", "lan")
	rn, _ := DecodeBase64(original.Extra)
	nonce := l.nonce("enroll")
	code := l.sas6("lan", "m2", "m1", rn, nonce, "ceremony")
	t.Run("issued", func(t *testing.T) {
		text := l.enroll2Text("m1", "m2", "lan", l.now+1, rn, nonce)
		if l.sas6("lan", "m2", "m1", rn, nonce, "ceremony") != code {
			t.Fatal("SAS changed")
		}
		e := original
		e.Text = text
		l.sign(&e, "m1")
		wantReason(t, l.apply(e), "approval")
		e.Approval = l.approvePreimage(text, code)
		l.key("m9")
		l.sign(&e, "m9")
		wantReason(t, l.apply(e), "signer")
	})
	t.Run("ground machine", func(t *testing.T) {
		if testing.Short() {
			t.Skip("grinding disabled in short mode")
		}
		l.key("m9")
		bundle, err := PKBundle(l.encPubs["m9"], l.keys["m9"].Public().(ed25519.PublicKey))
		if err != nil {
			t.Fatal(err)
		}
		var found [32]byte
		matched := false
		// The first deterministic collision is at 2892506; skip the known prefix.
		const start uint64 = 2892000
		for i := start; i < start+20000000; i++ {
			var input [13]byte
			copy(input[:], "grind")
			binary.BigEndian.PutUint64(input[5:], i)
			found = sha256.Sum256(input[:])
			candidate, _, err := EnrollSASv2(TransportLAN, bundle, found[:], nonce, l.state.Machines["m1"].SignPub, l.state.VaultID, "ceremony")
			if err != nil {
				t.Fatal(err)
			}
			if candidate == code {
				t.Logf("collision after %d iterations", i-start+1)
				matched = true
				break
			}
		}
		if !matched {
			t.Fatal("no collision within search limit")
		}
		text := l.enroll2Text("m1", "m9", "lan", l.now, found[:], nonce)
		e := original
		e.Text = text
		e.Extra = EncodeBase64(found[:])
		l.sign(&e, "m1")
		wantReason(t, l.apply(e), "approval")
		e.Approval = l.approvePreimage(text, code)
		l.sign(&e, "m9")
		wantReason(t, l.apply(e), "signer")
	})
}
func TestVerifyApprovalPreimage(t *testing.T) {
	l := setupE8(t)
	e := l.enroll2("m1", "m2", "lan")
	rn, _ := DecodeBase64(e.Extra)
	code := l.sas6("lan", "m2", "m1", rn, l.nonce("enroll"), "ceremony")
	pre, _ := EnrollChallengePreimage(e.Text, code)
	h, x, err := VerifyApprovalPreimage(l.state, fakeVerifier{}, e.Text, pre, *e.Approval, l.now)
	if err != nil || h != ApprovalHeader || x["kind"] != "enroll2" {
		t.Fatal("valid approval rejected", err)
	}
	if _, _, err = VerifyApprovalPreimage(l.state, fakeVerifier{}, e.Text, pre+"x", *e.Approval, l.now); err == nil {
		t.Fatal("wrong preimage accepted")
	}
	a := *e.Approval
	a.CredentialID = "unknown"
	if _, _, err = VerifyApprovalPreimage(l.state, fakeVerifier{}, e.Text, pre, a, l.now); !errors.Is(err, ErrUntrustedPasskey) {
		t.Fatal("unpinned credential", err)
	}
	for _, field := range []string{"vault", "rp"} {
		h, v, _ := ParseCanonical(e.Text)
		if field == "vault" {
			v[field] = strings.Repeat("0", 64)
		} else {
			v[field] = "other.example.com"
		}
		text := l.canonical(h, v)
		if _, _, err = VerifyApprovalPreimage(l.state, fakeVerifier{}, text, pre, *e.Approval, l.now); err == nil {
			t.Fatalf("%s accepted", field)
		}
	}
	r := l.relabel("m1", "i1", "a:b", "a:c", l.now)
	if _, _, err = VerifyApprovalPreimage(l.state, fakeVerifier{}, r.Text, pre, *e.Approval, l.now); err == nil {
		t.Fatal("non approval accepted")
	}
	if _, _, err = VerifyApprovalPreimage(l.state, fakeVerifier{}, e.Text, "", *e.Approval, l.now); err == nil {
		t.Fatal("empty preimage accepted")
	}
}
func TestRelabelApplies(t *testing.T) {
	l := setupE8(t)
	e := l.relabel("m1", "i1", "a:b", "a:c", l.now)
	l.mustApply(e)
	want := []Relabel{{Seq: e.Seq, Machine: "m1", From: "a:b", To: "a:c"}}
	if !reflect.DeepEqual(l.state.Relabels["i1"], want) {
		t.Fatal("wrong relabel")
	}
	clone := l.state.Clone()
	clone.Relabels["i1"][0].To = "a:d"
	clone.Relabels["i2"] = want
	if l.state.Relabels["i1"][0].To != "a:c" || len(l.state.Relabels) != 1 {
		t.Fatal("clone shares relabels")
	}
}
func TestRelabelRejects(t *testing.T) {
	cases := []struct {
		name, reason string
		change       func(*testLog, *LogEntry)
	}{
		{"revoked", "revoked", func(l *testLog, e *LogEntry) { l.state.Machines["m1"].Revoked = true }},
		{"signer", "signer", func(l *testLog, e *LogEntry) { l.sign(e, "m2") }},
		{"same", "relabel", func(l *testLog, e *LogEntry) { l.change(e, "to", "a:b") }},
		{"vault", "vault", func(l *testLog, e *LogEntry) { l.change(e, "vault", strings.Repeat("0", 64)) }},
		{"approval", "approval", func(l *testLog, e *LogEntry) { e.Approval = l.approve(e.Text) }},
		{"extra", "json", func(l *testLog, e *LogEntry) { e.Extra = "AA" }},
		{"future", "window", func(l *testLog, e *LogEntry) { l.change(e, "issued", strconv.FormatInt(l.now+300001, 10)) }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			l := setupE8(t)
			e := l.relabel("m1", "i1", "a:b", "a:c", l.now)
			tc.change(l, &e)
			if tc.name != "signer" {
				l.sign(&e, "m1")
			}
			wantReason(t, l.apply(e), tc.reason)
		})
	}
}
func TestEffectiveLabelChain(t *testing.T) {
	s := NewTrustState()
	s.Relabels["i1"] = []Relabel{{Seq: 5, Machine: "m1", From: "b", To: "c"}, {Seq: 1, Machine: "m1", From: "a", To: "b"}, {Seq: 2, Machine: "m2", From: "b", To: "x"}, {Seq: 3, Machine: "m1", From: "z", To: "y"}, {Seq: 4, Machine: "m1", From: "q", To: "z"}}
	s.Relabels["i2"] = []Relabel{{Seq: 1, Machine: "m1", From: "a", To: "d"}}
	label, chain := s.EffectiveLabel("i1", "a", "m1")
	if label != "c" || !reflect.DeepEqual(chain, []string{"a", "b", "c"}) {
		t.Fatal("bad chain", label, chain)
	}
	chain[1] = "changed"
	label, chain = s.EffectiveLabel("i1", "a", "m1")
	if label != "c" || chain[1] != "b" {
		t.Fatal("shared chain")
	}
	label, chain = s.EffectiveLabel("i2", "a", "m1")
	if label != "d" || !reflect.DeepEqual(chain, []string{"a", "d"}) {
		t.Fatal("item isolation")
	}
	label, chain = s.EffectiveLabel("missing", "a", "m1")
	if label != "a" || !reflect.DeepEqual(chain, []string{"a"}) {
		t.Fatal("unknown item")
	}
}

// An active member other than the text's machine cannot sign a relabel (reviewer-added: kills the signer mutant).
func TestRelabelSignerMustBeTextMachine(t *testing.T) {
	l := setupE8(t)
	l.mustApply(l.enroll2("m1", "m2", "lan"))
	e := l.relabel("m1", "i1", "a:b", "a:c", l.now)
	l.sign(&e, "m2")
	wantReason(t, l.apply(e), "signer")
}
