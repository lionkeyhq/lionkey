package main

import (
	"bytes"
	"context"
	"strings"
	"testing"

	core "lionkey.com.tw/core"
	"lionkey.com.tw/core/client"
)

// asVerification reports whether err is or wraps a *verificationError.
func asVerification(err error) bool {
	for err != nil {
		if _, ok := err.(*verificationError); ok {
			return true
		}
		u, ok := err.(interface{ Unwrap() error })
		if !ok {
			return false
		}
		err = u.Unwrap()
	}
	return false
}

// TestAddComputerRejectsWordsArgv checks words on the command line are refused.
func TestAddComputerRejectsWordsArgv(t *testing.T) {
	t.Setenv("LIONKEY_HOME", t.TempDir())
	for _, args := range [][]string{
		{"--words", "a b c d"},
		{"--words=a-b-c-d"},
		{"apple", "banjo"},
	} {
		var out strings.Builder
		err := runAddComputer(args, strings.NewReader(""), &out)
		if classifyError(err) != exitUsage {
			t.Errorf("args %v: classifyError = %d, want exitUsage", args, classifyError(err))
		}
		if !strings.Contains(out.String(), T_WORDS_ARGV) {
			t.Errorf("args %v: output missing T_WORDS_ARGV: %q", args, out.String())
		}
	}
}

// TestAddComputerRequiresKit checks enrollment is refused before a recovery kit exists.
func TestAddComputerRequiresKit(t *testing.T) {
	h := newMHarness(t, false, true)
	out, err := h.run()
	if err == nil {
		t.Fatal("expected an error when no recovery kit exists")
	}
	if !strings.Contains(out, T_KIT_REQUIRED) {
		t.Errorf("output missing T_KIT_REQUIRED: %q", out)
	}
	if n := h.s.count("POST /v3/arm"); n != 0 {
		t.Errorf("arm calls = %d, want 0", n)
	}
}

// TestAddComputerOneAttempt checks a wrong word list burns the single attempt.
func TestAddComputerOneAttempt(t *testing.T) {
	h := newMHarness(t, true, true)
	h.codeMode = "wrong"
	out, err := h.run()
	if err == nil || !asVerification(err) {
		t.Fatalf("err = %v, want *verificationError", err)
	}
	h.mu.Lock()
	aborts := append([]string(nil), h.aborts...)
	attempted := h.attemptedAtAbort
	h.mu.Unlock()
	if len(aborts) != 1 || aborts[0] != "mismatch" {
		t.Errorf("aborts = %v, want [mismatch]", aborts)
	}
	if !attempted {
		t.Error("state file did not record Ceremony.Attempted before the abort")
	}
	st, err := client.NewFileStateStore(h.dir).Load()
	if err != nil {
		t.Fatal(err)
	}
	if len(st.CeremonyFailures) != 1 {
		t.Errorf("CeremonyFailures = %v, want 1 entry", st.CeremonyFailures)
	}
	if st.Ceremony != nil {
		t.Errorf("Ceremony = %+v, want nil", st.Ceremony)
	}
	if n := h.p.askedCount(); n != 1 {
		t.Errorf("asked = %d, want 1", n)
	}
	if !strings.Contains(out, T_E8_MISMATCH) {
		t.Errorf("output missing T_E8_MISMATCH: %q", out)
	}

	// A second ceremony with Attempted already set must refuse without asking.
	c, err := client.NewClient(h.s.url(), &h.dev)
	if err != nil {
		t.Fatal(err)
	}
	st2 := client.State{}
	st2.Ceremony = &client.PendingCeremony{
		ID: "cer6", ArmedUntil: 1, Attempted: true,
		RN:        core.EncodeBase64(h.rN),
		NonceM:    core.EncodeBase64(bytes.Repeat([]byte{7}, 16)),
		CommitHex: strings.Repeat("ab", 32),
		EncPub:    h.n.EncryptionPublic,
		SignPub:   h.n.SigningPublic,
	}
	var o2 strings.Builder
	if _, err := promptCodeAndCheck(context.Background(), c, h.dir, h.fx.ts, h.dev, h.p, &st2, &o2, lk3Now()); err == nil {
		t.Error("promptWordsAndCheck succeeded on an already-attempted ceremony")
	}
	if n := h.p.askedCount(); n != 1 {
		t.Errorf("asked after second attempt = %d, want 1", n)
	}
}

// TestAddComputerDialogCancelNoFailure checks cancelling the dialog records no failure.
func TestAddComputerDialogCancelNoFailure(t *testing.T) {
	h := newMHarness(t, true, true)
	h.codeMode = "cancel"
	_, err := h.run()
	if err == nil {
		t.Fatal("expected an error after cancel")
	}
	h.mu.Lock()
	aborts := append([]string(nil), h.aborts...)
	h.mu.Unlock()
	if len(aborts) != 1 || aborts[0] != "cancelled" {
		t.Errorf("aborts = %v, want [cancelled]", aborts)
	}
	st, err := client.NewFileStateStore(h.dir).Load()
	if err != nil {
		t.Fatal(err)
	}
	if len(st.CeremonyFailures) != 0 {
		t.Errorf("CeremonyFailures = %v, want empty", st.CeremonyFailures)
	}
	if n := h.s.count("POST /v3/ceremonies/cer5/proposal"); n != 0 {
		t.Errorf("proposal calls = %d, want 0", n)
	}
}

// TestAddComputerWordsBindVerifierKey checks the SAS is bound to the pinned verifier key.
func TestAddComputerWordsBindVerifierKey(t *testing.T) {
	h := newMHarness(t, true, true)
	h.codeMode = "otherverifier"
	_, err := h.run()
	if err == nil {
		t.Fatal("expected an error on verifier-key mismatch")
	}
	h.mu.Lock()
	aborts := append([]string(nil), h.aborts...)
	h.mu.Unlock()
	if len(aborts) != 1 || aborts[0] != "mismatch" {
		t.Errorf("aborts = %v, want [mismatch]", aborts)
	}
	if n := h.s.count("POST /v3/ceremonies/cer5/proposal"); n != 0 {
		t.Errorf("proposal calls = %d, want 0", n)
	}
}

// TestAddComputerCommitMustOpen checks a revealed r_n that does not open the commit aborts.
func TestAddComputerCommitMustOpen(t *testing.T) {
	h := newMHarness(t, true, true)
	h.revealRN = bytes.Repeat([]byte{0x22}, 32)
	h.codeMode = "right"
	_, err := h.run()
	if err == nil {
		t.Fatal("expected an error when the commit does not open")
	}
	h.mu.Lock()
	aborts := append([]string(nil), h.aborts...)
	h.mu.Unlock()
	if len(aborts) != 1 || aborts[0] != "mismatch" {
		t.Errorf("aborts = %v, want [mismatch]", aborts)
	}
	if n := h.s.count("POST /v3/ceremonies/cer5/proposal"); n != 0 {
		t.Errorf("proposal calls = %d, want 0", n)
	}
	if n := h.s.count("POST /v3/log"); n != 0 {
		t.Errorf("log appends = %d, want 0", n)
	}
}
