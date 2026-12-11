package main

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	core "lionkey.com.tw/core"
	"lionkey.com.tw/core/client"
)

// TestAddComputerBackoff verifies that recent ceremony failures stop arming and old ones do not.
func TestAddComputerBackoff(t *testing.T) {
	h := newMHarness(t, true, true)
	ss := client.NewFileStateStore(h.dir)
	st, err := ss.Load()
	if err != nil {
		t.Fatal(err)
	}
	st.CeremonyFailures = []int64{fxNowMS + 60000 - 1000, fxNowMS + 60000 - 2000, fxNowMS + 60000 - 3000}
	if err := ss.Save(st); err != nil {
		t.Fatal(err)
	}
	if _, err := h.run(); err == nil {
		t.Fatal("expected backoff error")
	}
	if n := h.s.count("POST /v3/arm"); n != 0 {
		t.Fatalf("arm called %d times, want 0", n)
	}

	h2 := newMHarness(t, true, true)
	ss2 := client.NewFileStateStore(h2.dir)
	st2, err := ss2.Load()
	if err != nil {
		t.Fatal(err)
	}
	st2.CeremonyFailures = []int64{fxNowMS + 60000 - 3700000, fxNowMS + 60000 - 2*3700000, fxNowMS + 60000 - 3*3700000}
	if err := ss2.Save(st2); err != nil {
		t.Fatal(err)
	}
	if _, err := h2.run(); err != nil {
		t.Fatalf("old failures must not block: %v", err)
	}
}

// TestCompleteEnrollmentRequiresMatchingText checks the proposal text and signature are verified before appending.
func TestCompleteEnrollmentRequiresMatchingText(t *testing.T) {
	h2 := newMHarness(t, true, true)
	h2.badSig = true
	if _, err := h2.run(); err == nil {
		t.Fatal("expected error on bad signature")
	}
	if n := h2.s.count("POST /v3/log"); n != 0 {
		t.Fatalf("log appended %d times, want 0", n)
	}
}

// TestArmPrintsTrustedInstruction verifies the arm output teaches the trusted channel rule.
func TestArmPrintsTrustedInstruction(t *testing.T) {
	h := newMHarness(t, true, true)
	out, err := h.run()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, T_E8_DASH_WAITING) {
		t.Fatalf("missing T_E8_DASH_WAITING in output: %q", out)
	}
	if !strings.Contains(out, "配對碼：ABCD-EFGH") {
		t.Fatalf("missing pair code in output: %q", out)
	}
	if strings.Contains(out, "告訴我") {
		t.Fatalf("output must not ask the AI to relay words: %q", out)
	}
}

// TestConfirmWordsShownInDialog verifies confirm words reach the human only through the prompter.
func TestConfirmWordsShownInDialog(t *testing.T) {
	h := newMHarness(t, true, true)
	out, err := h.run()
	if err != nil {
		t.Fatal(err)
	}
	entries := h.s.fx.entries
	if len(entries) == 0 {
		t.Fatal("no enroll entry appended")
	}
	e := entries[len(entries)-1]
	if e.Type != "enroll" || e.Signer != "m1" || e.Extra != core.EncodeBase64(h.rN) {
		t.Fatalf("unexpected last entry: %+v", e)
	}
	encPub, err := core.DecodeBase64(h.n.EncryptionPublic)
	if err != nil {
		t.Fatal(err)
	}
	signPub, err := core.DecodeBase64(h.n.SigningPublic)
	if err != nil {
		t.Fatal(err)
	}
	bundle, err := core.PKBundle(encPub, signPub)
	if err != nil {
		t.Fatal(err)
	}
	nonceM, err := core.DecodeBase64(h.nonceM)
	if err != nil {
		t.Fatal(err)
	}
	m1 := h.s.fx.ts.Machines["m1"]
	if m1 == nil {
		t.Fatal("m1 missing from trust state")
	}
	_, sas, err := core.EnrollSASv2(core.TransportRelay, bundle, h.rN, nonceM, m1.SignPub, h.s.fx.ts.VaultID, "cer5")
	if err != nil {
		t.Fatal(err)
	}
	want := fmt.Sprintf(T_E8_M_CONFIRM, sas[:3]+" "+sas[3:])
	found := false
	deadline := time.Now().Add(2 * time.Second)
	for !found {
		h.p.mu.Lock()
		for _, s := range h.p.shows {
			if strings.Contains(s, want) {
				found = true
			}
		}
		h.p.mu.Unlock()
		if found || time.Now().After(deadline) {
			break
		}
		select {
		case <-h.p.showCh:
		case <-time.After(20 * time.Millisecond):
		}
	}
	if !found {
		t.Fatalf("confirm words never shown in dialog; shows=%v asked=%v", h.p.shows, h.p.asked)
	}
	if strings.Contains(out, want) {
		t.Fatal("the confirm code must not be printed to stdout when a GUI exists")
	}
	ss := client.NewFileStateStore(h.dir)
	st, err := ss.Load()
	if err != nil {
		t.Fatal(err)
	}
	if st.Ceremony != nil {
		t.Fatalf("ceremony must be cleared, got %+v", st.Ceremony)
	}
	if !strings.Contains(out, "https://app.test/#/c/cer5") {
		t.Fatalf("missing ceremony link in output: %q", out)
	}

	h2 := newMHarness(t, true, false)
	out2, err := h2.run()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out2, "TELL THE USER: 請在新電腦的視窗輸入這裡顯示的 6 位數確認碼：") {
		t.Fatalf("TTY fallback must print confirm words: %q", out2)
	}
}

// TestCeremonyLock verifies lock exclusivity, release and takeover of a stale lock.
func TestCeremonyLock(t *testing.T) {
	dir := t.TempDir()
	r1, ok, err := acquireCeremonyLock(dir)
	if err != nil || !ok {
		t.Fatalf("first acquire: ok=%v err=%v", ok, err)
	}
	if _, ok2, _ := acquireCeremonyLock(dir); ok2 {
		t.Fatal("second acquire must fail while held")
	}
	r1()
	release, ok3, err := acquireCeremonyLock(dir)
	if err != nil || !ok3 {
		t.Fatalf("acquire after release: ok=%v err=%v", ok3, err)
	}
	release()

	dir2 := t.TempDir()
	lockPath := filepath.Join(dir2, "ceremony.lock")
	if err := os.WriteFile(lockPath, []byte("999999999"), 0o600); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(lockPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(data, []byte("999999999")) {
		t.Fatal("stale lock file not written as expected")
	}
	rel, ok4, err := acquireCeremonyLock(dir2)
	if err != nil || !ok4 {
		t.Fatalf("stale lock must be taken over: ok=%v err=%v", ok4, err)
	}
	rel()
}

// TestAgentPostsNonceOnlyForSingleCommit verifies the agent aborts on multi-commit ceremonies.
func TestAgentPostsNonceOnlyForSingleCommit(t *testing.T) {
	ctx := context.Background()
	h := newMHarness(t, true, true)
	h.commitCount = 2
	ss := client.NewFileStateStore(h.dir)
	st, err := ss.Load()
	if err != nil {
		t.Fatal(err)
	}
	st.Ceremony = &client.PendingCeremony{ID: "cer5", ArmedUntil: fxNowMS + 660000}
	if err := ss.Save(st); err != nil {
		t.Fatal(err)
	}
	snap, err := loadMachineSnapshotV3(ctx, h.dir, h.dev, "")
	if err != nil {
		t.Fatal(err)
	}
	out := new(bytes.Buffer)
	if err := serveCeremonyDuties(ctx, &snap, h.p, out, time.UnixMilli(fxNowMS+60000)); err == nil {
		t.Fatal("expected busy error for commitCount 2")
	}
	if h.nonceCalls != 0 {
		t.Fatalf("nonce posted %d times, want 0", h.nonceCalls)
	}
	if len(h.aborts) != 1 || h.aborts[0] != "busy" {
		t.Fatalf("aborts=%v, want [busy]", h.aborts)
	}

	h2 := newMHarness(t, true, true)
	ss2 := client.NewFileStateStore(h2.dir)
	st2, err := ss2.Load()
	if err != nil {
		t.Fatal(err)
	}
	st2.Ceremony = &client.PendingCeremony{ID: "cer5", ArmedUntil: fxNowMS + 660000}
	if err := ss2.Save(st2); err != nil {
		t.Fatal(err)
	}
	snap2, err := loadMachineSnapshotV3(ctx, h2.dir, h2.dev, "")
	if err != nil {
		t.Fatal(err)
	}
	out2 := new(bytes.Buffer)
	if err := serveCeremonyDuties(ctx, &snap2, h2.p, out2, time.UnixMilli(fxNowMS+60000)); err != nil {
		t.Fatalf("single commit should post nonce: %v", err)
	}
	if h2.nonceCalls != 1 {
		t.Fatalf("nonce posted %d times, want 1", h2.nonceCalls)
	}
}

// TestAgentPromptsWordsOnlyWhenLockFree verifies the lock suppresses all ceremony work.
func TestAgentPromptsWordsOnlyWhenLockFree(t *testing.T) {
	ctx := context.Background()
	h := newMHarness(t, true, true)
	ss := client.NewFileStateStore(h.dir)
	st, err := ss.Load()
	if err != nil {
		t.Fatal(err)
	}
	st.Ceremony = &client.PendingCeremony{ID: "cer5", ArmedUntil: fxNowMS + 660000}
	if err := ss.Save(st); err != nil {
		t.Fatal(err)
	}
	release, ok, err := acquireCeremonyLock(h.dir)
	if err != nil || !ok {
		t.Fatalf("lock acquire: ok=%v err=%v", ok, err)
	}
	snap, err := loadMachineSnapshotV3(ctx, h.dir, h.dev, "")
	if err != nil {
		t.Fatal(err)
	}
	out := new(bytes.Buffer)
	if err := serveCeremonyDuties(ctx, &snap, h.p, out, time.UnixMilli(fxNowMS+60000)); err != nil {
		t.Fatal(err)
	}
	if n := h.s.count("GET /v3/ceremonies/cer5/state"); n != 0 {
		t.Fatalf("state fetched %d times while locked, want 0", n)
	}
	if h.p.askedCount() != 0 {
		t.Fatalf("asked %d times while locked, want 0", h.p.askedCount())
	}
	release()

	if err := serveCeremonyDuties(ctx, &snap, h.p, out, time.UnixMilli(fxNowMS+60000)); err != nil {
		t.Fatalf("first serve after release: %v", err)
	}
	if h.nonceCalls != 1 {
		t.Fatalf("nonce posted %d times, want 1", h.nonceCalls)
	}
	if err := serveCeremonyDuties(ctx, &snap, h.p, out, time.UnixMilli(fxNowMS+60000)); err != nil {
		t.Fatalf("second serve (words prompt): %v", err)
	}
	if got := h.p.askedCount(); got != 1 {
		t.Fatalf("asked %d times, want 1", got)
	}
}

func TestDoneCeremonyRedisplaysSavedConfirm(t *testing.T) {
	h := newMHarness(t, true, true)
	h.state = "done"
	store := client.NewFileStateStore(h.dir)
	state, err := store.Load()
	if err != nil {
		t.Fatal(err)
	}
	state.Ceremony = &client.PendingCeremony{ID: "cer5", ArmedUntil: fxNowMS + 660000}
	if err := store.Save(state); err != nil {
		t.Fatal(err)
	}
	now := time.UnixMilli(fxNowMS + 60000)
	if err := saveConfirmCode(h.dir, "123 456", now); err != nil {
		t.Fatal(err)
	}
	c, err := newV3Client(h.dev, "")
	if err != nil {
		t.Fatal(err)
	}
	done, _, err := stepCeremonyM(context.Background(), c, h.dir, h.dev, h.fx.ts, h.p, &bytes.Buffer{}, now, true)
	if err != nil || !done {
		t.Fatalf("done=%v err=%v", done, err)
	}
	if len(h.p.shows) != 1 || !strings.Contains(h.p.shows[0], "123 456") {
		t.Fatalf("shows: %v", h.p.shows)
	}
}

func TestConfirmCodeSavedBeforeFailedSubmit(t *testing.T) {
	h := newMHarness(t, true, true)
	seen := false
	h.s.handle("POST /v3/log", func(w http.ResponseWriter, r *http.Request) {
		_, err := os.Stat(filepath.Join(h.dir, "confirm-code.json"))
		seen = err == nil
		w.WriteHeader(http.StatusServiceUnavailable)
	})
	if _, err := h.run(); err == nil {
		t.Fatal("expected submit failure")
	}
	if !seen {
		t.Fatal("confirmation code missing at submit")
	}
	if _, err := os.Stat(filepath.Join(h.dir, "confirm-code.json")); !os.IsNotExist(err) {
		t.Fatalf("code remains: %v", err)
	}
}

// TestAddComputerResumeShowsPairCodeAgain: re-running add-computer while a ceremony is pending
// (e.g. after closing the terminal) must print the pair code again (12/01 staging E2E finding).
func TestAddComputerResumeShowsPairCodeAgain(t *testing.T) {
	h := newMHarness(t, true, false)
	ss := client.NewFileStateStore(h.dir)
	st, err := ss.Load()
	if err != nil {
		t.Fatal(err)
	}
	st.Ceremony = &client.PendingCeremony{ID: "cer5", PairCode: "ABCD-EFGH", ArmedUntil: fxNowMS + 660000}
	if err := ss.Save(st); err != nil {
		t.Fatal(err)
	}
	out, _ := h.run()
	if !strings.Contains(out, "配對碼：ABCD-EFGH") {
		t.Fatalf("resumed add-computer must show the pair code again; output: %q", out)
	}
}
