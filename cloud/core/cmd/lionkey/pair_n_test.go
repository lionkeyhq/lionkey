package main

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"path/filepath"

	"lionkey.com.tw/core/client"
	"strings"
	"testing"
	"time"
)

// waitShow polls until at least n dialog texts have been shown or 2 s elapses.
func (h *joinHarness) waitShow(t *testing.T, n int) {
	t.Helper()
	for i := 0; i < 200; i++ {
		h.p.mu.Lock()
		got := len(h.p.shows)
		h.p.mu.Unlock()
		if got >= n {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// shows returns a copy of the dialog texts shown so far.
func (h *joinHarness) shows() []string {
	h.p.mu.Lock()
	defer h.p.mu.Unlock()
	return append([]string(nil), h.p.shows...)
}

// findShow returns the first dialog text equal to want, or fails the test.
func (h *joinHarness) findShow(t *testing.T, want string) {
	t.Helper()
	h.waitShow(t, 1)
	for i := 0; i < 200; i++ {
		for _, s := range h.shows() {
			if strings.HasSuffix(s, "\n"+want) || s == want { // fakePrompter records "title\ntext"
				return
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("dialog %q never shown; got %q", want, h.shows())
}

// askedCount counts how many asked entries contain sub.
func (h *joinHarness) askedCount(sub string) int {
	h.p.mu.Lock()
	defer h.p.mu.Unlock()
	n := 0
	for _, a := range h.p.asked {
		if strings.Contains(a, sub) {
			n++
		}
	}
	return n
}

// TestPairNRelayPath checks the relay reveal drives the ceremony and the code is only in the dialog.
func TestPairNRelayPath(t *testing.T) {
	h := newJoinHarness(t, "ok", true)
	out, err := h.run(true)
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if h.revealCalls != 1 {
		t.Errorf("revealCalls = %d, want 1", h.revealCalls)
	}
	if h.lanReveals != 0 {
		t.Errorf("lanReveals = %d, want 0", h.lanReveals)
	}
	if h.transport != "relay" {
		t.Errorf("transport = %q, want relay", h.transport)
	}
	if !trustSaved(h.dir) {
		t.Error("trust log not saved")
	}
	if !strings.Contains(out, T_E8_N_STDOUT_GUI) {
		t.Errorf("stdout missing GUI marker: %q", out)
	}
	want := fmt.Sprintf(T_E8_N_CODE_RELAY, h.sas6[:3]+" "+h.sas6[3:])
	h.findShow(t, want)
	if strings.Contains(out, h.sas6) {
		t.Errorf("stdout leaked code %q: %q", h.sas6, out)
	}
}

// TestPairNLANPath checks the LAN transport can claim when the relay never reveals.
func TestPairNLANPath(t *testing.T) {
	h := newJoinHarness(t, "ok", true)
	h.lanMode = "ok"
	h.relayNonce = false
	out, err := h.run(true)
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if h.lanReveals != 1 {
		t.Errorf("lanReveals = %d, want 1", h.lanReveals)
	}
	if h.revealCalls != 0 {
		t.Errorf("revealCalls = %d, want 0", h.revealCalls)
	}
	if h.transport != "lan" {
		t.Errorf("transport = %q, want lan", h.transport)
	}
	want := fmt.Sprintf(T_E8_N_CODE_LAN, h.sas6[:3]+" "+h.sas6[3:])
	h.findShow(t, want)
	if strings.Contains(out, h.sas6) {
		t.Errorf("stdout leaked code %q: %q", h.sas6, out)
	}
}

// TestPairNExactlyOneReveal checks the gate guarantees exactly one reveal.
func TestPairNExactlyOneReveal(t *testing.T) {
	h := newJoinHarness(t, "ok", true)
	h.lanMode = "lost"
	if _, err := h.run(true); err != nil {
		t.Fatalf("run: %v", err)
	}
	if h.revealCalls != 1 {
		t.Errorf("revealCalls = %d, want 1", h.revealCalls)
	}
	if h.lanReveals != 0 {
		t.Errorf("lanReveals = %d, want 0", h.lanReveals)
	}
	if h.lanClaimed {
		t.Error("late LAN reveal was accepted")
	}

	h3 := newJoinHarness(t, "ok", true)
	h3.lanMode = "claimfirst"
	if _, err := h3.run(true); err != nil {
		t.Fatalf("run claimfirst: %v", err)
	}
	if h3.lanReveals != 1 || h3.revealCalls != 0 {
		t.Errorf("claimfirst: lanReveals=%d revealCalls=%d, want 1/0 (the relay saw \"nonce\" after the LAN claimed)", h3.lanReveals, h3.revealCalls)
	}

	h2 := newJoinHarness(t, "ok", true)
	h2.lanMode = "ok"
	if _, err := h2.run(true); err != nil {
		t.Fatalf("run both: %v", err)
	}
	if (h2.revealCalls + h2.lanReveals) != 1 {
		t.Errorf("revealCalls=%d lanReveals=%d, want exactly one total", h2.revealCalls, h2.lanReveals)
	}
}

// TestPairNRefusesWrongTransport checks an entry recorded with another transport is refused.
func TestPairNRefusesWrongTransport(t *testing.T) {
	h := newJoinHarness(t, "wrongtransport", true)
	_, err := h.run(true)
	if !asVerification(err) {
		t.Fatalf("err = %v, want verification error", err)
	}
	if trustSaved(h.dir) {
		t.Error("trust log saved despite wrong transport")
	}
}

// TestPairNRefusesOtherNonce checks an entry recorded with another nonce is refused.
func TestPairNRefusesOtherNonce(t *testing.T) {
	h := newJoinHarness(t, "othernonce", true)
	_, err := h.run(true)
	if !asVerification(err) {
		t.Fatalf("err = %v, want verification error", err)
	}
	if trustSaved(h.dir) {
		t.Error("trust log saved despite other nonce")
	}
}

// TestPairNWrongPickNoTrust checks a wrong 3-digit pick fails without saving trust.
func TestPairNWrongPickNoTrust(t *testing.T) {
	h := newJoinHarness(t, "ok", true)
	h.wrongConfirm = true
	out, err := h.run(true)
	if err == nil {
		t.Fatal("wrong pick: expected error")
	}
	if !strings.Contains(out, T_E8_N_PICK_FAIL) {
		t.Errorf("stdout missing %q: %q", T_E8_N_PICK_FAIL, out)
	}
	if trustSaved(h.dir) {
		t.Error("trust log saved despite wrong pick")
	}
	if h.askedCount(T_E8_N_PICK) != 3 {
		t.Errorf("GUI pick prompts = %d, want 3; asked=%q", h.askedCount(T_E8_N_PICK), h.p.asked)
	}

	h2 := newJoinHarness(t, "ok", false)
	h2.wrongConfirm = true
	out2, err2 := h2.run(true)
	if err2 == nil {
		t.Fatal("wrong pick (tty): expected error")
	}
	if !strings.Contains(out2, T_E8_N_PICK_FAIL) {
		t.Errorf("stdout missing %q: %q", T_E8_N_PICK_FAIL, out2)
	}
	if trustSaved(h2.dir) {
		t.Error("trust log saved despite wrong pick (tty)")
	}
	if n := h2.askedCount(T_E8_N_PICK_TTY); n != 3 {
		t.Errorf("TTY pick prompts = %d, want 3", n)
	}
}

// TestPairNNoGUIPrintsCode checks the TTY fallback prints the code and shows no dialogs.
func TestPairNNoGUIPrintsCode(t *testing.T) {
	h := newJoinHarness(t, "ok", false)
	out, err := h.run(true)
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	want := fmt.Sprintf(T_E8_N_STDOUT_TTY, h.sas6[:3]+" "+h.sas6[3:])
	if !strings.Contains(out, want) {
		t.Errorf("stdout missing %q: %q", want, out)
	}
	time.Sleep(50 * time.Millisecond)
	if n := len(h.shows()); n != 0 {
		t.Errorf("GUI dialogs shown without GUI: %q", h.shows())
	}
	if !trustSaved(h.dir) {
		t.Error("trust log not saved")
	}
}

// TestPairNAbortShowsMismatch checks a mid-ceremony abort reports the mismatch.
func TestPairNAbortShowsMismatch(t *testing.T) {
	h := newJoinHarness(t, "abort", true)
	out, err := h.run(true)
	if !asVerification(err) {
		t.Fatalf("err = %v, want verification error", err)
	}
	if !strings.Contains(out, T_E8_MISMATCH_N) {
		t.Errorf("stdout missing %q: %q", T_E8_MISMATCH_N, out)
	}
	if trustSaved(h.dir) {
		t.Error("trust log saved despite abort")
	}
}

// TestNTypesConfirm6 verifies both GUI and TTY paths accept the 6-digit confirm6 typed via p.Text.
func TestNTypesConfirm6(t *testing.T) {
	for _, gui := range []bool{true, false} {
		h := newJoinHarness(t, "ok", gui)
		if _, err := h.run(true); err != nil {
			t.Fatalf("gui=%v run: %v", gui, err)
		}
		if !trustSaved(h.dir) {
			t.Fatalf("gui=%v trust log not saved", gui)
		}
		wantPrompt := T_E8_N_PICK_TTY
		if gui {
			wantPrompt = T_E8_N_PICK
		}
		if got := h.askedCount(wantPrompt); got != 1 {
			t.Errorf("gui=%v askedCount(%q) = %d, want 1", gui, wantPrompt, got)
		}
	}
}

// TestNThreeWrongAborts verifies 3 wrong 6-digit attempts abort with verificationError without leaking sas6.
func TestNThreeWrongAborts(t *testing.T) {
	for _, gui := range []bool{true, false} {
		h := newJoinHarness(t, "ok", gui)
		h.wrongConfirm = true
		out, err := h.run(true)
		if !asVerification(err) {
			t.Fatalf("gui=%v err = %v, want verificationError", gui, err)
		}
		if trustSaved(h.dir) {
			t.Fatalf("gui=%v trust log saved despite 3 wrong attempts", gui)
		}
		if !strings.Contains(out, T_E8_N_PICK_FAIL) {
			t.Errorf("gui=%v stdout missing %q: %q", gui, T_E8_N_PICK_FAIL, out)
		}
		if gui && strings.Contains(out, h.sas6) {
			t.Errorf("gui=%v stdout leaked sas6 %q", gui, h.sas6)
		}
		if strings.Contains(err.Error(), h.sas6) {
			t.Errorf("gui=%v error leaked sas6 %q: %v", gui, h.sas6, err)
		}
		wantPrompt := T_E8_N_PICK_TTY
		if gui {
			wantPrompt = T_E8_N_PICK
		}
		if got := h.askedCount(wantPrompt); got != 3 {
			t.Errorf("gui=%v askedCount(%q) = %d, want 3", gui, wantPrompt, got)
		}
	}
}

// TestPairNPromptsCeremonyID verifies N prompts for ceremony_id when not supplied via flag and sends it in POST /v3/enroll.
func TestPairNPromptsCeremonyID(t *testing.T) {
	h := newJoinHarness(t, "ok", true)
	h.ceremonyID = ""
	h.p.texts = []string{"ABCD-EFGH"}
	if _, err := h.run(true); err != nil {
		t.Fatalf("run: %v", err)
	}
	if h.enroll.PairCode != "ABCDEFGH" {
		t.Errorf("enroll.CeremonyID = %q, want ABCDEFGH", h.enroll.PairCode)
	}
	if got := h.askedCount(T_E8_N_CEREMONY_ID); got != 1 {
		t.Errorf("askedCount(T_E8_N_CEREMONY_ID) = %d, want 1", got)
	}
}

func TestNRejectsOwnSASBeforeConfirm6(t *testing.T) {
	h := newJoinHarness(t, "ok", true)
	h.confirmMode = "sas"
	out, err := h.run(true)
	if err != nil {
		t.Fatal(err)
	}
	if h.sas6 == h.confirm6 {
		t.Fatal("fixture codes collide")
	}
	if h.askedCount(T_E8_N_PICK) != 2 {
		t.Fatal("own SAS was not rejected")
	}
	if strings.Contains(out, h.confirm6) || strings.Contains(out, h.confirm6[:3]+" "+h.confirm6[3:]) {
		t.Fatal("confirmation leaked to output")
	}
}

func TestNConfirmFailuresPersistAcrossResume(t *testing.T) {
	h := newJoinHarness(t, "ok", true)
	h.confirmMode = "interrupt"
	if _, err := h.run(true); err == nil {
		t.Fatal("interrupted prompt succeeded")
	}
	store := client.NewFileStateStore(h.dir)
	state, err := store.Load()
	if err != nil || state.Join == nil || state.Join.ConfirmFails != 2 {
		t.Fatalf("failed attempts not saved: %v", err)
	}
	wrong := "000000"
	if wrong == h.confirm6 {
		wrong = "111111"
	}
	h.p.mu.Lock()
	h.p.texts = []string{wrong}
	h.p.mu.Unlock()
	deps, _ := testSetupDeps(t.TempDir())
	var out strings.Builder
	err = resumeJoin(context.Background(), h.dir, &out, deps, h.p)
	if !asVerification(err) || !strings.Contains(out.String(), T_E8_N_PICK_FAIL) {
		t.Fatalf("resume: %v", err)
	}
	state, err = store.Load()
	if err != nil || (state.Join != nil && state.Join.CeremonyID != "") {
		t.Fatalf("pending join remains: %v", err)
	}
	if _, err := os.Stat(filepath.Join(h.dir, client.DeviceFileName)); !os.IsNotExist(err) {
		t.Fatal("pending device remains")
	}
}

func TestNResumeRejectsExhaustedConfirm(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	store := client.NewFileStateStore(dir)
	state := client.NewEnrollmentState("", false)
	state.Join = &client.PendingJoin{CeremonyID: "cer9", RN: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", Strict: true, ConfirmFails: 3}
	if err := store.Save(state); err != nil {
		t.Fatal(err)
	}
	var out strings.Builder
	deps, _ := testSetupDeps(t.TempDir())
	if err := resumeJoin(context.Background(), dir, &out, deps, nil); !asVerification(err) {
		t.Fatalf("resume: %v", err)
	}
	state, err := store.Load()
	if err != nil || state.Join == nil || !state.Join.RetirePending {
		t.Fatalf("retirement not pending: %v", err)
	}
	if !strings.Contains(out.String(), retirePendingMessage) {
		t.Fatal("missing failure message")
	}
}

func TestNRetireFailurePreservesDevice(t *testing.T) {
	h := newJoinHarness(t, "ok", true)
	h.confirmMode = "interrupt"
	if _, err := h.run(true); err == nil {
		t.Fatal("expected interruption")
	}
	called := false
	h.s.handle("POST /v3/devices/self/retire", func(w http.ResponseWriter, r *http.Request) {
		called = true
		if _, err := os.Stat(filepath.Join(h.dir, client.DeviceFileName)); err != nil {
			t.Error("device deleted before retire")
		}
		w.WriteHeader(http.StatusServiceUnavailable)
	})
	h.p.mu.Lock()
	h.p.texts = []string{"not-the-code"}
	h.p.mu.Unlock()
	deps, _ := testSetupDeps(t.TempDir())
	var out strings.Builder
	_ = resumeJoin(context.Background(), h.dir, &out, deps, h.p)
	if !called || !strings.Contains(out.String(), retirePendingMessage) {
		t.Fatalf("retire=%v output=%q", called, out.String())
	}
	if _, err := os.Stat(filepath.Join(h.dir, client.DeviceFileName)); err != nil {
		t.Fatal(err)
	}
	state, err := client.NewFileStateStore(h.dir).Load()
	if err != nil || state.Join == nil || !state.Join.RetirePending {
		t.Fatalf("pending: %+v %v", state.Join, err)
	}
	var errOut strings.Builder
	if code := Run([]string{"--version"}, strings.NewReader(""), &out, &errOut); code == exitOK || !strings.Contains(errOut.String(), retirePendingMessage) {
		t.Fatalf("command allowed: %d %q", code, errOut.String())
	}
	h.s.handle("POST /v3/devices/self/retire", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(`{"ok":true}`)) })
	if code := Run([]string{"--version"}, strings.NewReader(""), &out, &errOut); code != exitOK {
		t.Fatalf("retry: %d %q", code, errOut.String())
	}
	if _, err := os.Stat(filepath.Join(h.dir, client.DeviceFileName)); !os.IsNotExist(err) {
		t.Fatalf("device remains: %v", err)
	}
	state, err = client.NewFileStateStore(h.dir).Load()
	if err != nil || state.Join != nil {
		t.Fatalf("join remains: %+v %v", state.Join, err)
	}
}

// TestNRetireSuccessThenCleanupFailureDoesNotWedge: once the worker confirms retirement the
// pending flag is cleared first, so a failed key deletion can never leave the computer stuck.
func TestNRetireSuccessThenCleanupFailureDoesNotWedge(t *testing.T) {
	h := newJoinHarness(t, "ok", true)
	h.confirmMode = "interrupt"
	if _, err := h.run(true); err == nil {
		t.Fatal("expected interruption")
	}
	devicePath := filepath.Join(h.dir, client.DeviceFileName)
	h.s.handle("POST /v3/devices/self/retire", func(w http.ResponseWriter, r *http.Request) {
		// Simulate a crash/IO failure in the key deletion that follows a successful retire.
		_ = os.Remove(devicePath)
		_ = os.MkdirAll(filepath.Join(devicePath, "stuck"), 0o700)
		_, _ = w.Write([]byte(`{"ok":true}`))
	})
	h.p.mu.Lock()
	h.p.texts = []string{"not-the-code", "not-the-code", "not-the-code"}
	h.p.mu.Unlock()
	deps, _ := testSetupDeps(t.TempDir())
	var out strings.Builder
	_ = resumeJoin(context.Background(), h.dir, &out, deps, h.p)
	state, err := client.NewFileStateStore(h.dir).Load()
	if err != nil {
		t.Fatal(err)
	}
	if state.Join != nil && state.Join.RetirePending {
		t.Fatal("RetirePending must be cleared once the worker confirmed retirement")
	}
	var errOut strings.Builder
	if code := Run([]string{"--version"}, strings.NewReader(""), &out, &errOut); code != exitOK {
		t.Fatalf("computer wedged after retire: %d %q", code, errOut.String())
	}
}

func TestNConfirmsAfterConfirm6(t *testing.T) {
	h := newJoinHarness(t, "ok", false)
	calls := 0
	h.s.handle("POST /v3/devices/self/confirm", func(w http.ResponseWriter, r *http.Request) {
		calls++
		if calls == 1 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write([]byte(`{"ok":true}`))
	})
	if _, err := h.run(true); err == nil {
		t.Fatal("expected confirmation failure")
	}
	state, err := client.NewFileStateStore(h.dir).Load()
	if err != nil || state.Join == nil || !state.Join.ConfirmPending {
		t.Fatalf("confirmation not persisted: %v", err)
	}
	if err := retryPendingConfirm(h.dir); err != nil {
		t.Fatal(err)
	}
	state, err = client.NewFileStateStore(h.dir).Load()
	if err != nil || (state.Join != nil && state.Join.ConfirmPending) || calls != 2 {
		t.Fatalf("retry failed: calls=%d err=%v", calls, err)
	}
}

func TestNConfirmPermanentFailureClearsJoin(t *testing.T) {
	for _, code := range []int{http.StatusUnauthorized, http.StatusConflict} {
		t.Run(fmt.Sprint(code), func(t *testing.T) {
			h := newJoinHarness(t, "ok", false)
			h.s.handle("POST /v3/devices/self/confirm", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(code) })
			_, err := h.run(true)
			if err == nil || !strings.Contains(err.Error(), "這台電腦已被移除，請重新加入") {
				t.Fatalf("error = %v", err)
			}
			state, err := client.NewFileStateStore(h.dir).Load()
			if err != nil {
				t.Fatal(err)
			}
			if state.Join != nil && state.Join.ConfirmPending {
				t.Fatal("confirmation remains pending")
			}
			if _, err := os.Stat(filepath.Join(h.dir, client.DeviceFileName)); !os.IsNotExist(err) {
				t.Fatalf("device remains: %v", err)
			}
		})
	}
}
