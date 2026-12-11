package main

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	core "lionkey.com.tw/core"
	"lionkey.com.tw/core/client"
)

// lastEnrollEntry returns the last entry of the server log.
func lastEnrollEntry(t *testing.T, h *mHarness) core.LogEntry {
	t.Helper()
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(h.s.fx.entries) == 0 {
		t.Fatal("no log entries")
	}
	e := h.s.fx.entries[len(h.s.fx.entries)-1]
	if e.Type != "enroll" {
		t.Fatalf("last entry type = %q, want enroll", e.Type)
	}
	return e
}

// enrollCount counts enroll entries in the server log.
func enrollCount(h *mHarness) int {
	h.mu.Lock()
	defer h.mu.Unlock()
	n := 0
	for _, e := range h.s.fx.entries {
		if e.Type == "enroll" {
			n++
		}
	}
	return n
}

// TestPairMLANHappyPath verifies the M side completes over LAN without the relay.
func TestPairMLANHappyPath(t *testing.T) {
	h := newMHarness(t, true, true)
	h.lanMode = "ok"
	out, err := h.run()
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if h.lanCalls != 1 || h.lanMarks != 1 || h.nonceCalls != 0 {
		t.Fatalf("lanCalls=%d lanMarks=%d nonceCalls=%d", h.lanCalls, h.lanMarks, h.nonceCalls)
	}
	e := lastEnrollEntry(t, h)
	if e.Extra != core.EncodeBase64(h.rN) {
		t.Fatalf("entry extra = %q, want encoded r_N", e.Extra)
	}
	_, vals, perr := core.ParseCanonical(e.Text)
	if perr != nil {
		t.Fatalf("parse entry: %v", perr)
	}
	if vals["kind"] != "enroll2" || vals["transport"] != "lan" {
		t.Fatalf("kind=%q transport=%q", vals["kind"], vals["transport"])
	}
	if _, ok := vals["sas"]; ok {
		t.Fatalf("entry leaks sas key")
	}
	if h.lanIn.Vault != h.fx.ts.VaultID {
		t.Fatalf("lanIn vault = %q", h.lanIn.Vault)
	}
	if h.lanIn.VerifierSignPub != h.dev.SigningPublic {
		t.Fatal("lanIn verifier signing key mismatch")
	}
	if h.lanIn.Verifier != "m1" || h.lanIn.Ceremony != "cer5" || h.lanIn.NonceM != vals["nonce-m"] {
		t.Fatalf("lanIn verifier=%q ceremony=%q", h.lanIn.Verifier, h.lanIn.Ceremony)
	}
	if !strings.Contains(out, fmt.Sprintf(T_E8_DASH_FOUND, "newmac")) {
		t.Fatalf("stdout missing found message: %q", out)
	}
	if !strings.Contains(out, "https://app.test/#/c/cer5") {
		t.Fatalf("stdout missing link: %q", out)
	}
}

// TestPairMLANFailFallsBackToRelay verifies the M side falls back to the relay when the LAN dial fails.
func TestPairMLANFailFallsBackToRelay(t *testing.T) {
	h := newMHarness(t, true, true)
	out, err := h.run()
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if !strings.Contains(out, T_E8_DASH_FALLBACK) {
		t.Fatalf("stdout missing fallback: %q", out)
	}
	if h.nonceCalls != 1 || h.lanMarks != 0 {
		t.Fatalf("nonceCalls=%d lanMarks=%d", h.nonceCalls, h.lanMarks)
	}
	e := lastEnrollEntry(t, h)
	_, vals, perr := core.ParseCanonical(e.Text)
	if perr != nil {
		t.Fatalf("parse entry: %v", perr)
	}
	if vals["transport"] != "relay" {
		t.Fatalf("transport = %q, want relay", vals["transport"])
	}
}

// TestPairMLANBadRNFallsBack verifies a LAN reveal that does not open the commit falls back to the relay.
func TestPairMLANBadRNFallsBack(t *testing.T) {
	h := newMHarness(t, true, true)
	h.lanMode = "badrn"
	if _, err := h.run(); err != nil {
		t.Fatalf("run: %v", err)
	}
	if h.nonceCalls != 1 || h.lanMarks != 0 {
		t.Fatalf("nonceCalls=%d lanMarks=%d", h.nonceCalls, h.lanMarks)
	}
	e := lastEnrollEntry(t, h)
	_, vals, perr := core.ParseCanonical(e.Text)
	if perr != nil {
		t.Fatalf("parse entry: %v", perr)
	}
	if vals["transport"] != "relay" {
		t.Fatalf("transport = %q, want relay", vals["transport"])
	}
}

// TestPairMRelayMismatchAborts verifies a SAS mismatch aborts without a proposal.
func TestPairMRelayMismatchAborts(t *testing.T) {
	h := newMHarness(t, true, true)
	h.codeMode = "wrong"
	out, err := h.run()
	if err == nil {
		t.Fatal("expected error")
	}
	if !asVerification(err) {
		t.Fatalf("error not a verification failure: %v", err)
	}
	if len(h.aborts) != 1 || h.aborts[0] != "mismatch" {
		t.Fatalf("aborts = %v", h.aborts)
	}
	if !h.attemptedAtAbort {
		t.Fatal("attemptedAtAbort false")
	}
	st, serr := client.NewFileStateStore(h.dir).Load()
	if serr != nil {
		t.Fatalf("load state: %v", serr)
	}
	if len(st.CeremonyFailures) != 1 {
		t.Fatalf("CeremonyFailures = %v", st.CeremonyFailures)
	}
	if !strings.Contains(out, T_E8_MISMATCH) {
		t.Fatalf("stdout missing mismatch: %q", out)
	}
	if c := h.s.count("POST /v3/ceremonies/cer5/proposal"); c != 0 {
		t.Fatalf("proposal count = %d, want 0", c)
	}
}

// TestPairMPageWrongTwiceThenRight verifies two wrong phone codes retry and then succeed.
func TestPairMPageWrongTwiceThenRight(t *testing.T) {
	h := newMHarness(t, true, true)
	h.lanMode = "ok"
	h.pageCodes = []string{"000000", "111111"}
	out, err := h.run()
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if h.retries != 2 {
		t.Fatalf("retries = %d, want 2", h.retries)
	}
	if n := enrollCount(h); n != 1 {
		t.Fatalf("enroll entries = %d, want 1", n)
	}
	if !strings.Contains(out, T_E8_PAGE_WRONG_M) {
		t.Fatalf("stdout missing wrong-code notice: %q", out)
	}
}

// TestPairMThreeWrongAborted verifies a third wrong phone code aborts the ceremony.
func TestPairMThreeWrongAborted(t *testing.T) {
	h := newMHarness(t, true, true)
	h.lanMode = "ok"
	h.pageCodes = []string{"000000", "111111", "222222"}
	_, err := h.run()
	if err == nil {
		t.Fatal("expected error")
	}
	if h.retries != 3 {
		t.Fatalf("retries = %d, want 3", h.retries)
	}
	if c := h.s.count("POST /v3/log"); c != 0 {
		t.Fatalf("log POSTs = %d, want 0", c)
	}
}

// TestPairMRejectsOldStyleApproval verifies an approval over the plain text is rejected.
func TestPairMRejectsOldStyleApproval(t *testing.T) {
	h := newMHarness(t, true, true)
	h.lanMode = "ok"
	h.approveRaw = true
	_, err := h.run()
	if err == nil {
		t.Fatal("expected error")
	}
	if h.retries != 3 {
		t.Fatalf("retries = %d, want 3", h.retries)
	}
	if c := h.s.count("POST /v3/log"); c != 0 {
		t.Fatalf("log POSTs = %d, want 0", c)
	}
}

// TestPairMNoSASBeforeApproval verifies the SAS code never appears in any M-side output or state.
func TestPairMNoSASBeforeApproval(t *testing.T) {
	for _, tc := range []struct{ name, lan, transport string }{
		{"lan", "ok", "lan"},
		{"relay", "fail", "relay"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newMHarness(t, true, true)
			h.lanMode = tc.lan
			out, err := h.run()
			if err != nil {
				t.Fatalf("run: %v", err)
			}
			h.mu.Lock()
			nonce := h.nonceM
			if tc.transport == "lan" {
				es := h.s.fx.entries
				_, vals, perr := core.ParseCanonical(es[len(es)-1].Text)
				if perr != nil {
					h.mu.Unlock()
					t.Fatalf("parse entry: %v", perr)
				}
				nonce = vals["nonce-m"]
			}
			tr := core.TransportLAN
			if tc.transport == "relay" {
				tr = core.TransportRelay
			}
			code := h.sas6(tr, h.rN, nonce, h.dev.SigningPublic)
			proposal := h.proposal
			snaps := h.stateSnaps
			h.mu.Unlock()
			if strings.Contains(out, code) || strings.Contains(out, code[:3]+" "+code[3:]) {
				t.Fatal("stdout contains SAS")
			}
			for _, s := range snaps {
				if strings.Contains(s, code) {
					t.Fatal("state snapshot contains SAS")
				}
			}
			if strings.Contains(proposal, code) {
				t.Fatal("proposal contains SAS")
			}
			// M never shows the 6-digit code: no dialog text contains it.
			h.p.mu.Lock()
			for _, sh := range h.p.shows {
				if strings.Contains(sh, code) {
					h.p.mu.Unlock()
					t.Fatal("a dialog on M showed the SAS")
				}
			}
			h.p.mu.Unlock()
		})
	}
}

func TestMPromptsAfterTimeout(t *testing.T) {
	h := newMHarness(t, true, false)
	h.s.handle("GET /v3/devices/status", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`[{"id":"n1","status":"active-unconfirmed"}]`))
	})
	c, err := newV3Client(h.dev, h.s.url())
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1000, 0)
	if err := saveConfirmationReminder(h.dir, "n1", now); err != nil {
		t.Fatal(err)
	}
	h.p.yesno = []bool{true}
	var out bytes.Buffer
	pending, err := checkConfirmationReminder(context.Background(), c, h.dir, h.dev, h.p, &out, now.Add(3*time.Minute-time.Second), false)
	if err != nil || !pending || h.p.askedCount() != 0 {
		t.Fatalf("early reminder: %v", err)
	}
	pending, err = checkConfirmationReminder(context.Background(), c, h.dir, h.dev, h.p, &out, now.Add(3*time.Minute), false)
	if err != nil || !pending || !strings.Contains(out.String(), "新電腦還沒完成確認") {
		t.Fatalf("reminder: %q %v", out.String(), err)
	}
	if _, err := os.Stat(reminderPath(h.dir, "n1")); err != nil {
		t.Fatal(err)
	}
	if h.s.count("GET /v3/devices/status") != 3 {
		t.Fatal("expected status recheck")
	}
}

func TestMMissingDeviceClearsReminder(t *testing.T) {
	h := newMHarness(t, true, false)
	h.s.handle("GET /v3/devices/status", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(`[]`)) })
	c, err := newV3Client(h.dev, h.s.url())
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1000, 0)
	if err := saveConfirmationReminder(h.dir, "n1", now); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	pending, err := checkConfirmationReminder(context.Background(), c, h.dir, h.dev, h.p, &out, now, false)
	if err != nil || pending || !strings.Contains(out.String(), "已移除") {
		t.Fatalf("%q %v", out.String(), err)
	}
	if _, err := os.Stat(reminderPath(h.dir, "n1")); !os.IsNotExist(err) {
		t.Fatalf("reminder remains: %v", err)
	}
}

func TestMWaitsForConfirmation(t *testing.T) {
	h := newMHarness(t, true, true)
	seen := make(chan struct{}, 2)
	confirm := make(chan struct{})
	failed := false
	h.s.handle("GET /v3/devices/status", func(w http.ResponseWriter, r *http.Request) {
		if !failed {
			failed = true
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		select {
		case <-confirm:
			_, _ = w.Write([]byte(`[{"id":"n1","status":"active"}]`))
		default:
			select {
			case seen <- struct{}{}:
			default:
			}
			_, _ = w.Write([]byte(`[{"id":"n1","status":"active-unconfirmed"}]`))
		}
	})
	done := make(chan error, 1)
	go func() { _, err := h.run(); done <- err }()
	for i := 0; i < 2; i++ {
		select {
		case <-seen:
		case <-time.After(5 * time.Second):
			t.Fatal("status not polled")
		}
	}
	select {
	case err := <-done:
		t.Fatalf("returned before confirmation: %v", err)
	default:
	}
	if _, err := os.Stat(reminderPath(h.dir, "n1")); err != nil {
		t.Fatal(err)
	}
	state, err := client.NewFileStateStore(h.dir).Load()
	if err != nil || state.Ceremony != nil {
		t.Fatalf("ceremony not cleared: %v", err)
	}
	close(confirm)
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("did not finish after confirmation")
	}
	if _, err := os.Stat(reminderPath(h.dir, "n1")); !os.IsNotExist(err) {
		t.Fatalf("reminder remains: %v", err)
	}
}

func TestMNoStartsRemovalApproval(t *testing.T) {
	h := newMHarness(t, true, true)
	if _, err := h.run(); err != nil {
		t.Fatal(err)
	}
	h.s.handle("GET /v3/devices/status", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`[{"id":"n1","status":"active-unconfirmed"}]`))
	})
	c, err := newV3Client(h.dev, h.s.url())
	if err != nil {
		t.Fatal(err)
	}
	now := time.UnixMilli(fxNowMS + 60000)
	if err := saveConfirmationReminder(h.dir, "n1", now.Add(-3*time.Minute)); err != nil {
		t.Fatal(err)
	}
	h.p.yesno = []bool{false}
	var out bytes.Buffer
	pending, err := checkConfirmationReminder(context.Background(), c, h.dir, h.dev, h.p, &out, now, false)
	if err != nil || !pending {
		t.Fatalf("remove: %v", err)
	}
	if !strings.Contains(string(h.s.body("POST /v3/requests", 0)), `"revoke-machine"`) {
		t.Fatal("missing removal approval request")
	}
	if _, err := os.Stat(reminderPath(h.dir, "n1")); err != nil {
		t.Fatal(err)
	}
}

func TestMRemindersAreIndependentAndCorruptFilesAreRemoved(t *testing.T) {
	h := newMHarness(t, true, false)
	h.s.handle("GET /v3/devices/status", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`[{"id":"n1","status":"pending"},{"id":"n2","status":"active-unconfirmed"}]`))
	})
	c, err := newV3Client(h.dev, h.s.url())
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1000, 0)
	for _, id := range []string{"n1", "n2"} {
		if err := saveConfirmationReminder(h.dir, id, now); err != nil {
			t.Fatal(err)
		}
	}
	var out bytes.Buffer
	pending, err := checkConfirmationReminder(context.Background(), c, h.dir, h.dev, h.p, &out, now, false)
	if err != nil || !pending {
		t.Fatalf("pending=%v err=%v", pending, err)
	}
	if _, err := os.Stat(reminderPath(h.dir, "n1")); !os.IsNotExist(err) {
		t.Fatal("pending status did not terminate")
	}
	if err := os.WriteFile(reminderPath(h.dir, "n2"), []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	pending, err = checkConfirmationReminder(context.Background(), c, h.dir, h.dev, h.p, &out, now, false)
	if err != nil || pending || !strings.Contains(out.String(), "損毀") {
		t.Fatalf("pending=%v err=%v output=%s", pending, err, out.String())
	}
}
