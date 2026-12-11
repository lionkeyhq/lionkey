package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	core "lionkey.com.tw/core"
	"lionkey.com.tw/core/client"
)

// TestJoinHappyStrict verifies a successful strict join saves trust and clears the pending join.
func TestJoinHappyStrict(t *testing.T) {
	h := newJoinHarness(t, "ok", true)
	out, err := h.run(true)
	if err != nil {
		t.Fatalf("setupJoin: %v", err)
	}
	if !trustSaved(h.dir) {
		t.Fatal("trust.json not saved")
	}
	st, err := client.NewFileStateStore(h.dir).Load()
	if err != nil {
		t.Fatal(err)
	}
	if st.Join != nil {
		t.Fatal("join still pending")
	}
	if got := h.p.askedCount(); got != 1 {
		t.Fatalf("asked = %d, want 1", got)
	}
	h.p.mu.Lock()
	asked := strings.Join(h.p.asked, "\n")
	h.p.mu.Unlock()
	if !strings.Contains(asked, T_E8_N_PICK) {
		t.Fatalf("confirm prompt missing T_E8_N_PICK: %q", asked)
	}
	for _, want := range []string{"這台電腦已加入 lionkey", "記錄：seq "} {
		if !strings.Contains(out, want) {
			t.Fatalf("output missing %q:\n%s", want, out)
		}
	}
}

// TestJoinLenientFlag verifies lenient mode still asks for the confirm code (no bypass).
func TestJoinLenientFlag(t *testing.T) {
	h := newJoinHarness(t, "ok", true)
	_, err := h.run(false)
	if err != nil {
		t.Fatalf("setupJoin: %v", err)
	}
	if got := h.p.askedCount(); got != 1 {
		t.Fatalf("asked = %d, want 1 (lenient must not skip confirm6)", got)
	}
	if !trustSaved(h.dir) {
		t.Fatal("trust.json not saved")
	}
}

// TestJoinStrictWrongConfirmRefused verifies three wrong confirm codes abort and clear the join.
func TestJoinStrictWrongConfirmRefused(t *testing.T) {
	h := newJoinHarness(t, "ok", true)
	h.wrongConfirm = true
	_, err := h.run(true)
	if err == nil {
		t.Fatal("expected error")
	}
	if trustSaved(h.dir) {
		t.Fatal("trust.json must not be saved")
	}
	st, err := client.NewFileStateStore(h.dir).Load()
	if err != nil {
		t.Fatal(err)
	}
	if st.Join != nil {
		t.Fatalf("join must be cleared after three wrong confirm codes, got %+v", st.Join)
	}
	if _, err := os.Stat(filepath.Join(h.dir, client.DeviceFileName)); !os.IsNotExist(err) {
		t.Fatal("pending device must be removed after three wrong confirm codes")
	}
}

// TestJoinRejectsEnrollEntryWithOtherNonce verifies a mismatched nonce-m in the log is refused.
func TestJoinRejectsEnrollEntryWithOtherNonce(t *testing.T) {
	h := newJoinHarness(t, "othernonce", true)
	_, err := h.run(false)
	if err == nil {
		t.Fatal("expected error")
	}
	var ve *verificationError
	if !errors.As(err, &ve) {
		t.Fatalf("expected *verificationError, got %T: %v", err, err)
	}
	if trustSaved(h.dir) {
		t.Fatal("trust.json must not be saved")
	}
}

// TestJoinRejectsLogWithoutMyEntry verifies a log lacking our enroll entry is refused.
func TestJoinRejectsLogWithoutMyEntry(t *testing.T) {
	h := newJoinHarness(t, "noentry", true)
	_, err := h.run(false)
	if err == nil {
		t.Fatal("expected error")
	}
	if trustSaved(h.dir) {
		t.Fatal("trust.json must not be saved")
	}
}

// TestJoinWaitsForArm verifies join waits until the vault is armed.
func TestJoinWaitsForArm(t *testing.T) {
	h := newJoinHarness(t, "ok", true)
	h.armedAfter = 2
	out, err := h.run(false)
	if err != nil {
		t.Fatalf("setupJoin: %v", err)
	}
	if !strings.Contains(out, "lionkey add-computer") {
		t.Fatalf("output missing arm instruction:\n%s", out)
	}
	h.mu.Lock()
	calls := h.vaultCalls
	h.mu.Unlock()
	if calls < 3 {
		t.Fatalf("vaultCalls = %d, want >= 3", calls)
	}
}

// TestJoinNeverPrintsRN verifies the reveal value never appears in output.
func TestJoinNeverPrintsRN(t *testing.T) {
	h := newJoinHarness(t, "ok", true)
	out, err := h.run(true)
	if err != nil {
		t.Fatalf("setupJoin: %v", err)
	}
	if len(h.rN) == 0 {
		t.Fatal("reveal never happened")
	}
	if strings.Contains(out, core.EncodeBase64(h.rN)) {
		t.Fatal("r_N leaked to output (b64)")
	}
	if strings.Contains(out, hex.EncodeToString(h.rN)) {
		t.Fatal("r_N leaked to output (hex)")
	}
}

func TestJoinPairCodeRetries(t *testing.T) {
	for _, tc := range []struct {
		name    string
		codes   []string
		flag    string
		disarm  bool
		want    string
		success bool
	}{
		{name: "manual retry", codes: []string{"ZZZZZZZZ", "ABCDEFGH"}, success: true},
		{name: "malformed then valid", codes: []string{"ABC", "ABCDEFGH"}, success: true},
		{name: "five wrong", codes: []string{"ZZZZZZZZ", "ZZZZZZZZ", "ZZZZZZZZ", "ZZZZZZZZ", "ZZZZZZZZ"}, want: "配對碼錯太多次"},
		{name: "disarmed", codes: []string{"ZZZZZZZZ"}, disarm: true, want: "另一台電腦正在加入"},
		{name: "flag", flag: "ZZZZZZZZ", want: "配對碼不對"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newJoinHarness(t, "ok", true)
			h.p.texts = append(h.p.texts, tc.codes...)
			if tc.disarm {
				h.s.handle("GET /v3/vault", func(w http.ResponseWriter, r *http.Request) {
					h.vaultCalls++
					fmt.Fprintf(w, `{"initialized":true,"armed":%t,"rp_id":%q}`, h.vaultCalls == 1, fxRP)
				})
			}
			var out bytes.Buffer
			deps, _ := testSetupDeps(t.TempDir())
			err := setupJoin(context.Background(), h.dir, h.s.url(), "newmac", true, tc.flag, &out, deps, h.p)
			if tc.success {
				if err != nil {
					t.Fatal(err)
				}
				if !trustSaved(h.dir) {
					t.Fatal("trust not saved")
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error = %v, want %q", err, tc.want)
			}
			if tc.flag != "" && h.p.askedCount() != 0 {
				t.Fatal("flag caused prompt")
			}
		})
	}
}
