package main

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"lionkey.com.tw/core/client"
)

// TestRecoveryKitCardLogsOnlyAfterTest checks the card path of createRecoveryKit: set-recovery is logged only after
// the saved card was test-unlocked; a failed test logs nothing (so no recovery code is ever lost) and revokes the card.
func TestRecoveryKitCardLogsOnlyAfterTest(t *testing.T) {
	for _, pass := range []bool{true, false} {
		t.Run(map[bool]string{true: "test-ok", false: "test-fails"}[pass], func(t *testing.T) {
			useFakeVerifier(t)
			fx := newVaultFixture(t, "m1")
			s := newFakeV3(t, fx)
			dir, dev := installMember(t, s, "m1")
			kitRand(t)
			f := newCardFake()
			oldSrv, oldAPI, oldReveal := newCardServer, cardAPIFor, revealCardFile
			newCardServer = func(*client.Client) cardServer { return f }
			cardAPIFor = func(string) string { return "https://api.test" }
			revealCardFile = func(string) error { return nil }
			t.Cleanup(func() { newCardServer, cardAPIFor, revealCardFile = oldSrv, oldAPI, oldReveal })
			path := filepath.Join(t.TempDir(), "card.lionkey")
			p := &fakePrompter{gui: true, choices: []string{"恢復卡（推薦）"}, files: []string{path}}
			p.secretHook = func(prompt string, shows []string) ([]byte, bool, error) {
				if prompt == T_E8_CARD_TEST && !pass {
					return []byte("wrong password"), true, nil
				}
				if len(shows) == 0 {
					return nil, true, fmt.Errorf("password was not shown")
				}
				lines := strings.Split(shows[0], "\n")
				password := lines[len(lines)-1]
				if prompt == T_E8_CARD_TEST {
					return []byte(password), true, nil
				}
				words := strings.Fields(password)
				var first, second int
				if _, err := fmt.Sscanf(prompt, "請輸入密碼的第 %d 個和第 %d 個詞，中間空一格。", &first, &second); err != nil || len(words) != 6 || first < 1 || first > len(words) || second < 1 || second > len(words) || first == second {
					return nil, true, fmt.Errorf("invalid confirmation prompt: %q", prompt)
				}
				return []byte(words[first-1] + " " + words[second-1]), true, nil
			}
			var out bytes.Buffer
			_, err := createRecoveryKit(context.Background(), dir, dev, "", fx.ts, p, &out, time.UnixMilli(fxNowMS+60000))
			code := fxRecoveryCode(t)
			if strings.Contains(out.String(), code) || strings.Contains(out.String(), strings.ReplaceAll(code, "-", "")) {
				t.Fatal("stdout leaks the recovery code")
			}
			for _, sh := range p.shows {
				if strings.Contains(sh, code) {
					t.Fatal("the card path must not show the paper code")
				}
			}
			if pass {
				if err != nil {
					t.Fatalf("createRecoveryKit: %v", err)
				}
				if n := s.count("POST /v3/log"); n != 1 {
					t.Fatalf("log appends = %d, want 1 (set-recovery)", n)
				}
				if _, err := os.Stat(path); err != nil {
					t.Fatalf("card file not saved: %v", err)
				}
				return
			}
			if err == nil {
				t.Fatal("expected an error when the card test fails")
			}
			if n := s.count("POST /v3/log"); n != 0 {
				t.Fatalf("log appends = %d, want 0: set-recovery must wait for a working card", n)
			}
			if f.revokes != 1 {
				t.Fatalf("revokes = %d, want 1", f.revokes)
			}
		})
	}
}
