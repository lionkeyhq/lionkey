package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestScanImportedFingerprintStorage(t *testing.T) {
	secret := []byte("sk-Zq9xW3vT7kLm2pR8nY4bH6dJ")
	idx := &scanImportedIndex{key: []byte("8Qz3Kp9T4s2Mv7Yx1Rj6Nw5B"), path: filepath.Join(t.TempDir(), "scan-imported.json")}
	fp := idx.fingerprint(secret)
	idx.entries = []scanImportedEntry{{Fingerprint: fp, Label: "openai:api"}}
	if err := idx.save(); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(idx.path)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(secret)
	if bytes.Contains(data, secret) || bytes.Contains(data, []byte(hex.EncodeToString(sum[:]))) {
		t.Fatal("index contains plaintext or unsalted digest")
	}
	info, err := os.Stat(idx.path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("mode = %o", info.Mode().Perm())
	}
	if fp != idx.fingerprint(secret) {
		t.Fatal("fingerprint changed")
	}
}

func TestScanImportedReusesAndReimportsDeletedLabel(t *testing.T) {
	dir, env, _ := undoFixture(t)
	secret := "sk-Zq9xW3vT7kLm2pR8nY4bH6dJ"
	writeTestFile(t, env, "OPENAI_API_KEY="+secret+"\n", 0600)
	oldAdd, oldLoad, oldRead := scanAddItem, scanLoadTaken, scanReadItem
	t.Cleanup(func() { scanAddItem, scanLoadTaken, scanReadItem = oldAdd, oldLoad, oldRead })
	stored := map[string]bool{}
	scanReadItem = func(context.Context, string) ([]byte, error) { return []byte(secret), nil }
	adds := 0
	scanLoadTaken = func(context.Context, string) (map[string]bool, func(string) bool) {
		taken := map[string]bool{}
		for label := range stored {
			taken[label] = true
		}
		return taken, func(label string) bool { return stored[label] }
	}
	scanAddItem = func(_ context.Context, label string, _ []byte, _ bool) error {
		stored[label] = true
		adds++
		return nil
	}
	var out bytes.Buffer
	for i := 0; i < 2; i++ {
		if err := runScan([]string{"--dir", dir, "--keep"}, nil, &out); err != nil {
			t.Fatal(err)
		}
	}
	if adds != 1 || !strings.Contains(out.String(), "已收進保險箱（已驗證）") {
		t.Fatalf("reuse: adds=%d output=%s", adds, out.String())
	}
	delete(stored, "openai:api")
	if err := runScan([]string{"--dir", dir, "--keep"}, nil, &out); err != nil {
		t.Fatal(err)
	}
	if adds != 2 || !stored["openai:api"] {
		t.Fatalf("deleted label was not reimported: adds=%d", adds)
	}
	data, err := os.ReadFile(filepath.Join(dir, "scan-imported.json"))
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte(secret))
	if bytes.Contains(data, []byte(secret)) || bytes.Contains(data, []byte(hex.EncodeToString(sum[:]))) {
		t.Fatal("unsafe index")
	}
	assertNoSecretLeak(t, out.String(), secret)
	if strings.Contains(out.String(), hex.EncodeToString(sum[:])) {
		t.Fatal("output contains unsalted digest")
	}
}

func TestScanApprovalFlow(t *testing.T) {
	for _, tc := range []struct {
		name               string
		flags              []string
		terminal, approved bool
		ticks              int
	}{
		{"approved", []string{"--wait-approval"}, false, true, 1},
		{"timeout_or_rejection", []string{"--wait-approval"}, false, false, 0},
		{"noninteractive", nil, false, false, 0},
		{"no_wait", []string{"--wait-approval", "--no-wait"}, true, false, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir, env, pkg := undoFixture(t)
			installScanTestLionkey(t)
			secret := "sk-Qe7Rt2Yu8Io4Pa6Sd1Fg3Hj5Kl"
			original := "OPENAI_API_KEY=" + secret + "\n"
			packageJSON := "{\"scripts\":{\"dev\":\"next dev\"}}\n"
			writeTestFile(t, env, original, 0600)
			writeTestFile(t, pkg, packageJSON, 0600)
			oldAdd, oldRead, oldLoad, oldProxy := scanAddItem, scanReadItem, scanLoadTaken, proxyLoadValues
			oldState, oldRequest, oldSync, oldTick, oldTTY, oldMatch := scanApprovalState, scanRequestApproval, scanSyncApproval, scanApprovalTick, aiIsTerminal, scanApprovalMatch
			t.Cleanup(func() {
				scanAddItem, scanReadItem, scanLoadTaken, proxyLoadValues = oldAdd, oldRead, oldLoad, oldProxy
				scanApprovalState, scanRequestApproval, scanSyncApproval, scanApprovalTick, aiIsTerminal, scanApprovalMatch = oldState, oldRequest, oldSync, oldTick, oldTTY, oldMatch
			})
			scanLoadTaken = func(context.Context, string) (map[string]bool, func(string) bool) {
				return map[string]bool{}, func(string) bool { return false }
			}
			scanAddItem = func(context.Context, string, []byte, bool) error { return nil }
			scanReadItem = func(context.Context, string) ([]byte, error) { return []byte(secret), nil }
			proxyLoadValues = func(_ string, labels []string) (map[string][]byte, error) {
				m := map[string][]byte{}
				for _, label := range labels {
					m[label] = []byte(secret)
				}
				return m, nil
			}
			ready, ticks := false, 0
			scanApprovalState = func(context.Context, string, string) (bool, error) { return !ready, nil }
			scanRequestApproval = func(_ context.Context, _ string, _ string, out io.Writer) (string, error) {
				_, err := io.WriteString(out, "https://example.invalid/approve\n")
				return "approval", err
			}
			scanApprovalMatch = func(context.Context, string, string, string) (bool, error) { return ready, nil }
			scanSyncApproval = func(context.Context, string) error { ready = tc.approved; return nil }
			scanApprovalTick = func(context.Context) bool { ticks++; return ticks <= tc.ticks }
			aiIsTerminal = func() bool { return tc.terminal }
			args := append([]string{"--dir", dir}, tc.flags...)
			var out bytes.Buffer
			if err := runScan(args, nil, &out); err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(out.String(), "https://example.invalid/approve") {
				t.Fatal("missing approval link")
			}
			gotEnv, _ := os.ReadFile(env)
			gotPkg, _ := os.ReadFile(pkg)
			if tc.approved {
				if !strings.Contains(string(gotEnv), "lionkey:openai:api") {
					t.Fatal("approved scan did not migrate")
				}
			} else {
				if string(gotEnv) != original || string(gotPkg) != packageJSON || !strings.Contains(out.String(), "等你用手機核准後重跑 lionkey scan") {
					t.Fatal("pending scan changed files or omitted guidance")
				}
				if (tc.name == "noninteractive" || tc.name == "no_wait") && ticks != 0 {
					t.Fatal("unexpected polling")
				}
			}
			assertNoSecretLeak(t, out.String(), secret)
		})
	}
}
