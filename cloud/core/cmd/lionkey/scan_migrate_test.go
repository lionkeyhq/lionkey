package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func TestScanProxyMigrationAndUndo(t *testing.T) {
	dir, env, pkg := undoFixture(t)
	installScanTestLionkey(t)
	secret := "sk-Zq9xW3vT7kLm2pR8nY4bH6dJ"
	originalEnv := "OPENAI_API_KEY=" + secret + "\n"
	originalPkg := "{\n  \"name\": \"x\",\n  \"scripts\": { \"dev\": \"next dev\" },\n  \"version\": \"1\"\n}\n"
	writeTestFile(t, env, originalEnv, 0600)
	writeTestFile(t, pkg, originalPkg, 0640)
	oldAdd, oldRead, oldLoad, oldProxy := scanAddItem, scanReadItem, scanLoadTaken, proxyLoadValues
	defer func() { scanAddItem, scanReadItem, scanLoadTaken, proxyLoadValues = oldAdd, oldRead, oldLoad, oldProxy }()
	stored := map[string][]byte{}
	scanLoadTaken = func(context.Context, string) (map[string]bool, func(string) bool) {
		return map[string]bool{}, func(string) bool { return false }
	}
	scanAddItem = func(_ context.Context, label string, value []byte, _ bool) error {
		stored[label] = append([]byte(nil), value...)
		return nil
	}
	scanReadItem = func(_ context.Context, label string) ([]byte, error) {
		return append([]byte(nil), stored[label]...), nil
	}
	proxyLoadValues = func(_ string, labels []string) (map[string][]byte, error) {
		v := map[string][]byte{}
		for _, label := range labels {
			v[label] = append([]byte(nil), stored[label]...)
		}
		return v, nil
	}
	var out bytes.Buffer
	if err := runScan([]string{"--dir", dir}, nil, &out); err != nil {
		t.Fatal(err)
	}
	gotEnv, _ := os.ReadFile(env)
	gotPkg, _ := os.ReadFile(pkg)
	if string(gotEnv) != "OPENAI_API_KEY=lionkey:openai:api\n" {
		t.Fatal("placeholder missing")
	}
	wantPkg := strings.Replace(originalPkg, "next dev", "lionkey run --proxy --key openai=openai:api -- next dev", 1)
	if string(gotPkg) != wantPkg {
		t.Fatal("package bytes changed unexpectedly")
	}
	for _, want := range []string{"已收進保險箱", "已改用代理（程式照常可用）", "package.json 的 dev", "OPENAI_API_KEY", "lionkey scan --undo", "npm run dev"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("missing %q", want)
		}
	}
	if strings.Contains(out.String(), secret) {
		t.Fatal("secret leaked")
	}
	entries, err := os.ReadDir(filepath.Join(func() string { d, _ := undoStateDir(); return d }(), "scan-undo"))
	if err != nil || len(entries) != 1 {
		t.Fatal("missing undo record", err)
	}
	id := entries[0].Name()
	var listing bytes.Buffer
	if err := runScan([]string{"--undo", "--list"}, nil, &listing); err != nil || !strings.Contains(listing.String(), id) || strings.Contains(listing.String(), secret) || strings.Contains(listing.String(), "next dev") {
		t.Fatal("unsafe undo listing")
	}
	rec, err := loadUndoRecord(id)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range rec.Files {
		if f.AfterSum == "" {
			t.Fatal("missing after checksum")
		}
		zeroBytes(f.Content)
	}
	writeTestFile(t, env, "OPENAI_API_KEY=lionkey:openai:api\n# edited\n", 0600)
	if err := runScan([]string{"--undo", id}, nil, &out); err == nil || !strings.Contains(err.Error(), "--force") {
		t.Fatal("expected conflict and force guidance")
	}
	if err := runScan([]string{"--undo", "--force", id}, nil, &out); err != nil {
		t.Fatal(err)
	}
	gotEnv, _ = os.ReadFile(env)
	gotPkg, _ = os.ReadFile(pkg)
	if string(gotEnv) != originalEnv || string(gotPkg) != originalPkg {
		t.Fatal("undo did not restore bytes")
	}
}

func TestScanProxyCheckFailureAutomaticallyRestores(t *testing.T) {
	dir, env, pkg := undoFixture(t)
	installScanTestLionkey(t)
	secret := "sk-Zq9xW3vT7kLm2pR8nY4bH6dJ"
	originalEnv := "OPENAI_API_KEY=" + secret + "\n"
	originalPkg := "{\"scripts\":{\"dev\":\"next dev\"}}\n"
	writeTestFile(t, env, originalEnv, 0600)
	writeTestFile(t, pkg, originalPkg, 0640)
	oldAdd, oldRead, oldLoad, oldProxy := scanAddItem, scanReadItem, scanLoadTaken, proxyLoadValues
	defer func() { scanAddItem, scanReadItem, scanLoadTaken, proxyLoadValues = oldAdd, oldRead, oldLoad, oldProxy }()
	scanLoadTaken = func(context.Context, string) (map[string]bool, func(string) bool) {
		return map[string]bool{}, func(string) bool { return false }
	}
	scanAddItem = func(context.Context, string, []byte, bool) error { return nil }
	scanReadItem = func(context.Context, string) ([]byte, error) { return []byte(secret), nil }
	proxyLoadValues = func(string, []string) (map[string][]byte, error) { return nil, errors.New("unavailable") }
	var out bytes.Buffer
	if err := runScan([]string{"--dir", dir}, nil, &out); err != nil {
		t.Fatal(err)
	}
	a, _ := os.ReadFile(env)
	b, _ := os.ReadFile(pkg)
	if string(a) != originalEnv || string(b) != originalPkg || !strings.Contains(out.String(), "已自動還原") {
		t.Fatal("automatic restoration failed")
	}
	if strings.Contains(out.String(), secret) {
		t.Fatal("secret leaked")
	}
}

func TestRewriteScanScriptsPreservesFormatAndExisting(t *testing.T) {
	input := []byte("{\n  \"name\": \"x\", \"scripts\": {\"dev\": \"lionkey run --proxy --key openai=x -- next dev\"}\n}\n")
	got, n, existing, err := rewriteScanScripts(input, []proxyBinding{{Provider: "openai", Label: "x"}})
	if err != nil || n != 0 || !existing || !bytes.Equal(got, input) {
		t.Fatal("existing command changed")
	}
}

func TestScanUnsupportedProviderKeepsProjectFiles(t *testing.T) {
	dir, env, pkg := undoFixture(t)
	secret := "sk_" + "live_" + "Zq9xW3vT7kLm2pR8nY4bH6dJ"
	originalEnv := "STRIPE_SECRET_KEY=" + secret + "\n"
	originalPkg := "{\"scripts\":{\"dev\":\"next dev\"}}\n"
	writeTestFile(t, env, originalEnv, 0600)
	writeTestFile(t, pkg, originalPkg, 0640)
	oldAdd, oldRead, oldLoad := scanAddItem, scanReadItem, scanLoadTaken
	defer func() { scanAddItem, scanReadItem, scanLoadTaken = oldAdd, oldRead, oldLoad }()
	scanLoadTaken = func(context.Context, string) (map[string]bool, func(string) bool) {
		return map[string]bool{}, func(string) bool { return false }
	}
	scanAddItem = func(context.Context, string, []byte, bool) error { return nil }
	scanReadItem = func(context.Context, string) ([]byte, error) { return []byte(secret), nil }
	var out bytes.Buffer
	if err := runScan([]string{"--dir", dir}, nil, &out); err != nil {
		t.Fatal(err)
	}
	a, _ := os.ReadFile(env)
	b, _ := os.ReadFile(pkg)
	if !strings.Contains(out.String(), "代理尚未支援此服務") || !strings.Contains(out.String(), "仍留有明碼的檔案") {
		t.Fatal("missing kept report")
	}
	if string(a) != originalEnv || string(b) != originalPkg || strings.Contains(out.String(), secret) {
		t.Fatal("unsupported key changed files or leaked")
	}
}

// TestRewriteScanScriptsOnlyDev: build/start/test also run in CI and on production hosts without
// lionkey, so only the local "dev" script may be wrapped (12/04 review).
func TestRewriteScanScriptsOnlyDev(t *testing.T) {
	in := []byte(`{"scripts":{"dev":"next dev","build":"next build","start":"next start","test":"node test.js"}}`)
	out, n, _, err := rewriteScanScripts(in, []proxyBinding{{Provider: "openai", Label: "openai:api"}})
	if err != nil || n != 1 {
		t.Fatalf("n=%d err=%v", n, err)
	}
	s := string(out)
	if !strings.Contains(s, `"dev":"lionkey run --proxy --key openai=openai:api -- next dev"`) {
		t.Fatalf("dev not wrapped: %s", s)
	}
	for _, keep := range []string{`"build":"next build"`, `"start":"next start"`, `"test":"node test.js"`} {
		if !strings.Contains(s, keep) {
			t.Fatalf("%s must stay unchanged: %s", keep, s)
		}
	}
}

// TestScanSkipsGitTrackedDotenv: a .env tracked by git may be deployed, so it is only stored.
func TestScanSkipsGitTrackedDotenv(t *testing.T) {
	old := scanGitTracked
	scanGitTracked = func(string) bool { return true }
	defer func() { scanGitTracked = old }()
	dir, env, pkg := undoFixture(t)
	secret := "sk-Qe7Rt2Yu8Io4Pa6Sd1Fg3Hj5Kl"
	origEnv := "OPENAI_API_KEY=" + secret + "\n"
	origPkg := "{\"scripts\":{\"dev\":\"next dev\"}}\n"
	if err := os.WriteFile(env, []byte(origEnv), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(pkg, []byte(origPkg), 0o644); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	report := newScanReport()
	f := scanFinding{Path: env, Line: 1, Name: "OPENAI_API_KEY", Label: "openai:api", IsDotenv: true, Verified: true}
	if err := migrateScanProjects(context.Background(), []scanFinding{f}, "", report); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(env); string(b) != origEnv {
		t.Fatal("tracked .env must not be modified")
	}
	if b, _ := os.ReadFile(pkg); string(b) != origPkg {
		t.Fatal("package.json must not be modified when the .env is tracked")
	}
	report.print(&out, []scanFinding{f}, false)
	if !strings.Contains(out.String(), "被 git 追蹤") || strings.Contains(out.String(), secret) {
		t.Fatalf("unexpected output: %q", out.String())
	}
	_ = dir
}

func TestScanReportSectionsAndNoSecrets(t *testing.T) {
	secret := "sk-Zq9xW3vT7kLm2pR8nY4bH6dJ"
	migrated := scanFinding{Path: "/project/.env", Line: 1, Name: "OPENAI_API_KEY", Label: "openai:api", Verified: true, IsDotenv: true, Value: []byte(secret)}
	kept := scanFinding{Path: "/project/.env", Line: 2, Name: "OTHER_SECRET", Label: "other:secret", Verified: true, IsDotenv: true, Value: []byte(secret)}
	report := newScanReport()
	report.keep(kept, "代理尚未支援此服務")
	report.projects = append(report.projects, scanReportProject{root: "/project", id: "20261204", findings: []scanFinding{migrated}})
	var out bytes.Buffer
	report.print(&out, []scanFinding{migrated, kept}, false)
	for _, want := range []string{"已收進保險箱", "OPENAI_API_KEY", "openai:api", "已改用代理（程式照常可用）", "/project", "package.json 的 dev", "npm run dev", "lionkey scan --undo 20261204", "只保管、沒有改檔", "代理尚未支援此服務", "仍留有明碼的檔案", "建議"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("missing %q", want)
		}
	}
	if strings.Contains(out.String(), secret) {
		t.Fatal("secret leaked")
	}
}

func TestScanReportEmptyAndDryRun(t *testing.T) {
	var out bytes.Buffer
	newScanReport().print(&out, nil, false)
	if out.String() != "沒有找到明碼金鑰。\n" {
		t.Fatalf("unexpected empty output: %q", out.String())
	}
	out.Reset()
	secret := "sk-Zq9xW3vT7kLm2pR8nY4bH6dJ"
	newScanReport().print(&out, []scanFinding{{Path: "/project/.env", Line: 1, Name: "OPENAI_API_KEY", Value: []byte(secret)}}, true)
	if !strings.Contains(out.String(), "只列出，沒有做任何事") || !strings.Contains(out.String(), "OPENAI_API_KEY") || strings.Contains(out.String(), secret) || strings.Contains(out.String(), "已收進保險箱") {
		t.Fatalf("unexpected dry-run output: %q", out.String())
	}
}

func TestRewriteScanScriptsDoesNotTreatOtherScriptsAsDev(t *testing.T) {
	input := []byte(`{"scripts":{"start":"lionkey run --proxy --key openai=x -- node app.js"}}`)
	_, count, existing, err := rewriteScanScripts(input, []proxyBinding{{Provider: "openai", Label: "x"}})
	if err != nil || count != 0 || existing {
		t.Fatalf("count=%d existing=%v err=%v", count, existing, err)
	}
}

func installScanTestLionkey(t *testing.T) {
	t.Helper()
	dir := t.TempDir()
	writeTestFile(t, filepath.Join(dir, "lionkey"), "#!/bin/sh\nexit 0\n", 0755)
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
}

func TestScanMigrationKeepsUnsafeProjects(t *testing.T) {
	for _, tc := range []struct {
		name, command, envName, reason      string
		missing, outside, gitBoundary, race bool
	}{
		{name: "assignment", command: "PORT=3001 next dev", reason: "dev 指令較複雜（含 shell 語法），沒有自動接上 LionKey"},
		{name: "chain", command: "prisma generate && next dev", reason: "dev 指令較複雜（含 shell 語法），沒有自動接上 LionKey"},
		{name: "cd", command: "cd web && vite", reason: "dev 指令較複雜（含 shell 語法），沒有自動接上 LionKey"},
		{name: "missing", command: "next dev", missing: true, reason: "找不到 lionkey 指令（請先安裝到 PATH）"},
		{name: "outside", command: "next dev", outside: true, reason: "認不出啟動方式"},
		{name: "git boundary", command: "next dev", gitBoundary: true, reason: "認不出啟動方式"},
		{name: "production", command: "next dev", envName: ".env.production", reason: "這是正式／測試環境用的設定檔，沒有改"},
		{name: "race", command: "next dev", race: true, reason: "package.json 在處理時被其他程式修改，沒有改"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir, env, pkg := undoFixture(t)
			installScanTestLionkey(t)
			if tc.missing {
				t.Setenv("PATH", t.TempDir())
			}
			if tc.envName != "" {
				env = filepath.Join(dir, tc.envName)
			}
			root := dir
			if tc.outside || tc.gitBoundary {
				root = filepath.Join(dir, "web")
				if err := os.Mkdir(root, 0700); err != nil {
					t.Fatal(err)
				}
				env = filepath.Join(root, ".env")
				if tc.gitBoundary {
					if err := os.Mkdir(filepath.Join(root, ".git"), 0700); err != nil {
						t.Fatal(err)
					}
					root = dir
				}
			}
			secret := "sk-Zq9xW3vT7kLm2pR8nY4bH6dJ"
			originalEnv := "OPENAI_API_KEY=" + secret + "\n"
			originalPkg := `{"scripts":{"dev":` + strconv.Quote(tc.command) + `}}` + "\n"
			writeTestFile(t, env, originalEnv, 0600)
			writeTestFile(t, pkg, originalPkg, 0644)
			oldTracked, oldHook := scanGitTracked, scanAfterUndoRecord
			defer func() { scanGitTracked, scanAfterUndoRecord = oldTracked, oldHook }()
			scanGitTracked = func(string) bool { return false }
			expectedPkg := originalPkg
			if tc.race {
				expectedPkg = originalPkg + " "
				scanAfterUndoRecord = func() {
					if err := os.WriteFile(pkg, []byte(expectedPkg), 0644); err != nil {
						t.Fatal(err)
					}
				}
			}
			f := scanFinding{Path: env, Line: 1, Name: "OPENAI_API_KEY", Label: "openai:api", IsDotenv: true, Verified: true}
			report := newScanReport()
			if err := migrateScanProjects(context.Background(), []scanFinding{f}, "", report, root); err != nil {
				t.Fatal(err)
			}
			var out bytes.Buffer
			report.print(&out, []scanFinding{f}, false)
			if !strings.Contains(out.String(), tc.reason) {
				t.Fatalf("missing reason: %s", out.String())
			}
			if b, _ := os.ReadFile(env); string(b) != originalEnv {
				t.Fatal("env changed")
			}
			if b, _ := os.ReadFile(pkg); string(b) != expectedPkg {
				t.Fatal("package changed")
			}
		})
	}
}

func TestRewriteScanScriptsRejectsShellSyntax(t *testing.T) {
	for _, command := range []string{"next dev || vite", "next; vite", "next | vite", "next > x", "next < x", "next $X", "next `x`", "next (x)", "next \\x", "next 'x'", ""} {
		input := []byte(`{"scripts":{"dev":` + strconv.Quote(command) + `}}`)
		if _, _, _, err := rewriteScanScripts(input, nil); !errors.Is(err, errScanComplexCommand) {
			t.Errorf("%q: %v", command, err)
		}
	}
}

func TestScanMigrationSelfCheckRestoresAndDeletesRecord(t *testing.T) {
	for _, scenario := range []string{"dev changed", "provider mismatch", "different value"} {
		t.Run(scenario, func(t *testing.T) {
			dir, env, pkg := undoFixture(t)
			installScanTestLionkey(t)
			secret := "sk-Zq9xW3vT7kLm2pR8nY4bH6dJ"
			other := "sk-A7mP4qZ8vB2rN9tK5xC3wH6y"
			originalEnv := "OPENAI_API_KEY=" + secret + "\n"
			if scenario == "provider mismatch" {
				originalEnv += "ANTHROPIC_API_KEY=lionkey:openai:api\n"
			}
			originalPkg := "{\"scripts\":{\"dev\":\"next dev\"}}\n"
			writeTestFile(t, env, originalEnv, 0600)
			writeTestFile(t, pkg, originalPkg, 0600)
			oldAdd, oldRead, oldLoad, oldProxy := scanAddItem, scanReadItem, scanLoadTaken, proxyLoadValues
			defer func() { scanAddItem, scanReadItem, scanLoadTaken, proxyLoadValues = oldAdd, oldRead, oldLoad, oldProxy }()
			scanLoadTaken = func(context.Context, string) (map[string]bool, func(string) bool) {
				return map[string]bool{}, func(string) bool { return false }
			}
			scanAddItem = func(context.Context, string, []byte, bool) error { return nil }
			scanReadItem = func(context.Context, string) ([]byte, error) { return []byte(secret), nil }
			proxyLoadValues = func(_ string, labels []string) (map[string][]byte, error) {
				if scenario == "dev changed" {
					writeTestFile(t, pkg, originalPkg, 0600)
				}
				v := secret
				if scenario == "different value" {
					v = other
				}
				return map[string][]byte{labels[0]: []byte(v)}, nil
			}
			var out bytes.Buffer
			if err := runScan([]string{"--dir", dir}, nil, &out); err != nil {
				t.Fatal(err)
			}
			a, _ := os.ReadFile(env)
			b, _ := os.ReadFile(pkg)
			if string(a) != originalEnv || string(b) != originalPkg || !strings.Contains(out.String(), "自我檢查失敗：") || !strings.Contains(out.String(), "已自動還原") {
				t.Fatal("self check did not restore")
			}
			if strings.Contains(out.String(), secret) || strings.Contains(out.String(), other) {
				t.Fatal("secret leaked")
			}
			state, _ := undoStateDir()
			entries, err := os.ReadDir(filepath.Join(state, "scan-undo"))
			if err != nil || len(entries) != 0 {
				t.Fatal("undo record remains", err)
			}
		})
	}
}

func TestScanSameKeyInTwoDotenvFilesMigratesBoth(t *testing.T) {
	dir, env, pkg := undoFixture(t)
	installScanTestLionkey(t)
	secret := "sk-Vb7nQ2mX9tLc4kR8wP3yH5gZ"
	local := filepath.Join(filepath.Dir(env), ".env.local")
	writeTestFile(t, env, "OPENAI_API_KEY="+secret+"\n", 0600)
	writeTestFile(t, local, "OPENAI_API_KEY="+secret+"\n", 0600)
	writeTestFile(t, pkg, "{\n  \"scripts\": { \"dev\": \"next dev\" }\n}\n", 0640)
	oldAdd, oldRead, oldLoad, oldProxy := scanAddItem, scanReadItem, scanLoadTaken, proxyLoadValues
	defer func() { scanAddItem, scanReadItem, scanLoadTaken, proxyLoadValues = oldAdd, oldRead, oldLoad, oldProxy }()
	stored := map[string][]byte{}
	scanLoadTaken = func(context.Context, string) (map[string]bool, func(string) bool) {
		return map[string]bool{}, func(string) bool { return false }
	}
	scanAddItem = func(_ context.Context, label string, value []byte, _ bool) error {
		stored[label] = append([]byte(nil), value...)
		return nil
	}
	scanReadItem = func(_ context.Context, label string) ([]byte, error) {
		return append([]byte(nil), stored[label]...), nil
	}
	proxyLoadValues = func(_ string, labels []string) (map[string][]byte, error) {
		v := map[string][]byte{}
		for _, label := range labels {
			v[label] = append([]byte(nil), stored[label]...)
		}
		return v, nil
	}
	var out bytes.Buffer
	if err := runScan([]string{"--dir", dir}, nil, &out); err != nil {
		t.Fatal(err)
	}
	if len(stored) != 1 {
		t.Fatalf("same value imported %d times", len(stored))
	}
	for _, p := range []string{env, local} {
		got, _ := os.ReadFile(p)
		if !strings.HasPrefix(string(got), "OPENAI_API_KEY=lionkey:") {
			t.Fatalf("%s not migrated (self-check must accept a label shared by two findings): %s", filepath.Base(p), strings.ReplaceAll(out.String(), secret, "<secret>"))
		}
	}
	if strings.Contains(out.String(), secret) {
		t.Fatal("secret leaked")
	}
}
