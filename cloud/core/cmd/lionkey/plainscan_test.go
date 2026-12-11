package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type fakeScanPrompter struct {
	allowAI bool
	answers []bool
	idx     int
	prompts []string
}

var _ humanPrompter = (*fakeScanPrompter)(nil)

func (f *fakeScanPrompter) Secret(ctx context.Context, title, prompt string) ([]byte, error) {
	return nil, errors.New("unexpected Secret call")
}

func (f *fakeScanPrompter) Text(ctx context.Context, title, prompt string) (string, error) {
	return "", errors.New("unexpected Text call")
}

func (f *fakeScanPrompter) YesNo(ctx context.Context, title, prompt, yes, no string) (bool, error) {
	f.prompts = append(f.prompts, prompt)
	if strings.Contains(prompt, "AI 工具") {
		return f.allowAI, nil // the separate allow-AI question does not consume an import answer
	}
	if f.idx >= len(f.answers) {
		return false, nil
	}
	ans := f.answers[f.idx]
	f.idx++
	return ans, nil
}

func (f *fakeScanPrompter) Show(ctx context.Context, title, text, button string) error {
	return nil
}

func (f *fakeScanPrompter) HasGUI() bool { return false }

func (f *fakeScanPrompter) SecretChoice(ctx context.Context, title, prompt string, buttons []string) ([]byte, string, error) {
	return nil, "", errors.New("unexpected SecretChoice call")
}

func (f *fakeScanPrompter) Choose(ctx context.Context, title, prompt string, items []string, ok, cancel string) (string, error) {
	return "", errors.New("unexpected Choose call")
}

func (f *fakeScanPrompter) ChooseFile(ctx context.Context, prompt string) (string, error) {
	return "", errors.New("unexpected ChooseFile call")
}

func (f *fakeScanPrompter) ChooseSaveFile(ctx context.Context, prompt, defaultName string) (string, error) {
	return "", errors.New("unexpected ChooseSaveFile call")
}

func (f *fakeScanPrompter) Choice3(ctx context.Context, title, prompt string, buttons [3]string) (string, error) {
	return "", errors.New("unexpected Choice3 call")
}

func assertNoSecretLeak(t *testing.T, output string, secrets ...string) {
	t.Helper()
	for _, secret := range secrets {
		if len(secret) < 4 {
			continue
		}
		if strings.Contains(output, secret) {
			t.Fatalf("output leaked full secret (%d chars)", len(secret))
		}
		for i := 0; i+4 <= len(secret); i++ {
			sub := secret[i : i+4]
			if strings.Contains(output, sub) {
				t.Fatalf("output leaked 4-char secret substring %q at offset %d in output:\n%s", sub, i, output)
			}
		}
	}
}

func writeTestFile(t *testing.T, path, content string, perm os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", path, err)
	}
	if err := os.WriteFile(path, []byte(content), perm); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

func makeTestProject(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, ".git"), 0o755); err != nil {
		t.Fatalf("mkdir .git: %v", err)
	}
	return dir
}

func isUsageErr(err error) bool {
	if err == nil {
		return false
	}
	return fmt.Sprintf("%T", err) == fmt.Sprintf("%T", usageError(errors.New("x")))
}

func TestScanDryRunDoesNotImportOrModify(t *testing.T) {
	proj := makeTestProject(t)
	path := filepath.Join(proj, ".env")
	secret := "sk-Zq9xW3vT7kLm2pR8nY4bH6dJ"
	original := "OPENAI_API_KEY=" + secret + "\n"
	writeTestFile(t, path, original, 0o600)
	oldAdd := scanAddItem
	scanAddItem = func(context.Context, string, []byte, bool) error {
		t.Fatal("dry run attempted to import")
		return nil
	}
	defer func() { scanAddItem = oldAdd }()
	var out bytes.Buffer
	if err := runScan([]string{"--dir", proj, "--dry-run", "--import", "--remove"}, nil, &out); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(path)
	if err != nil || string(got) != original {
		t.Fatal("dry run changed the file")
	}
	if !strings.Contains(out.String(), "OPENAI_API_KEY") || strings.Contains(out.String(), secret) {
		t.Fatal("dry run output missing name or contained secret")
	}
}

func TestScanProjectFilesAndIgnores(t *testing.T) {
	proj := makeTestProject(t)

	secOpenAI := "sk-9z8y7x6w5v4u3t2s1r0q"
	secLocal := "Q9W8E7R6T5Y4U3I2O1P0"
	secProd := "Z1X2C3V4B5N6M7K8J9H0"
	secIgnored := "sk-Qz7Rm2Xv9Lk4Wp8Nt3"

	writeTestFile(t, filepath.Join(proj, ".env"), strings.Join([]string{
		"OPENAI_API_KEY=" + secOpenAI,
		"SHORT_KEY=abc1234",
		"PLACEHOLDER_1=changeme",
		"PLACEHOLDER_2=xxxxxxxxxxxx",
		"PLACEHOLDER_3=<your-secret-here>",
		"PLACEHOLDER_4=${MY_SECRET}",
		"ALREADY_MOVED_KEY=lionkey:openai:api",
		"NORMAL_VAR=hello-world-plain",
	}, "\n")+"\n", 0o600)
	writeTestFile(t, filepath.Join(proj, ".env.local"), "MY_SECRET_TOKEN="+secLocal+"\n", 0o600)
	writeTestFile(t, filepath.Join(proj, "sub", "prod.env"), "DATABASE_PASSWORD="+secProd+"\n", 0o600)

	// Ignored files/dirs
	writeTestFile(t, filepath.Join(proj, ".env.example"), "EXAMPLE_KEY=sk-ExampleIgnored99999\n", 0o600)
	writeTestFile(t, filepath.Join(proj, ".env.sample"), "SAMPLE_KEY=sk-SampleIgnored99999\n", 0o600)
	writeTestFile(t, filepath.Join(proj, ".env.template"), "TEMPLATE_KEY=sk-TemplateIgnored99999\n", 0o600)
	writeTestFile(t, filepath.Join(proj, "node_modules", "pkg", ".env"), "NM_KEY="+secIgnored+"\n", 0o600)
	writeTestFile(t, filepath.Join(proj, "a", "b", "c", "d", "e", ".env"), "TOO_DEEP_KEY=sk-TooDeepIgnored99999\n", 0o600)

	var out bytes.Buffer
	if err := runScan([]string{"--dir", proj, "--dry-run"}, nil, &out); err != nil {
		t.Fatalf("runScan: %v", err)
	}
	got := out.String()
	for _, want := range []string{"OPENAI_API_KEY", "MY_SECRET_TOKEN", "DATABASE_PASSWORD", "找到 3 個明文金鑰。"} {
		if !strings.Contains(got, want) {
			t.Fatalf("expected output to contain %q, got:\n%s", want, got)
		}
	}
	for _, unwanted := range []string{"SHORT_KEY", "PLACEHOLDER_", "ALREADY_MOVED_KEY", "NORMAL_VAR", "EXAMPLE_KEY", "SAMPLE_KEY", "TEMPLATE_KEY", "NM_KEY", "TOO_DEEP_KEY"} {
		if strings.Contains(got, unwanted) {
			t.Fatalf("unexpected finding %q in output:\n%s", unwanted, got)
		}
	}
	assertNoSecretLeak(t, got, secOpenAI, secLocal, secProd, secIgnored)
}

func TestScanDetectsByValueShapeWithInnocentName(t *testing.T) {
	proj := makeTestProject(t)

	secGH := "ghp_QwErTyUiOpAsDfGhJkLz"
	secAWS := "AKIA9Z8Y7X6W5V4U3T2S"
	secJWT := "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiI5ODc2NTQzMjEwIn0.Z9Y8X7W6V5U4T3S2R1Q0"

	writeTestFile(t, filepath.Join(proj, ".env"), strings.Join([]string{
		"FOO=" + secGH,
		"BAR=" + secAWS,
		"BAZ=" + secJWT,
	}, "\n")+"\n", 0o600)

	var out bytes.Buffer
	if err := runScan([]string{"--dir", proj, "--dry-run"}, nil, &out); err != nil {
		t.Fatalf("runScan: %v", err)
	}
	got := out.String()
	for _, want := range []string{"FOO", "BAR", "BAZ", "找到 3 個明文金鑰。"} {
		if !strings.Contains(got, want) {
			t.Fatalf("expected %q in output:\n%s", want, got)
		}
	}
	assertNoSecretLeak(t, got, secGH, secAWS, secJWT)
}

func TestScanHomeFilesExtractionAndMalformedTolerance(t *testing.T) {
	proj := makeTestProject(t)
	home := t.TempDir()

	secNpm := "npm_9Z8Y7X6W5V4U3T2S1R"
	secPypi := "Zq8W7E6R5T4Y3U2I1x"
	secNetrc := "N9M8B7V6C5X4Z3L2K1"
	secGH := "gho_M9N8B7V6C5X4Z3A2S1"
	secAWS := "W9E8R7T6Y5U4I3O2P1A0S9D8"
	secDocker := "Z9X8C7V6B5N4M3Q2W1E0"

	writeTestFile(t, filepath.Join(home, ".npmrc"), "//registry.npmjs.org/:_authToken="+secNpm+"\n", 0o600)
	writeTestFile(t, filepath.Join(home, ".pypirc"), "[pypi]\nusername = __token__\npassword = "+secPypi+"\n", 0o600)
	writeTestFile(t, filepath.Join(home, ".netrc"), "machine api.example.test login bob password "+secNetrc+"\n", 0o600)
	writeTestFile(t, filepath.Join(home, ".config", "gh", "hosts.yml"), "github.com:\n    user: alice\n    oauth_token: "+secGH+"\n", 0o600)
	writeTestFile(t, filepath.Join(home, ".aws", "credentials"), "[default]\naws_secret_access_key = "+secAWS+"\n", 0o600)
	writeTestFile(t, filepath.Join(home, ".docker", "config.json"), "{\n  \"auths\": {\n    \"https://index.docker.io/v1/\": {\n      \"auth\": \""+secDocker+"\"\n    }\n  },\n  \"other\": {\"auth\": \"IgnoredOutside99999\"}\n}\n", 0o600)

	origHome := scanHomeDir
	scanHomeDir = func() (string, error) { return home, nil }
	defer func() { scanHomeDir = origHome }()

	origWd, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd: %v", err)
	}
	if err := os.Chdir(proj); err != nil {
		t.Fatalf("chdir: %v", err)
	}
	defer func() { _ = os.Chdir(origWd) }()

	var out bytes.Buffer
	if err := runScan([]string{"--dry-run"}, nil, &out); err != nil {
		t.Fatalf("runScan: %v", err)
	}
	got := out.String()
	for _, want := range []string{".npmrc", ".pypirc", ".netrc", "hosts.yml", "credentials", "config.json", "找到 6 個明文金鑰。"} {
		if !strings.Contains(got, want) {
			t.Fatalf("expected %q in output:\n%s", want, got)
		}
	}
	assertNoSecretLeak(t, got, secNpm, secPypi, secNetrc, secGH, secAWS, secDocker)

	// Malformed docker config must not crash
	writeTestFile(t, filepath.Join(home, ".docker", "config.json"), `{"auths": {"broken": "unterminated`, 0o600)
	var out2 bytes.Buffer
	if err := runScan([]string{"--dry-run"}, nil, &out2); err != nil {
		t.Fatalf("runScan with malformed json: %v", err)
	}
	if !strings.Contains(out2.String(), "找到 5 個明文金鑰。") {
		t.Fatalf("expected 5 findings after malformed config.json, got:\n%s", out2.String())
	}

	// Passing --dir must skip home files
	var out3 bytes.Buffer
	if err := runScan([]string{"--dir", proj, "--dry-run"}, nil, &out3); err != nil {
		t.Fatalf("runScan --dir: %v", err)
	}
	if !strings.Contains(out3.String(), "沒有找到明碼金鑰。") {
		t.Fatalf("expected 0 findings with --dir on empty project, got:\n%s", out3.String())
	}
}

func TestScanAutomaticallyImportsAndVerifies(t *testing.T) {
	undoFixture(t)
	proj := makeTestProject(t)
	secret := "sk-Zq9xW3vT7kLm2pR8nY4bH6dJ"
	writeTestFile(t, filepath.Join(proj, ".env"), "OPENAI_API_KEY="+secret+"\n", 0o600)
	oldAdd, oldRead, oldLoad := scanAddItem, scanReadItem, scanLoadTaken
	defer func() { scanAddItem, scanReadItem, scanLoadTaken = oldAdd, oldRead, oldLoad }()
	scanLoadTaken = func(context.Context, string) (map[string]bool, func(string) bool) {
		return map[string]bool{}, func(string) bool { return false }
	}
	var stored []byte
	scanAddItem = func(_ context.Context, _ string, value []byte, allowAI bool) error {
		if allowAI {
			t.Fatal("AI access was enabled")
		}
		stored = append([]byte(nil), value...)
		return nil
	}
	scanReadItem = func(context.Context, string) ([]byte, error) { return append([]byte(nil), stored...), nil }
	var out bytes.Buffer
	if err := runScan([]string{"--dir", proj}, nil, &out); err != nil {
		t.Fatal(err)
	}
	if string(stored) != secret || !strings.Contains(out.String(), "已收進保險箱") {
		t.Fatal("automatic import failed")
	}
	assertNoSecretLeak(t, out.String(), secret)
}

func TestScanVerificationFailureAndKeep(t *testing.T) {
	undoFixture(t)
	proj := makeTestProject(t)
	secret := "sk-Qe7Rt2Yu8Io4Pa6Sd1Fg3Hj5Kl"
	path := filepath.Join(proj, ".env")
	original := "OPENAI_API_KEY=" + secret + "\n"
	writeTestFile(t, path, original, 0o600)
	oldAdd, oldRead, oldLoad := scanAddItem, scanReadItem, scanLoadTaken
	defer func() { scanAddItem, scanReadItem, scanLoadTaken = oldAdd, oldRead, oldLoad }()
	scanLoadTaken = func(context.Context, string) (map[string]bool, func(string) bool) {
		return map[string]bool{}, func(string) bool { return false }
	}
	scanAddItem = func(context.Context, string, []byte, bool) error { return nil }
	scanReadItem = func(context.Context, string) ([]byte, error) { return []byte("different"), nil }
	finding := scanFinding{}
	verifyScanFinding(&finding, sha256.Sum256([]byte(secret)), []byte("different"), nil)
	if finding.Verified {
		t.Fatal("mismatch verified")
	}
	var out bytes.Buffer
	if err := runScan([]string{"--dir", proj, "--remove"}, nil, &out); err == nil {
		t.Fatal("expected verification failure")
	}
	if !strings.Contains(out.String(), "讀回驗證失敗") {
		t.Fatal("missing verification failure")
	}
	got, _ := os.ReadFile(path)
	if string(got) != original {
		t.Fatal("verification failure changed file")
	}
	assertNoSecretLeak(t, out.String(), secret)
	scanReadItem = func(context.Context, string) ([]byte, error) { return []byte(secret), nil }
	out.Reset()
	if err := runScan([]string{"--dir", proj, "--remove", "--keep"}, nil, &out); err != nil {
		t.Fatal(err)
	}
	got, _ = os.ReadFile(path)
	if string(got) != original {
		t.Fatal("--keep changed file")
	}
	if !strings.Contains(out.String(), "你加了 --keep") || !strings.Contains(out.String(), "仍留有明碼的檔案") {
		t.Fatal("missing keep report")
	}
	assertNoSecretLeak(t, out.String(), secret)
}

func TestScanImportErrorDoesNotLeakValue(t *testing.T) {
	undoFixture(t)
	proj := makeTestProject(t)
	secret := "sk-Xc4Vb8Nm2Qw6Er9Ty3Ui7Op1As"
	writeTestFile(t, filepath.Join(proj, ".env"), "API_KEY="+secret+"\n", 0o600)
	oldAdd, oldLoad := scanAddItem, scanLoadTaken
	defer func() { scanAddItem, scanLoadTaken = oldAdd, oldLoad }()
	scanLoadTaken = func(context.Context, string) (map[string]bool, func(string) bool) {
		return map[string]bool{}, func(string) bool { return false }
	}
	scanAddItem = func(context.Context, string, []byte, bool) error { return errors.New(secret) }
	var out bytes.Buffer
	err := runScan([]string{"--dir", proj}, nil, &out)
	if err == nil {
		t.Fatal("expected import error")
	}
	assertNoSecretLeak(t, out.String()+err.Error(), secret)
}

// Without package.json and a supported provider, --remove keeps both values intact.
func TestScanRemoveWithoutProjectKeepsFiles(t *testing.T) {
	undoFixture(t)
	proj := makeTestProject(t)
	envPath := filepath.Join(proj, ".env")

	sec1 := "sk-P9O8I7U6Y5T4R3E2W1"
	sec2 := "ghp_M1N2B3V4C5X6Z7L8K9"
	origContent := "# top comment\r\n" +
		"  export OPENAI_API_KEY = \"" + sec1 + "\"  # inline note\r\n" +
		"\r\n" +
		"GITHUB_TOKEN=" + sec2 + "\r\n" +
		"APP_PORT=8080\r\n"
	writeTestFile(t, envPath, origContent, 0o640)

	origLoadTaken := scanLoadTaken
	scanLoadTaken = func(ctx context.Context, api string) (map[string]bool, func(string) bool) {
		return map[string]bool{}, func(string) bool { return false }
	}
	defer func() { scanLoadTaken = origLoadTaken }()

	origAdd := scanAddItem
	stored := map[string][]byte{}
	scanAddItem = func(ctx context.Context, label string, value []byte, allowAI bool) error {
		stored[label] = append([]byte(nil), value...)
		return nil
	}
	origRead := scanReadItem
	scanReadItem = func(ctx context.Context, label string) ([]byte, error) {
		return append([]byte(nil), stored[label]...), nil
	}
	defer func() { scanAddItem = origAdd; scanReadItem = origRead }()

	var out bytes.Buffer
	if err := runScan([]string{"--dir", proj, "--import", "--remove"}, nil, &out); err != nil {
		t.Fatalf("runScan --import --remove: %v", err)
	}
	assertNoSecretLeak(t, out.String(), sec1, sec2)

	// No plaintext backup is left on disk (the vault holds the value).
	if matches, _ := filepath.Glob(filepath.Join(proj, "*lionkey-backup*")); len(matches) != 0 {
		t.Fatalf("plaintext backup written: %v", matches)
	}

	gotInfo, err := os.Stat(envPath)
	if err != nil {
		t.Fatalf("stat rewritten .env: %v", err)
	}
	if gotInfo.Mode().Perm() != 0o640 {
		t.Fatalf("expected rewritten .env mode 0640, got %#o", gotInfo.Mode().Perm())
	}
	gotBytes, err := os.ReadFile(envPath)
	if err != nil {
		t.Fatalf("read rewritten .env: %v", err)
	}
	wantContent := "# top comment\r\n" +
		"  export OPENAI_API_KEY = \"" + sec1 + "\"  # inline note\r\n" +
		"\r\n" +
		"GITHUB_TOKEN=" + sec2 + "\r\n" +
		"APP_PORT=8080\r\n"
	if !bytes.Equal(gotBytes, []byte(wantContent)) {
		t.Fatalf("rewritten .env bytes mismatch:\ngot:  %q\nwant: %q", string(gotBytes), wantContent)
	}
}

func TestScanRemoveNeverModifiesNonDotenvFiles(t *testing.T) {
	undoFixture(t)
	proj := makeTestProject(t)
	home := t.TempDir()
	npmrcPath := filepath.Join(home, ".npmrc")
	secNpm := "npm_K9J8H7G6F5D4S3A2Q1"
	origNpmrc := "//registry.npmjs.org/:_authToken=" + secNpm + "\n"
	writeTestFile(t, npmrcPath, origNpmrc, 0o600)

	origHome := scanHomeDir
	scanHomeDir = func() (string, error) { return home, nil }
	defer func() { scanHomeDir = origHome }()

	origLoadTaken := scanLoadTaken
	scanLoadTaken = func(ctx context.Context, api string) (map[string]bool, func(string) bool) {
		return map[string]bool{}, func(string) bool { return false }
	}
	defer func() { scanLoadTaken = origLoadTaken }()

	origAdd := scanAddItem
	stored := map[string][]byte{}
	scanAddItem = func(ctx context.Context, label string, value []byte, allowAI bool) error {
		stored[label] = append([]byte(nil), value...)
		return nil
	}
	origRead := scanReadItem
	scanReadItem = func(ctx context.Context, label string) ([]byte, error) {
		return append([]byte(nil), stored[label]...), nil
	}
	defer func() { scanAddItem = origAdd; scanReadItem = origRead }()

	origWd, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd: %v", err)
	}
	if err := os.Chdir(proj); err != nil {
		t.Fatalf("chdir: %v", err)
	}
	defer func() { _ = os.Chdir(origWd) }()

	var out bytes.Buffer
	if err := runScan([]string{"--import", "--remove"}, nil, &out); err != nil {
		t.Fatalf("runScan --import --remove: %v", err)
	}
	gotNpmrc, err := os.ReadFile(npmrcPath)
	if err != nil {
		t.Fatalf("read .npmrc: %v", err)
	}
	if string(gotNpmrc) != origNpmrc {
		t.Fatalf("non-.env file was modified")
	}
	backups, _ := filepath.Glob(filepath.Join(home, ".npmrc.lionkey-backup-*"))
	if len(backups) != 0 {
		t.Fatalf("unexpected backup created for non-.env file: %v", backups)
	}
	if !strings.Contains(out.String(), "不是 .env 檔") {
		t.Fatalf("expected manual removal guidance, got:\n%s", out.String())
	}
	assertNoSecretLeak(t, out.String(), secNpm)
}

func TestRunAIWarningShowsCountWithoutNamesOrValues(t *testing.T) {
	proj := makeTestProject(t)
	sec := "sk-Q9W8E7R6T5Y4U3I2O1"
	writeTestFile(t, filepath.Join(proj, ".env"), "SUPER_PRIVATE_KEY="+sec+"\n", 0o600)

	origWd, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd: %v", err)
	}
	if err := os.Chdir(proj); err != nil {
		t.Fatalf("chdir: %v", err)
	}
	defer func() { _ = os.Chdir(origWd) }()

	var buf bytes.Buffer
	warnProjectPlaintextKeys(&buf)
	got := buf.String()
	want := "lionkey：這個專案有 1 個明文金鑰（例如 .env）。在終端機執行 lionkey scan --import 可以收進保險箱。"
	if !strings.Contains(got, want) {
		t.Fatalf("expected warning %q, got %q", want, got)
	}
	if strings.Contains(got, "SUPER_PRIVATE_KEY") {
		t.Fatalf("warning leaked variable name: %q", got)
	}
	assertNoSecretLeak(t, got, sec)

	// Clean project produces no warning
	emptyProj := makeTestProject(t)
	if err := os.Chdir(emptyProj); err != nil {
		t.Fatalf("chdir emptyProj: %v", err)
	}
	var buf2 bytes.Buffer
	warnProjectPlaintextKeys(&buf2)
	if buf2.Len() != 0 {
		t.Fatalf("expected no warning for clean project, got %q", buf2.String())
	}
}

func TestScanSkipsFilesOver512KiB(t *testing.T) {
	proj := makeTestProject(t)
	sec := "sk-LargeFileSecret98765"
	content := "OPENAI_API_KEY=" + sec + "\n# " + strings.Repeat("a", 600*1024) + "\n"
	writeTestFile(t, filepath.Join(proj, ".env"), content, 0o600)

	var out bytes.Buffer
	if err := runScan([]string{"--dir", proj, "--dry-run"}, nil, &out); err != nil {
		t.Fatalf("runScan: %v", err)
	}
	if !strings.Contains(out.String(), "沒有找到明碼金鑰。") {
		t.Fatalf("expected 600 KiB file to be skipped, got:\n%s", out.String())
	}
	assertNoSecretLeak(t, out.String(), sec)
}

func TestScanRemoveRefusesChangedValue(t *testing.T) {
	dir := t.TempDir()
	envPath := filepath.Join(dir, ".env")
	orig := "A=1\nAPI_TOKEN=Zq9Wm4Xc7Vb2Nl5Kj8Hg\nB=2\n"
	writeTestFile(t, envPath, orig, 0o600)
	wrong := sha256.Sum256([]byte("something-else-entirely"))
	if err := removeDotenvPlaintext(envPath, 2, "API_TOKEN", "env:api-token", wrong); err == nil {
		t.Fatal("removeDotenvPlaintext succeeded although the value changed")
	}
	if got, _ := os.ReadFile(envPath); string(got) != orig {
		t.Fatal("file was modified although the value changed")
	}
	right := sha256.Sum256([]byte("Zq9Wm4Xc7Vb2Nl5Kj8Hg"))
	if err := removeDotenvPlaintext(envPath, 2, "API_TOKEN", "env:api-token", right); err != nil {
		t.Fatalf("removeDotenvPlaintext: %v", err)
	}
	if got, _ := os.ReadFile(envPath); string(got) != "A=1\nAPI_TOKEN=lionkey:env:api-token\nB=2\n" {
		t.Fatalf("unexpected rewrite: %q", got)
	}

}
