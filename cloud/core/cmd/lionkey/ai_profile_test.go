package main

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func setupAIProfileTestDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("LIONKEY_HOME", dir)
	origStateDir := aiProfileStateDir
	aiProfileStateDir = func() (string, error) { return dir, nil }
	t.Cleanup(func() {
		aiProfileStateDir = origStateDir
	})
	return dir
}

func setAIProfileTestTerminal(t *testing.T, isTTY bool) {
	t.Helper()
	orig := aiIsTerminal
	aiIsTerminal = func() bool { return isTTY }
	t.Cleanup(func() {
		aiIsTerminal = orig
	})
}

func setAIProfileTestLookPath(t *testing.T, fn func(string) (string, error)) {
	t.Helper()
	orig := aiLookPath
	aiLookPath = fn
	t.Cleanup(func() {
		aiLookPath = orig
	})
}

func TestAIProfileRoundTripAddListRm(t *testing.T) {
	setupAIProfileTestDir(t)

	var out bytes.Buffer
	_, handled, err := resolveAIProfileArgs([]string{
		"profile", "add", "工作_1",
		"--chat", "anthropic=main",
		"--key", "openai=oa-aux",
		"--key", "cloudflare=cf-prod",
		"--", "claude", "--model", "opus",
	}, nil, &out)
	if err != nil || !handled {
		t.Fatalf("add work profile: handled=%v err=%v", handled, err)
	}

	_, handled, err = resolveAIProfileArgs([]string{
		"profile", "add", "plain",
		"--", "codex",
	}, nil, &out)
	if err != nil || !handled {
		t.Fatalf("add plain profile: handled=%v err=%v", handled, err)
	}

	var listOut bytes.Buffer
	_, handled, err = resolveAIProfileArgs([]string{"profile", "list"}, nil, &listOut)
	if err != nil || !handled {
		t.Fatalf("list profiles: handled=%v err=%v", handled, err)
	}
	wantLines := []string{
		"工作_1：claude --model opus｜對話金鑰 anthropic=main｜服務金鑰 cloudflare=cf-prod, openai=oa-aux",
		"plain：codex｜對話金鑰 無｜服務金鑰 無",
	}
	gotLines := strings.Split(strings.TrimSuffix(listOut.String(), "\n"), "\n")
	if !reflect.DeepEqual(gotLines, wantLines) {
		t.Fatalf("list output mismatch:\ngot:  %q\nwant: %q", gotLines, wantLines)
	}

	_, handled, err = resolveAIProfileArgs([]string{"profile", "rm", "工作_1"}, nil, &out)
	if err != nil || !handled {
		t.Fatalf("rm profile: handled=%v err=%v", handled, err)
	}

	listOut.Reset()
	_, handled, err = resolveAIProfileArgs([]string{"profile", "list"}, nil, &listOut)
	if err != nil || !handled {
		t.Fatalf("list after rm: handled=%v err=%v", handled, err)
	}
	if strings.Contains(listOut.String(), "工作_1") {
		t.Fatalf("removed profile still listed: %q", listOut.String())
	}
	if !strings.Contains(listOut.String(), "plain：codex｜對話金鑰 無｜服務金鑰 無") {
		t.Fatalf("remaining profile missing: %q", listOut.String())
	}
}

func TestAIProfileFileMode0600(t *testing.T) {
	dir := setupAIProfileTestDir(t)

	var out bytes.Buffer
	_, handled, err := resolveAIProfileArgs([]string{
		"profile", "add", "work", "--chat", "anthropic=main", "--", "claude",
	}, nil, &out)
	if err != nil || !handled {
		t.Fatalf("add profile: handled=%v err=%v", handled, err)
	}

	path := filepath.Join(dir, aiProfilesFilename)
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat %s: %v", path, err)
	}
	if got := info.Mode().Perm(); got != 0o600 {
		t.Fatalf("file mode = %04o, want 0600", got)
	}
}

func TestAIProfileDuplicateNameRejected(t *testing.T) {
	setupAIProfileTestDir(t)

	var out bytes.Buffer
	_, _, err := resolveAIProfileArgs([]string{"profile", "add", "work", "--", "claude"}, nil, &out)
	if err != nil {
		t.Fatalf("first add failed: %v", err)
	}

	_, handled, err := resolveAIProfileArgs([]string{"profile", "add", "work", "--", "codex"}, nil, &out)
	if !handled || err == nil {
		t.Fatalf("expected duplicate error, got handled=%v err=%v", handled, err)
	}
	if !strings.Contains(err.Error(), "已經有叫「work」的設定組") {
		t.Fatalf("unexpected duplicate error: %v", err)
	}
}

func TestAIProfileInvalidNameRejected(t *testing.T) {
	setupAIProfileTestDir(t)

	cases := []struct {
		desc string
		name string
	}{
		{desc: "space", name: "bad name"},
		{desc: "slash", name: "bad/name"},
		{desc: "33 chars", name: strings.Repeat("a", 33)},
	}
	for _, tc := range cases {
		t.Run(tc.desc, func(t *testing.T) {
			var out bytes.Buffer
			_, handled, err := resolveAIProfileArgs([]string{"profile", "add", tc.name, "--", "claude"}, nil, &out)
			if !handled || err == nil {
				t.Fatalf("expected error for %s (%q), got handled=%v err=%v", tc.desc, tc.name, handled, err)
			}
			if classifyError(err) != exitUsage {
				t.Fatalf("expected usage error for %s, got code=%d err=%v", tc.desc, classifyError(err), err)
			}
		})
	}
}

func TestAIProfileChatProviderCloudflareRejected(t *testing.T) {
	setupAIProfileTestDir(t)

	var out bytes.Buffer
	_, handled, err := resolveAIProfileArgs([]string{
		"profile", "add", "badchat", "--chat", "cloudflare=cf-prod", "--", "claude",
	}, nil, &out)
	if !handled || err == nil {
		t.Fatalf("expected error for cloudflare chat provider, got handled=%v err=%v", handled, err)
	}
	if classifyError(err) != exitUsage {
		t.Fatalf("expected usage error, got code=%d err=%v", classifyError(err), err)
	}
}

func TestAIProfileKeyProviderRepeatsChatRejected(t *testing.T) {
	setupAIProfileTestDir(t)

	cases := [][]string{
		{"profile", "add", "dup1", "--chat", "anthropic=main", "--key", "anthropic=other", "--", "claude"},
		{"profile", "add", "dup2", "--key", "anthropic=other", "--chat", "anthropic=main", "--", "claude"},
	}
	for _, args := range cases {
		var out bytes.Buffer
		_, handled, err := resolveAIProfileArgs(args, nil, &out)
		if !handled || err == nil {
			t.Fatalf("expected duplicate provider error for %v, got handled=%v err=%v", args, handled, err)
		}
		if classifyError(err) != exitUsage {
			t.Fatalf("expected usage error for %v, got code=%d err=%v", args, classifyError(err), err)
		}
	}
}

func TestAIProfileUnknownJSONFieldCorruptAndUnchanged(t *testing.T) {
	dir := setupAIProfileTestDir(t)
	path := filepath.Join(dir, aiProfilesFilename)

	raw := []byte("{\"version\":1,\"profiles\":[{\"name\":\"work\",\"command\":[\"claude\"],\"unexpected\":true}]}\n")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatalf("write corrupt file: %v", err)
	}

	var out bytes.Buffer
	_, _, err := resolveAIProfileArgs([]string{"profile", "list"}, nil, &out)
	if err == nil {
		t.Fatalf("expected corrupt file error, got nil")
	}
	wantMsg := "AI 設定組檔案損壞：" + path
	if !strings.Contains(err.Error(), wantMsg) {
		t.Fatalf("error = %q, want substring %q", err.Error(), wantMsg)
	}

	after, readErr := os.ReadFile(path)
	if readErr != nil {
		t.Fatalf("read back file: %v", readErr)
	}
	if !bytes.Equal(after, raw) {
		t.Fatalf("corrupt file was modified:\ngot:  %s\nwant: %s", after, raw)
	}
}

func TestAIProfileFlagExpandsArgsAndRejectsDoubleDash(t *testing.T) {
	setupAIProfileTestDir(t)

	var out bytes.Buffer
	_, _, err := resolveAIProfileArgs([]string{
		"profile", "add", "work",
		"--chat", "anthropic=main",
		"--key", "openai=oa-aux",
		"--key", "cloudflare=cf-prod",
		"--", "claude", "--model", "opus",
	}, nil, &out)
	if err != nil {
		t.Fatalf("add profile: %v", err)
	}

	expanded, handled, err := resolveAIProfileArgs([]string{"--profile", "work"}, nil, &out)
	if err != nil || handled {
		t.Fatalf("expand --profile: handled=%v err=%v", handled, err)
	}
	want := []string{
		"--chat", "anthropic=main",
		"--key", "cloudflare=cf-prod",
		"--key", "openai=oa-aux",
		"--", "claude", "--model", "opus",
	}
	if !reflect.DeepEqual(expanded, want) {
		t.Fatalf("expanded args = %q, want %q", expanded, want)
	}

	if _, _, _, err := parseRunAIArgs(expanded); err != nil {
		t.Fatalf("parseRunAIArgs rejected expanded args: %v", err)
	}

	expandedWithAPI, handled, err := resolveAIProfileArgs([]string{"--profile", "work", "--api", "https://api.example.com"}, nil, &out)
	if err != nil || handled {
		t.Fatalf("expand --profile with --api: handled=%v err=%v", handled, err)
	}
	wantWithAPI := append([]string{"--api", "https://api.example.com"}, want...)
	if !reflect.DeepEqual(expandedWithAPI, wantWithAPI) {
		t.Fatalf("expanded args with api = %q, want %q", expandedWithAPI, wantWithAPI)
	}

	_, handled, err = resolveAIProfileArgs([]string{"--profile", "work", "--", "claude"}, nil, &out)
	if handled || err == nil {
		t.Fatalf("expected error for --profile with --, got handled=%v err=%v", handled, err)
	}
	if classifyError(err) != exitUsage {
		t.Fatalf("expected usage error for --profile with --, got code=%d err=%v", classifyError(err), err)
	}
}

func TestAIProfilePickerFlows(t *testing.T) {
	setupAIProfileTestDir(t)
	setAIProfileTestTerminal(t, true)
	setAIProfileTestLookPath(t, func(string) (string, error) {
		return "", exec.ErrNotFound
	})

	var out bytes.Buffer
	_, _, err := resolveAIProfileArgs([]string{"profile", "add", "first", "--", "claude"}, nil, &out)
	if err != nil {
		t.Fatalf("add first: %v", err)
	}
	_, _, err = resolveAIProfileArgs([]string{
		"profile", "add", "second",
		"--chat", "openai=oa-main",
		"--", "codex", "--full",
	}, nil, &out)
	if err != nil {
		t.Fatalf("add second: %v", err)
	}

	t.Run("chooses profile 2", func(t *testing.T) {
		var errBuf bytes.Buffer
		got, handled, err := resolveAIProfileArgs(nil, strings.NewReader("2\n"), &errBuf)
		if err != nil || handled {
			t.Fatalf("picker choose 2: handled=%v err=%v", handled, err)
		}
		want := []string{"--chat", "openai=oa-main", "--", "codex", "--full"}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("picker args = %q, want %q", got, want)
		}
		if !strings.Contains(errBuf.String(), "選一個 AI 設定組（輸入編號，Enter 取消）：") ||
			!strings.Contains(errBuf.String(), "  1) first — claude") ||
			!strings.Contains(errBuf.String(), "  2) second — codex --full") {
			t.Fatalf("unexpected picker output:\n%s", errBuf.String())
		}
	})

	t.Run("empty line cancels", func(t *testing.T) {
		var errBuf bytes.Buffer
		got, handled, err := resolveAIProfileArgs(nil, strings.NewReader("\n"), &errBuf)
		if err != nil || !handled || got != nil {
			t.Fatalf("picker cancel: got=%v handled=%v err=%v", got, handled, err)
		}
		if !strings.Contains(errBuf.String(), "已取消") {
			t.Fatalf("expected 已取消 in output, got:\n%s", errBuf.String())
		}
	})

	t.Run("three invalid tries return error", func(t *testing.T) {
		var errBuf bytes.Buffer
		got, handled, err := resolveAIProfileArgs(nil, strings.NewReader("9\n9\n9\n"), &errBuf)
		if err == nil || handled || got != nil {
			t.Fatalf("expected error after 3 tries, got=%v handled=%v err=%v", got, handled, err)
		}
		if count := strings.Count(errBuf.String(), "請輸入清單裡的編號"); count != 3 {
			t.Fatalf("expected 3 retry prompts, got %d in:\n%s", count, errBuf.String())
		}
	})
}

func TestAIProfilePickerToolDetectionAndEmptyList(t *testing.T) {
	setupAIProfileTestDir(t)
	setAIProfileTestTerminal(t, true)

	t.Run("empty list prints hint and returns usage error", func(t *testing.T) {
		setAIProfileTestLookPath(t, func(string) (string, error) {
			return "", exec.ErrNotFound
		})
		var errBuf bytes.Buffer
		_, handled, err := resolveAIProfileArgs(nil, strings.NewReader(""), &errBuf)
		if handled || err == nil {
			t.Fatalf("expected error on empty list, got handled=%v err=%v", handled, err)
		}
		if classifyError(err) != exitUsage {
			t.Fatalf("expected usage error, got code=%d err=%v", classifyError(err), err)
		}
		wantHint := "還沒有 AI 設定組。用法：lionkey ai profile add <名稱> [--chat 服務=金鑰] [--key 服務=金鑰] -- <指令>"
		if !strings.Contains(errBuf.String(), wantHint) {
			t.Fatalf("output missing hint %q:\n%s", wantHint, errBuf.String())
		}
	})

	t.Run("lists only found unused tools and expands selection", func(t *testing.T) {
		var out bytes.Buffer
		_, _, err := resolveAIProfileArgs([]string{"profile", "add", "my-claude", "--", "claude"}, nil, &out)
		if err != nil {
			t.Fatalf("add profile: %v", err)
		}

		setAIProfileTestLookPath(t, func(file string) (string, error) {
			if file == "claude" || file == "gemini" {
				return "/usr/local/bin/" + file, nil
			}
			return "", exec.ErrNotFound
		})

		var errBuf bytes.Buffer
		got, handled, err := resolveAIProfileArgs(nil, strings.NewReader("2\n"), &errBuf)
		if err != nil || handled {
			t.Fatalf("picker select detected tool: handled=%v err=%v", handled, err)
		}
		want := []string{"--", "gemini"}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("expanded tool args = %q, want %q", got, want)
		}
		printed := errBuf.String()
		if !strings.Contains(printed, "  2) 直接啟動 gemini（不加金鑰）") {
			t.Fatalf("expected gemini entry in output:\n%s", printed)
		}
		if strings.Contains(printed, "直接啟動 claude") || strings.Contains(printed, "codex") || strings.Contains(printed, "aider") || strings.Contains(printed, "opencode") {
			t.Fatalf("unexpected tools listed in output:\n%s", printed)
		}
	})
}

func TestAIProfilePickerNotTerminalReturnsUsageError(t *testing.T) {
	setupAIProfileTestDir(t)
	setAIProfileTestTerminal(t, false)

	var errBuf bytes.Buffer
	_, handled, err := resolveAIProfileArgs(nil, strings.NewReader(""), &errBuf)
	if handled || err == nil {
		t.Fatalf("expected usage error when not a terminal, got handled=%v err=%v", handled, err)
	}
	if classifyError(err) != exitUsage {
		t.Fatalf("expected exitUsage (%d), got %d (%v)", exitUsage, classifyError(err), err)
	}
}

func TestAIProfileFileJSONKeysExactLabelsOnly(t *testing.T) {
	dir := setupAIProfileTestDir(t)

	var out bytes.Buffer
	_, handled, err := resolveAIProfileArgs([]string{
		"profile", "add", "work",
		"--chat", "anthropic=main",
		"--key", "cloudflare=cf-prod",
		"--", "claude",
	}, nil, &out)
	if err != nil || !handled {
		t.Fatalf("add profile: handled=%v err=%v", handled, err)
	}

	raw, err := os.ReadFile(filepath.Join(dir, aiProfilesFilename))
	if err != nil {
		t.Fatalf("read profiles file: %v", err)
	}

	var top map[string]any
	if err := json.Unmarshal(raw, &top); err != nil {
		t.Fatalf("unmarshal profiles file: %v", err)
	}
	wantTopKeys := map[string]bool{"version": true, "profiles": true}
	if !equalJSONKeySet(top, wantTopKeys) {
		t.Fatalf("top-level JSON keys = %v, want %v", top, wantTopKeys)
	}

	profiles, ok := top["profiles"].([]any)
	if !ok || len(profiles) != 1 {
		t.Fatalf("unexpected profiles array: %#v", top["profiles"])
	}
	entry, ok := profiles[0].(map[string]any)
	if !ok {
		t.Fatalf("unexpected profile object: %#v", profiles[0])
	}
	wantProfileKeys := map[string]bool{"name": true, "command": true, "chat": true, "keys": true}
	if !equalJSONKeySet(entry, wantProfileKeys) {
		t.Fatalf("profile JSON keys = %v, want %v", entry, wantProfileKeys)
	}
	if entry["chat"] != "anthropic=main" {
		t.Fatalf("chat = %#v, want anthropic=main", entry["chat"])
	}
	keysObj, ok := entry["keys"].(map[string]any)
	if !ok || len(keysObj) != 1 || keysObj["cloudflare"] != "cf-prod" {
		t.Fatalf("keys = %#v, want {cloudflare: cf-prod}", entry["keys"])
	}
}

func equalJSONKeySet(m map[string]any, want map[string]bool) bool {
	if len(m) != len(want) {
		return false
	}
	for k := range m {
		if !want[k] {
			return false
		}
	}
	return true
}
