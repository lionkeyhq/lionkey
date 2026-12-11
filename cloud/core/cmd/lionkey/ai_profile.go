package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// SECURITY: AI profiles store only tool commands and key LABELS — never secret
// key values. Profiles also cannot change key tiers or approval requirements;
// tiers are phone-signed and verified separately during proxy setup.

const (
	aiProfilesVersion     = 1
	aiProfilesFilename    = "ai-profiles.json"
	aiProfileMaxCount     = 50
	aiProfileMaxNameRunes = 32
	aiProfileMaxCmdArgs   = 16
	aiPickerMaxAttempts   = 3
)

var aiKnownTools = []string{"claude", "codex", "gemini", "aider", "opencode"}

var aiProfileStateDir = stateDir

var aiLookPath = exec.LookPath

var aiIsTerminal = func() bool {
	inInfo, err := os.Stdin.Stat()
	if err != nil || inInfo.Mode()&os.ModeCharDevice == 0 {
		return false
	}
	errInfo, err := os.Stderr.Stat()
	if err != nil || errInfo.Mode()&os.ModeCharDevice == 0 {
		return false
	}
	return true
}

type aiProfileStore struct {
	Version  int         `json:"version"`
	Profiles []aiProfile `json:"profiles"`
}

type aiProfile struct {
	Name    string            `json:"name"`
	Command []string          `json:"command"`
	Chat    string            `json:"chat,omitempty"`
	Keys    map[string]string `json:"keys,omitempty"`
}

func resolveAIProfileArgs(args []string, in io.Reader, errOut io.Writer) ([]string, bool, error) {
	if errOut == nil {
		errOut = io.Discard
	}

	if len(args) == 0 {
		return runAIProfilePicker(in, errOut)
	}

	if args[0] == "profile" {
		return nil, true, runAIProfileSubcommand(args[1:], errOut)
	}

	if hasAIProfileFlag(args) {
		expanded, err := resolveAIProfileFlag(args)
		if err != nil {
			return nil, false, err
		}
		return expanded, false, nil
	}

	return args, false, nil
}

func hasAIProfileFlag(args []string) bool {
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			break
		}
		if arg == "--profile" || strings.HasPrefix(arg, "--profile=") {
			return true
		}
		if arg == "--api" || arg == "--key" || arg == "--chat" {
			i++
		}
	}
	return false
}

func resolveAIProfileFlag(args []string) ([]string, error) {
	var profileName string
	var api string
	seenProfile := false

	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch {
		case arg == "--":
			return nil, usageError(errors.New("用法錯誤：--profile 不能和 -- 同時使用"))
		case arg == "--profile":
			if seenProfile {
				return nil, usageError(errors.New("用法錯誤：--profile 只能指定一次"))
			}
			if i+1 >= len(args) || args[i+1] == "" {
				return nil, usageError(errors.New("用法錯誤：--profile 需要指定設定組名稱"))
			}
			profileName = args[i+1]
			seenProfile = true
			i++
		case strings.HasPrefix(arg, "--profile="):
			if seenProfile {
				return nil, usageError(errors.New("用法錯誤：--profile 只能指定一次"))
			}
			profileName = strings.TrimPrefix(arg, "--profile=")
			if profileName == "" {
				return nil, usageError(errors.New("用法錯誤：--profile 需要指定設定組名稱"))
			}
			seenProfile = true
		case arg == "--api":
			if i+1 >= len(args) || args[i+1] == "" {
				return nil, usageError(errors.New("用法錯誤：--api 需要指定網址"))
			}
			api = args[i+1]
			i++
		case strings.HasPrefix(arg, "--api="):
			api = strings.TrimPrefix(arg, "--api=")
			if api == "" {
				return nil, usageError(errors.New("用法錯誤：--api 需要指定網址"))
			}
		default:
			return nil, usageError(fmt.Errorf("用法錯誤：不支援的選項 %q", arg))
		}
	}

	if err := validateAIProfileName(profileName); err != nil {
		return nil, err
	}

	path, err := aiProfilesPath()
	if err != nil {
		return nil, err
	}
	store, err := loadAIProfiles(path)
	if err != nil {
		return nil, err
	}
	for _, p := range store.Profiles {
		if p.Name == profileName {
			return expandAIProfileArgs(api, p), nil
		}
	}
	return nil, fmt.Errorf("找不到叫「%s」的設定組", profileName)
}

func expandAIProfileArgs(api string, p aiProfile) []string {
	var expanded []string
	if api != "" {
		expanded = append(expanded, "--api", api)
	}
	if p.Chat != "" {
		expanded = append(expanded, "--chat", p.Chat)
	}
	if len(p.Keys) > 0 {
		providers := make([]string, 0, len(p.Keys))
		for provider := range p.Keys {
			providers = append(providers, provider)
		}
		sort.Strings(providers)
		for _, provider := range providers {
			expanded = append(expanded, "--key", provider+"="+p.Keys[provider])
		}
	}
	expanded = append(expanded, "--")
	expanded = append(expanded, p.Command...)
	return expanded
}

func runAIProfileSubcommand(args []string, errOut io.Writer) error {
	if len(args) == 0 {
		return usageError(errors.New("用法錯誤：請指定 profile 子指令（list、add、rm）"))
	}
	switch args[0] {
	case "list":
		return runAIProfileList(args[1:], errOut)
	case "add":
		return runAIProfileAdd(args[1:], errOut)
	case "rm":
		return runAIProfileRm(args[1:], errOut)
	default:
		return usageError(fmt.Errorf("用法錯誤：不支援的 profile 子指令 %q", args[0]))
	}
}

func runAIProfileList(args []string, errOut io.Writer) error {
	if len(args) != 0 {
		return usageError(errors.New("用法錯誤：lionkey ai profile list 不接受額外參數"))
	}
	path, err := aiProfilesPath()
	if err != nil {
		return err
	}
	store, err := loadAIProfiles(path)
	if err != nil {
		return err
	}
	for _, p := range store.Profiles {
		chatText := "無"
		if p.Chat != "" {
			chatText = p.Chat
		}
		keysText := "無"
		if len(p.Keys) > 0 {
			providers := make([]string, 0, len(p.Keys))
			for provider := range p.Keys {
				providers = append(providers, provider)
			}
			sort.Strings(providers)
			pairs := make([]string, 0, len(providers))
			for _, provider := range providers {
				pairs = append(pairs, provider+"="+p.Keys[provider])
			}
			keysText = strings.Join(pairs, ", ")
		}
		_, _ = fmt.Fprintf(errOut, "%s：%s｜對話金鑰 %s｜服務金鑰 %s\n",
			p.Name,
			strings.Join(p.Command, " "),
			chatText,
			keysText,
		)
	}
	return nil
}

func runAIProfileAdd(args []string, errOut io.Writer) error {
	if len(args) == 0 || strings.HasPrefix(args[0], "-") {
		return usageError(errors.New("用法錯誤：lionkey ai profile add <名稱> [--chat 服務=金鑰] [--key 服務=金鑰] -- <指令>"))
	}
	name := args[0]
	if err := validateAIProfileName(name); err != nil {
		return err
	}

	rest := args[1:]
	separator := -1
	for i, arg := range rest {
		if arg == "--" {
			separator = i
			break
		}
	}
	if separator < 0 || separator == len(rest)-1 {
		return usageError(errors.New("用法錯誤：請在 -- 後面指定要執行的指令"))
	}
	command := append([]string(nil), rest[separator+1:]...)

	var chat string
	hasChat := false
	keys := make(map[string]string)
	seenProviders := make(map[string]bool)

	for i := 0; i < separator; i++ {
		arg := rest[i]
		switch {
		case arg == "--chat":
			if i+1 >= separator {
				return usageError(errors.New("用法錯誤：--chat 需要指定 PROVIDER=LABEL"))
			}
			if hasChat {
				return usageError(errors.New("用法錯誤：--chat 只能指定一次"))
			}
			spec := rest[i+1]
			if err := validateAIProfileChatSpec(spec, seenProviders); err != nil {
				return err
			}
			chat = spec
			hasChat = true
			i++
		case strings.HasPrefix(arg, "--chat="):
			if hasChat {
				return usageError(errors.New("用法錯誤：--chat 只能指定一次"))
			}
			spec := strings.TrimPrefix(arg, "--chat=")
			if err := validateAIProfileChatSpec(spec, seenProviders); err != nil {
				return err
			}
			chat = spec
			hasChat = true
		case arg == "--key":
			if i+1 >= separator {
				return usageError(errors.New("用法錯誤：--key 需要指定 PROVIDER=LABEL"))
			}
			b, err := parseProxyKeySpec(rest[i+1], seenProviders)
			if err != nil {
				return err
			}
			keys[b.Provider] = b.Label
			i++
		case strings.HasPrefix(arg, "--key="):
			b, err := parseProxyKeySpec(strings.TrimPrefix(arg, "--key="), seenProviders)
			if err != nil {
				return err
			}
			keys[b.Provider] = b.Label
		default:
			return usageError(fmt.Errorf("用法錯誤：不支援的選項 %q", arg))
		}
	}

	if len(keys) == 0 {
		keys = nil
	}
	profile := aiProfile{
		Name:    name,
		Command: command,
		Chat:    chat,
		Keys:    keys,
	}
	if err := validateAIProfile(profile); err != nil {
		return err
	}

	path, err := aiProfilesPath()
	if err != nil {
		return err
	}
	store, err := loadAIProfiles(path)
	if err != nil {
		return err
	}
	for _, existing := range store.Profiles {
		if existing.Name == name {
			return fmt.Errorf("已經有叫「%s」的設定組", name)
		}
	}
	if len(store.Profiles) >= aiProfileMaxCount {
		return fmt.Errorf("AI 設定組最多只能存 %d 組", aiProfileMaxCount)
	}
	store.Version = aiProfilesVersion
	store.Profiles = append(store.Profiles, profile)
	if err := saveAIProfiles(path, store); err != nil {
		return err
	}
	_, _ = fmt.Fprintf(errOut, "已新增 AI 設定組「%s」\n", name)
	return nil
}

func runAIProfileRm(args []string, errOut io.Writer) error {
	if len(args) != 1 || args[0] == "" {
		return usageError(errors.New("用法錯誤：lionkey ai profile rm <名稱>"))
	}
	name := args[0]
	path, err := aiProfilesPath()
	if err != nil {
		return err
	}
	store, err := loadAIProfiles(path)
	if err != nil {
		return err
	}
	idx := -1
	for i, p := range store.Profiles {
		if p.Name == name {
			idx = i
			break
		}
	}
	if idx < 0 {
		return fmt.Errorf("找不到叫「%s」的設定組", name)
	}
	store.Profiles = append(store.Profiles[:idx], store.Profiles[idx+1:]...)
	if err := saveAIProfiles(path, store); err != nil {
		return err
	}
	_, _ = fmt.Fprintf(errOut, "已刪除 AI 設定組「%s」\n", name)
	return nil
}

type aiPickerChoice struct {
	label string
	args  []string
}

func runAIProfilePicker(in io.Reader, errOut io.Writer) ([]string, bool, error) {
	if !aiIsTerminal() {
		return nil, false, usageError(errors.New("用法錯誤：請在 -- 後面指定要執行的指令"))
	}

	path, err := aiProfilesPath()
	if err != nil {
		return nil, false, err
	}
	store, err := loadAIProfiles(path)
	if err != nil {
		return nil, false, err
	}

	usedTools := make(map[string]bool, len(store.Profiles)*2)
	choices := make([]aiPickerChoice, 0, len(store.Profiles)+len(aiKnownTools))
	for _, p := range store.Profiles {
		usedTools[p.Command[0]] = true
		usedTools[filepath.Base(p.Command[0])] = true
		choices = append(choices, aiPickerChoice{
			label: fmt.Sprintf("%s — %s", p.Name, strings.Join(p.Command, " ")),
			args:  expandAIProfileArgs("", p),
		})
	}

	for _, tool := range aiKnownTools {
		if usedTools[tool] {
			continue
		}
		if _, err := aiLookPath(tool); err == nil {
			choices = append(choices, aiPickerChoice{
				label: fmt.Sprintf("直接啟動 %s（不加金鑰）", tool),
				args:  []string{"--", tool},
			})
		}
	}

	if len(choices) == 0 {
		_, _ = fmt.Fprintln(errOut, "還沒有 AI 設定組。用法：lionkey ai profile add <名稱> [--chat 服務=金鑰] [--key 服務=金鑰] -- <指令>")
		return nil, false, usageError(errors.New("還沒有 AI 設定組"))
	}

	_, _ = fmt.Fprintln(errOut, "選一個 AI 設定組（輸入編號，Enter 取消）：")
	for i, c := range choices {
		_, _ = fmt.Fprintf(errOut, "  %d) %s\n", i+1, c.label)
	}

	if in == nil {
		_, _ = fmt.Fprintln(errOut, "已取消")
		return nil, true, nil
	}

	reader := bufio.NewReader(in)
	for attempt := 0; attempt < aiPickerMaxAttempts; attempt++ {
		line, readErr := reader.ReadString('\n')
		if readErr != nil && !errors.Is(readErr, io.EOF) {
			return nil, false, readErr
		}
		if errors.Is(readErr, io.EOF) && line == "" {
			_, _ = fmt.Fprintln(errOut, "已取消")
			return nil, true, nil
		}
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			_, _ = fmt.Fprintln(errOut, "已取消")
			return nil, true, nil
		}
		n, convErr := strconv.Atoi(trimmed)
		if convErr == nil && n >= 1 && n <= len(choices) {
			return choices[n-1].args, false, nil
		}
		_, _ = fmt.Fprintln(errOut, "請輸入清單裡的編號")
	}

	return nil, false, usageError(errors.New("輸入無效編號次數過多"))
}

func aiProfilesPath() (string, error) {
	dir, err := aiProfileStateDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, aiProfilesFilename), nil
}

func loadAIProfiles(path string) (aiProfileStore, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return aiProfileStore{
				Version:  aiProfilesVersion,
				Profiles: []aiProfile{},
			}, nil
		}
		return aiProfileStore{}, err
	}

	corruptErr := fmt.Errorf("AI 設定組檔案損壞：%s", path)
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()

	var store aiProfileStore
	if err := dec.Decode(&store); err != nil {
		return aiProfileStore{}, corruptErr
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return aiProfileStore{}, corruptErr
	}
	if store.Profiles == nil {
		return aiProfileStore{}, corruptErr
	}
	if err := validateAIProfileStore(store); err != nil {
		return aiProfileStore{}, corruptErr
	}
	return store, nil
}

func saveAIProfiles(path string, store aiProfileStore) error {
	if store.Version == 0 {
		store.Version = aiProfilesVersion
	}
	if store.Profiles == nil {
		store.Profiles = []aiProfile{}
	}
	if err := validateAIProfileStore(store); err != nil {
		return err
	}

	data, err := json.MarshalIndent(store, "", "  ")
	if err != nil {
		return fmt.Errorf("無法編碼 AI 設定組：%w", err)
	}
	data = append(data, '\n')

	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("無法建立設定目錄：%w", err)
	}
	tmp, err := os.CreateTemp(dir, ".ai-profiles-*.tmp")
	if err != nil {
		return fmt.Errorf("無法建立暫存設定檔：%w", err)
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("無法設定設定檔權限：%w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("無法寫入設定檔：%w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("無法同步設定檔：%w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("無法關閉設定檔：%w", err)
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return fmt.Errorf("無法更新設定檔：%w", err)
	}
	cleanup = false
	return nil
}

func validateAIProfileStore(store aiProfileStore) error {
	if store.Version != aiProfilesVersion {
		return fmt.Errorf("unsupported profiles version %d", store.Version)
	}
	if len(store.Profiles) > aiProfileMaxCount {
		return fmt.Errorf("too many profiles: %d", len(store.Profiles))
	}
	seenNames := make(map[string]bool, len(store.Profiles))
	for _, p := range store.Profiles {
		if err := validateAIProfile(p); err != nil {
			return err
		}
		if seenNames[p.Name] {
			return fmt.Errorf("duplicate profile name %q", p.Name)
		}
		seenNames[p.Name] = true
	}
	return nil
}

func validateAIProfile(p aiProfile) error {
	if err := validateAIProfileName(p.Name); err != nil {
		return err
	}
	if len(p.Command) == 0 || strings.TrimSpace(p.Command[0]) == "" {
		return usageError(errors.New("用法錯誤：指令不能為空"))
	}
	if len(p.Command) > aiProfileMaxCmdArgs {
		return usageError(fmt.Errorf("用法錯誤：指令參數最多 %d 個", aiProfileMaxCmdArgs))
	}

	seenProviders := make(map[string]bool)
	if p.Chat != "" {
		if err := validateAIProfileChatSpec(p.Chat, seenProviders); err != nil {
			return err
		}
	}

	if len(p.Keys) > 0 {
		providers := make([]string, 0, len(p.Keys))
		for provider := range p.Keys {
			providers = append(providers, provider)
		}
		sort.Strings(providers)
		for _, provider := range providers {
			label := p.Keys[provider]
			if provider == "" || label == "" || strings.Contains(provider, "=") {
				return usageError(fmt.Errorf("用法錯誤：服務金鑰格式不正確 %q=%q", provider, label))
			}
			b, err := parseProxyKeySpec(provider+"="+label, seenProviders)
			if err != nil {
				return err
			}
			if b.Provider != provider || b.Label != label {
				return usageError(fmt.Errorf("用法錯誤：服務金鑰格式不正確 %q=%q", provider, label))
			}
		}
	}
	return nil
}

func validateAIProfileName(name string) error {
	if !utf8.ValidString(name) {
		return usageError(fmt.Errorf("用法錯誤：設定組名稱 %q 格式不正確", name))
	}
	n := utf8.RuneCountInString(name)
	if n < 1 || n > aiProfileMaxNameRunes {
		return usageError(fmt.Errorf("用法錯誤：設定組名稱長度須為 1 到 %d 字元", aiProfileMaxNameRunes))
	}
	for _, r := range name {
		if !unicode.IsLetter(r) && !unicode.IsDigit(r) && r != '-' && r != '_' {
			return usageError(fmt.Errorf("用法錯誤：設定組名稱 %q 包含不允許的字元", name))
		}
	}
	return nil
}

func validateAIProfileChatSpec(spec string, seenProviders map[string]bool) error {
	b, err := parseProxyKeySpec(spec, seenProviders)
	if err != nil {
		return err
	}
	if b.Provider != "openai" && b.Provider != "anthropic" {
		return usageError(fmt.Errorf("用法錯誤：--chat 只支援 openai 或 anthropic，不支援 %q", b.Provider))
	}
	return nil
}
