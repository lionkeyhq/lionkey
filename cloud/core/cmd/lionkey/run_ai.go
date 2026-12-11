package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"
)

var aiSessionMaxLifetime = 12 * time.Hour

var aiDeniedEnvSubstrings = []string{
	"TOKEN",
	"SECRET",
	"PASSWORD",
	"PASSWD",
	"CREDENTIAL",
	"API_KEY",
	"APIKEY",
	"ACCESS_KEY",
	"PRIVATE_KEY",
	"AUTH",
	"SESSION",
	"COOKIE",
}

var aiDeniedEnvPrefixes = []string{
	"AWS_",
	"GH_",
	"GITHUB_",
	"GITLAB_",
	"NPM_",
	"CLOUDFLARE_",
	"CF_",
	"OPENAI_",
	"ANTHROPIC_",
	"SUPABASE_",
	"VERCEL_",
	"STRIPE_",
	"HF_",
	"DYLD_",
	"LD_",
}

var aiDeniedExactEnvVars = map[string]bool{
	"NODE_OPTIONS":        true,
	"NODE_EXTRA_CA_CERTS": true,
	"SSL_CERT_FILE":       true,
	"SSL_CERT_DIR":        true,
	"REQUESTS_CA_BUNDLE":  true,
	"CURL_CA_BUNDLE":      true,
	"HTTP_PROXY":          true,
	"HTTPS_PROXY":         true,
	"ALL_PROXY":           true,
	"http_proxy":          true,
	"https_proxy":         true,
	"all_proxy":           true,
}

type lionkeyProjectConfig struct {
	Keys map[string]string `json:"keys"`
}

type aiSyncWriter struct {
	mu sync.Mutex
	w  io.Writer
}

func (s *aiSyncWriter) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.w.Write(p)
}

func runAICommand(args []string, in io.Reader, out, errOut io.Writer) error {
	args, handled, err := resolveAIProfileArgs(args, in, errOut)
	if err != nil || handled {
		return err
	}

	api, bindings, command, err := parseRunAIArgs(args)
	if err != nil {
		return err
	}

	var safeErrOut io.Writer
	if errOut != nil {
		safeErrOut = &aiSyncWriter{w: errOut}
	}
	warnProjectPlaintextKeys(safeErrOut)

	hasExplicitKey := false
	for _, b := range bindings {
		if !b.Chat {
			hasExplicitKey = true
			break
		}
	}
	if !hasExplicitKey {
		projectBindings, err := loadAIProjectKeys()
		if err != nil {
			return err
		}
		bindings = mergeAIChatProjectBindings(bindings, projectBindings, safeErrOut)
		if len(bindings) == 0 && safeErrOut != nil {
			_, _ = fmt.Fprintln(safeErrOut, "lionkey：這個專案沒有指定金鑰，AI 只會看到被清掉的環境。")
		}
	}
	if safeErrOut != nil {
		for _, b := range bindings {
			if b.Chat {
				_, _ = fmt.Fprintf(safeErrOut, "lionkey：主對話金鑰「%s」（%s）：對話免核准，每分鐘最多 %d 次\n", b.Label, b.Provider, chatRateLimit)
			}
		}
	}

	var valuesMu sync.RWMutex
	loadedValues := make(map[string][]byte, len(bindings))
	defer func() {
		valuesMu.Lock()
		for k, v := range loadedValues {
			zeroBytes(v)
			delete(loadedValues, k)
		}
		valuesMu.Unlock()
	}()

	if len(bindings) > 0 {
		labels := make([]string, 0, len(bindings))
		seenLabels := make(map[string]bool, len(bindings))
		for _, b := range bindings {
			if !seenLabels[b.Label] {
				seenLabels[b.Label] = true
				labels = append(labels, b.Label)
			}
		}

		initialValues, err := proxyLoadValues(api, labels)
		if err != nil {
			for _, v := range initialValues {
				zeroBytes(v)
			}
			return err
		}
		valuesMu.Lock()
		for k, v := range initialValues {
			loadedValues[k] = v
		}
		valuesMu.Unlock()

		for _, label := range labels {
			if len(loadedValues[label]) == 0 {
				return &verificationError{err: fmt.Errorf("item label %q was not found", label)}
			}
		}
	}

	getValue := func(label string) ([]byte, error) {
		valuesMu.RLock()
		src, ok := loadedValues[label]
		if !ok || len(src) == 0 {
			valuesMu.RUnlock()
			return nil, errors.New("key unavailable")
		}
		cp := make([]byte, len(src))
		copy(cp, src)
		valuesMu.RUnlock()
		return cp, nil
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	project, projectErr := aiProjectRootFromCwd()
	if len(bindings) > 0 {
		applyProxyTiers(ctx, api, bindings, safeErrOut)
		if projectErr != nil {
			downgradeAllLowBindings(bindings, safeErrOut)
		} else {
			proxyMountSetup(ctx, api, bindings, project, safeErrOut)
		}
	}

	mountPass, err := newAIMountPass()
	if err != nil {
		return err
	}

	var registry *proxyItemRegistry
	var labelToItem map[string]string
	opts := proxyOptions{
		StrictReads: true,
		MountPass:   mountPass,
		Sessions:    aiSessionCoversSetup(ctx, api, safeErrOut),
	}
	if allowTestAPI && len(runProxyUpstreamOverride) > 0 {
		opts.upstreamOverride = runProxyUpstreamOverride
	}
	if approver, reg, l2i, approveErr := aiApprovalSetup(ctx, api, bindings, safeErrOut); approveErr != nil {
		if safeErrOut != nil {
			_, _ = fmt.Fprintln(safeErrOut, "lionkey：無法啟用手機核准，寫入會被拒絕")
		}
	} else {
		opts.Approver = approver
		registry = reg
		labelToItem = l2i
	}

	opts.Mount = func(mountCtx context.Context, provider, label string) (proxyBinding, error) {
		loaded, loadErr := proxyLoadValues(api, []string{label})
		if loadErr != nil {
			for _, v := range loaded {
				zeroBytes(v)
			}
			return proxyBinding{}, loadErr
		}
		val := loaded[label]
		for k, v := range loaded {
			if k != label {
				zeroBytes(v)
			}
		}
		if len(val) == 0 {
			zeroBytes(val)
			return proxyBinding{}, fmt.Errorf("item label %q was not found", label)
		}
		keepVal := false
		defer func() {
			if !keepVal {
				zeroBytes(val)
			}
		}()

		var itemID string
		if registry != nil {
			var ok bool
			itemID, ok = labelToItem[label]
			if !ok || itemID == "" {
				return proxyBinding{}, fmt.Errorf("label %q not found in machine snapshot", label)
			}
		}

		bs := []proxyBinding{{Provider: provider, Label: label}}
		applyProxyTiers(mountCtx, api, bs, safeErrOut)
		if projectErr != nil || registry == nil {
			if hasLowBinding(bs) {
				downgradeAllLowBindings(bs, safeErrOut)
			}
		} else {
			proxyMountSetup(mountCtx, api, bs, project, safeErrOut)
		}

		if registry != nil {
			registry.Set(provider, itemID, label)
		}

		valuesMu.Lock()
		if prev, exists := loadedValues[label]; exists {
			zeroBytes(prev)
		}
		loadedValues[label] = val
		valuesMu.Unlock()
		keepVal = true

		if safeErrOut != nil {
			_, _ = fmt.Fprintf(safeErrOut, "lionkey：AI 加掛了金鑰「%s」（%s，%s）\n", bs[0].Label, bs[0].Provider, mountTierLabelZH(bs[0].Tier))
		}
		return bs[0], nil
	}

	proxy, err := newKeyProxy(bindings, getValue, opts)
	if err != nil {
		return err
	}
	proxyAddr, err := proxy.Start(ctx)
	if err != nil {
		return err
	}
	var closeProxyOnce sync.Once
	closeProxy := func() {
		closeProxyOnce.Do(func() {
			_ = proxy.Close()
		})
	}
	defer closeProxy()

	sessionID, err := newAISessionID()
	if err != nil {
		return err
	}
	childEnv, removed := buildAIHarnessEnv(os.Environ(), sessionID, proxy, bindings)
	childEnv = setAIEnvVar(childEnv, "LIONKEY_AI_CONTROL", "http://"+proxyAddr)
	childEnv = setAIEnvVar(childEnv, "LIONKEY_AI_PASS", mountPass)
	if len(removed) > 0 && safeErrOut != nil {
		_, _ = fmt.Fprintf(safeErrOut, "lionkey：已從 AI 的環境移除 %d 個像金鑰的變數：%s\n", len(removed), strings.Join(removed, ", "))
	}

	resolvedPath, err := exec.LookPath(command[0])
	if err != nil {
		return fmt.Errorf("client: start command: %w", err)
	}

	cmd := &exec.Cmd{
		Path:   resolvedPath,
		Args:   command,
		Env:    childEnv,
		Stdin:  in,
		Stdout: out,
		Stderr: safeErrOut,
	}
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("client: start command: %w", err)
	}

	signals := make(chan os.Signal, 2)
	signal.Notify(signals, os.Interrupt, syscall.SIGTERM)
	done := make(chan struct{})
	go func() {
		for {
			select {
			case received := <-signals:
				if cmd.Process != nil {
					_ = cmd.Process.Signal(received)
				}
			case <-done:
				return
			}
		}
	}()

	var timerDone chan struct{}
	if proxy != nil && aiSessionMaxLifetime > 0 {
		timerDone = make(chan struct{})
		timer := time.NewTimer(aiSessionMaxLifetime)
		go func() {
			defer close(timerDone)
			defer timer.Stop()
			select {
			case <-timer.C:
				closeProxy()
				if safeErrOut != nil {
					_, _ = fmt.Fprintln(safeErrOut, "lionkey：這次 AI 工作階段已超過 12 小時，金鑰代理已關閉；請重新用 lionkey ai 啟動。")
				}
			case <-done:
			}
		}()
	}

	waitErr := cmd.Wait()
	signal.Stop(signals)
	close(done)
	if timerDone != nil {
		<-timerDone
	}
	closeProxy()

	if waitErr == nil {
		return nil
	}
	var exitErr *exec.ExitError
	if errors.As(waitErr, &exitErr) {
		code := exitErr.ProcessState.ExitCode()
		if code < 0 {
			code = 128
		}
		return &childExitError{code: code}
	}
	return fmt.Errorf("client: wait for command: %w", waitErr)
}

func parseRunAIArgs(args []string) (string, []proxyBinding, []string, error) {
	separator := -1
	for i, arg := range args {
		if arg == "--" {
			separator = i
			break
		}
	}
	if separator < 0 || separator == len(args)-1 {
		return "", nil, nil, usageError(errors.New("用法錯誤：請在 -- 後面指定要執行的指令"))
	}
	command := args[separator+1:]
	if len(command) == 0 || command[0] == "" {
		return "", nil, nil, usageError(errors.New("用法錯誤：請在 -- 後面指定要執行的指令"))
	}

	var api string
	var bindings []proxyBinding
	seenProviders := make(map[string]bool)
	hasChat := false

	for i := 0; i < separator; i++ {
		arg := args[i]
		switch {
		case arg == "--api":
			if i+1 >= separator || args[i+1] == "" {
				return "", nil, nil, usageError(errors.New("用法錯誤：--api 需要指定網址"))
			}
			api = args[i+1]
			i++
		case strings.HasPrefix(arg, "--api="):
			api = strings.TrimPrefix(arg, "--api=")
			if api == "" {
				return "", nil, nil, usageError(errors.New("用法錯誤：--api 需要指定網址"))
			}
		case arg == "--key":
			if i+1 >= separator {
				return "", nil, nil, usageError(errors.New("用法錯誤：--key 需要指定 PROVIDER=LABEL"))
			}
			b, err := parseProxyKeySpec(args[i+1], seenProviders)
			if err != nil {
				return "", nil, nil, err
			}
			bindings = append(bindings, b)
			i++
		case strings.HasPrefix(arg, "--key="):
			b, err := parseProxyKeySpec(strings.TrimPrefix(arg, "--key="), seenProviders)
			if err != nil {
				return "", nil, nil, err
			}
			bindings = append(bindings, b)
		case arg == "--chat":
			if i+1 >= separator {
				return "", nil, nil, usageError(errors.New("用法錯誤：--chat 需要指定 PROVIDER=LABEL"))
			}
			if hasChat {
				return "", nil, nil, usageError(errors.New("用法錯誤：--chat 只能指定一次"))
			}
			b, err := parseChatKeySpec(args[i+1], seenProviders)
			if err != nil {
				return "", nil, nil, err
			}
			hasChat = true
			bindings = append(bindings, b)
			i++
		case strings.HasPrefix(arg, "--chat="):
			if hasChat {
				return "", nil, nil, usageError(errors.New("用法錯誤：--chat 只能指定一次"))
			}
			b, err := parseChatKeySpec(strings.TrimPrefix(arg, "--chat="), seenProviders)
			if err != nil {
				return "", nil, nil, err
			}
			hasChat = true
			bindings = append(bindings, b)
		default:
			return "", nil, nil, usageError(fmt.Errorf("用法錯誤：不支援的選項 %q", arg))
		}
	}

	return api, bindings, command, nil
}

func loadAIProjectKeys() ([]proxyBinding, error) {
	wd, err := os.Getwd()
	if err != nil {
		return nil, err
	}
	configPath, err := findAIProjectConfig(wd, os.Getenv("HOME"))
	if err != nil {
		return nil, err
	}
	if configPath == "" {
		return nil, nil
	}

	data, err := os.ReadFile(configPath)
	if err != nil {
		return nil, err
	}
	var cfg lionkeyProjectConfig
	if err := json.Unmarshal(data, &cfg); err != nil {
		return nil, usageError(fmt.Errorf("用法錯誤：無法解析 %s：%w", configPath, err))
	}
	if len(cfg.Keys) == 0 {
		return nil, nil
	}

	providers := make([]string, 0, len(cfg.Keys))
	for provider := range cfg.Keys {
		providers = append(providers, provider)
	}
	sort.Strings(providers)

	seenProviders := make(map[string]bool, len(providers))
	bindings := make([]proxyBinding, 0, len(providers))
	for _, provider := range providers {
		b, err := parseProxyKeySpec(provider+"="+cfg.Keys[provider], seenProviders)
		if err != nil {
			return nil, err
		}
		bindings = append(bindings, b)
	}
	return bindings, nil
}

func findAIProjectConfig(startDir, homeDir string) (string, error) {
	dir := filepath.Clean(startDir)
	var cleanHome string
	var homeInfo os.FileInfo
	if homeDir != "" {
		cleanHome = filepath.Clean(homeDir)
		if info, err := os.Stat(cleanHome); err == nil {
			homeInfo = info
		}
	}

	for {
		candidate := filepath.Join(dir, ".lionkey.json")
		info, err := os.Stat(candidate)
		if err == nil && !info.IsDir() {
			return candidate, nil
		}
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return "", err
		}

		if cleanHome != "" {
			if dir == cleanHome {
				break
			}
			if homeInfo != nil {
				if dirInfo, err := os.Stat(dir); err == nil && os.SameFile(dirInfo, homeInfo) {
					break
				}
			}
		}

		parent := filepath.Dir(dir)
		if parent == dir {
			break
		}
		dir = parent
	}
	return "", nil
}

func isAIProtectedEnvVar(name string) bool {
	switch name {
	case "PATH", "HOME", "USER", "LOGNAME", "SHELL", "TERM", "LANG", "TMPDIR", "PWD":
		return true
	}
	return strings.HasPrefix(name, "LC_")
}

func shouldRemoveAIEnvVar(name string) bool {
	if isAIProtectedEnvVar(name) {
		return false
	}
	if aiDeniedExactEnvVars[name] {
		return true
	}
	upper := strings.ToUpper(name)
	for _, prefix := range aiDeniedEnvPrefixes {
		if strings.HasPrefix(upper, prefix) {
			return true
		}
	}
	for _, substr := range aiDeniedEnvSubstrings {
		if strings.Contains(upper, substr) {
			return true
		}
	}
	return false
}

func buildAIHarnessEnv(parentEnv []string, sessionID string, proxy *keyProxy, bindings []proxyBinding) ([]string, []string) {
	kept := make(map[string]string, len(parentEnv)+8)
	var order []string
	var removed []string
	seenRemoved := make(map[string]bool)

	for _, entry := range parentEnv {
		name, val, ok := strings.Cut(entry, "=")
		if !ok {
			continue
		}
		if shouldRemoveAIEnvVar(name) {
			if !seenRemoved[name] {
				seenRemoved[name] = true
				removed = append(removed, name)
			}
			continue
		}
		if _, exists := kept[name]; !exists {
			order = append(order, name)
		}
		kept[name] = val
	}

	sort.Strings(removed)

	setVar := func(k, v string) {
		if _, exists := kept[k]; !exists {
			order = append(order, k)
		}
		kept[k] = v
	}

	setVar("NO_PROXY", "127.0.0.1,localhost")
	setVar("LIONKEY_AI_SESSION", sessionID)

	if proxy != nil {
		for _, b := range bindings {
			fn := proxyEnv[b.Provider]
			if fn == nil {
				continue
			}
			vars := fn(proxy.BaseURL(b.Provider), proxy.FakeKey(b.Provider))
			varNames := make([]string, 0, len(vars))
			for k := range vars {
				varNames = append(varNames, k)
			}
			sort.Strings(varNames)
			for _, k := range varNames {
				setVar(k, vars[k])
			}
		}
	}

	env := make([]string, 0, len(order))
	for _, k := range order {
		env = append(env, k+"="+kept[k])
	}
	return env, removed
}

func newAISessionID() (string, error) {
	raw := make([]byte, 8)
	if _, err := io.ReadFull(rand.Reader, raw); err != nil {
		return "", fmt.Errorf("client: generate ai session id: %w", err)
	}
	return hex.EncodeToString(raw), nil
}

func newAIMountPass() (string, error) {
	raw := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, raw); err != nil {
		return "", fmt.Errorf("client: generate ai mount pass: %w", err)
	}
	return hex.EncodeToString(raw), nil
}

func setAIEnvVar(env []string, key, value string) []string {
	prefix := key + "="
	for i, entry := range env {
		if strings.HasPrefix(entry, prefix) {
			env[i] = prefix + value
			return env
		}
	}
	return append(env, prefix+value)
}
