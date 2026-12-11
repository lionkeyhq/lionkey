package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

var proxyEnv = map[string]func(base, fake string) map[string]string{
	"cloudflare": func(base, fake string) map[string]string {
		return map[string]string{
			"CLOUDFLARE_API_TOKEN":    fake,
			"CLOUDFLARE_API_BASE_URL": base + "/client/v4",
		}
	},
	"openai": func(base, fake string) map[string]string {
		return map[string]string{
			"OPENAI_API_KEY":  fake,
			"OPENAI_BASE_URL": base + "/v1",
			"OPENAI_API_BASE": base + "/v1",
		}
	},
	"anthropic": func(base, fake string) map[string]string {
		return map[string]string{
			"ANTHROPIC_API_KEY":  fake,
			"ANTHROPIC_BASE_URL": base,
		}
	},
	"supabase": func(base, fake string) map[string]string {
		return map[string]string{
			"SUPABASE_ACCESS_TOKEN": fake,
			"SUPABASE_API_URL":      base,
		}
	},
}

var proxyAllowedParentEnv = map[string]bool{
	"PATH":      true,
	"HOME":      true,
	"USER":      true,
	"LOGNAME":   true,
	"SHELL":     true,
	"LANG":      true,
	"LC_ALL":    true,
	"LC_CTYPE":  true,
	"TERM":      true,
	"TMPDIR":    true,
	"PWD":       true,
	"COLORTERM": true,
	"NO_COLOR":  true,
}

var runProxyUpstreamOverride map[string]string

// proxyEnvProviders derives credential variable names from the same definitions
// used to construct the child environment. Base URLs are deliberately excluded.
func proxyEnvProviders() map[string]string {
	result := map[string]string{}
	const marker = "lionkey-proxy-key-marker"
	for provider, env := range proxyEnv {
		for name, value := range env("", marker) {
			if value == marker {
				result[name] = provider
			}
		}
	}
	return result
}

// runProxyCheck validates access and placeholder bindings without starting a child.
func runProxyCheck(args []string, out io.Writer) error {
	filtered := make([]string, 0, len(args)+2)
	for _, arg := range args {
		if arg == "--" {
			return usageError(errors.New("--check 不接受子程序"))
		}
		if arg != "--check" {
			filtered = append(filtered, arg)
		}
	}
	if len(filtered) == 0 {
		filtered = append(filtered, "--proxy")
	}
	var api string
	var bindings []proxyBinding
	if len(filtered) != 1 || filtered[0] != "--proxy" {
		var err error
		api, bindings, _, err = parseRunProxyArgs(append(filtered, "--", "check"))
		if err != nil {
			return err
		}
	}
	root, err := aiProjectRootFromCwd()
	if err != nil {
		return err
	}
	return checkProxyProject(root, api, bindings, out)
}

func checkProxyProject(root, api string, bindings []proxyBinding, out io.Writer) error {
	labels := make([]string, 0, len(bindings))
	bound := map[proxyBinding]bool{}
	for _, b := range bindings {
		labels = append(labels, b.Label)
		bound[b] = true
	}
	if len(labels) > 0 {
		values, err := proxyLoadValues(api, labels)
		defer func() {
			for _, value := range values {
				zeroBytes(value)
			}
		}()
		if err != nil {
			return errors.New("無法讀取代理金鑰或此機器未獲授權")
		}
		for _, label := range labels {
			value := values[label]
			if len(value) == 0 {
				return errors.New("代理金鑰不存在或無法取用")
			}
			zeroBytes(value)
		}
	}
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			if path != root && (isSkippedScanDir(d.Name()) || strings.Count(strings.TrimPrefix(path, root), string(filepath.Separator)) > scanMaxDepth) {
				return filepath.SkipDir
			}
			return nil
		}
		if !isDotenvCandidate(d.Name()) {
			return nil
		}
		info, err := d.Info()
		if err != nil || !info.Mode().IsRegular() || info.Size() > scanMaxFileBytes {
			return errors.New("無法安全檢查 .env 檔案")
		}
		data, ok := readFileBounded(path)
		if !ok {
			return errors.New("無法安全檢查 .env 檔案")
		}
		defer zeroBytes(data)
		entries, bad, err := ParseDotenv(data)
		if err != nil || len(bad) != 0 {
			return errors.New("無法檢查 .env 檔案")
		}
		defer func() {
			for _, entry := range entries {
				zeroBytes(entry.Value)
			}
		}()
		for _, entry := range entries {
			value := string(entry.Value)
			if strings.HasPrefix(value, "lionkey:") && !bound[proxyBinding{Provider: proxyEnvProviders()[entry.Name], Label: strings.TrimPrefix(value, "lionkey:")}] {
				return errors.New(".env 中有未對應 --key 的 lionkey 代號")
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	if out != nil {
		fmt.Fprintln(out, "代理金鑰檢查通過。")
	}
	return nil
}

var proxyLoadValues = func(api string, labels []string) (map[string][]byte, error) {
	seen := make(map[string]string, len(labels))
	mappings := make([]envMapping, 0, len(labels))
	for i, label := range labels {
		if _, exists := seen[label]; exists {
			continue
		}
		envName := "LK_PROXY_" + strconv.Itoa(i)
		seen[label] = envName
		mappings = append(mappings, envMapping{label: label, env: envName})
	}
	byEnv, err := loadRunValues(mappings, api)
	if err != nil {
		return nil, err
	}
	byLabel := make(map[string][]byte, len(seen))
	for label, envName := range seen {
		byLabel[label] = byEnv[envName]
	}
	return byLabel, nil
}

var proxyApprovalSetup = func(ctx context.Context, api string, bindings []proxyBinding, tell io.Writer) (proxyApprover, error) {
	return setupProxyApprover(ctx, api, bindings, tell)
}

func parseRunProxyArgs(args []string) (string, []proxyBinding, []string, error) {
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

	for i := 0; i < separator; i++ {
		arg := args[i]
		switch {
		case arg == "--proxy":
			continue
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
		default:
			return "", nil, nil, usageError(fmt.Errorf("用法錯誤：不支援的選項 %q", arg))
		}
	}

	if len(bindings) == 0 {
		return "", nil, nil, usageError(errors.New("用法錯誤：請至少指定一組 --key PROVIDER=LABEL"))
	}
	return api, bindings, command, nil
}

func parseProxyKeySpec(spec string, seenProviders map[string]bool) (proxyBinding, error) {
	provider, label, ok := strings.Cut(spec, "=")
	if !ok || provider == "" || label == "" {
		return proxyBinding{}, usageError(errors.New("用法錯誤：--key 格式必須是 PROVIDER=LABEL"))
	}
	if _, ok := proxyProviders[provider]; !ok {
		return proxyBinding{}, usageError(fmt.Errorf("用法錯誤：不支援的服務提供者 %q", provider))
	}
	if _, ok := proxyEnv[provider]; !ok {
		return proxyBinding{}, usageError(fmt.Errorf("用法錯誤：不支援的服務提供者 %q", provider))
	}
	if !validLabel(label) {
		return proxyBinding{}, usageError(fmt.Errorf("用法錯誤：金鑰名稱 %q 格式不正確", label))
	}
	if seenProviders[provider] {
		return proxyBinding{}, usageError(fmt.Errorf("用法錯誤：服務提供者 %q 重複指定", provider))
	}
	seenProviders[provider] = true
	return proxyBinding{Provider: provider, Label: label}, nil
}

func runProxyCommand(args []string, in io.Reader, out, errOut io.Writer) error {
	api, bindings, command, err := parseRunProxyArgs(args)
	if err != nil {
		return err
	}

	labels := make([]string, 0, len(bindings))
	seenLabels := make(map[string]bool, len(bindings))
	for _, b := range bindings {
		if !seenLabels[b.Label] {
			seenLabels[b.Label] = true
			labels = append(labels, b.Label)
		}
	}

	loadedValues, err := proxyLoadValues(api, labels)
	if err != nil {
		for _, v := range loadedValues {
			zeroBytes(v)
		}
		return err
	}
	defer func() {
		for _, v := range loadedValues {
			zeroBytes(v)
		}
	}()

	for _, label := range labels {
		if len(loadedValues[label]) == 0 {
			return &verificationError{err: fmt.Errorf("item label %q was not found", label)}
		}
	}

	getValue := func(label string) ([]byte, error) {
		src, ok := loadedValues[label]
		if !ok || len(src) == 0 {
			return nil, errors.New("key unavailable")
		}
		cp := make([]byte, len(src))
		copy(cp, src)
		return cp, nil
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	applyProxyTiers(ctx, api, bindings, errOut)

	// Reads that return content need a phone approval; never fall back to forwarding them without one.
	opts := proxyOptions{StrictReads: true}
	if allowTestAPI && len(runProxyUpstreamOverride) > 0 {
		opts.upstreamOverride = runProxyUpstreamOverride
	}
	if approver, approveErr := proxyApprovalSetup(ctx, api, bindings, errOut); approveErr != nil {
		if errOut != nil {
			_, _ = fmt.Fprintln(errOut, "lionkey：無法啟用手機核准，寫入會被拒絕")
		}
	} else {
		opts.Approver = approver
	}

	proxy, err := newKeyProxy(bindings, getValue, opts)
	if err != nil {
		return err
	}

	if _, err := proxy.Start(ctx); err != nil {
		return err
	}
	defer func() {
		_ = proxy.Close()
	}()

	childEnv, scrubbedPath := buildScrubbedProxyEnv(proxy, bindings)

	resolvedPath, err := resolveCommandInPath(command[0], scrubbedPath)
	if err != nil {
		return fmt.Errorf("client: start command: %w", err)
	}

	providerNames := make([]string, len(bindings))
	for i, b := range bindings {
		providerNames[i] = b.Provider
	}
	if errOut != nil {
		_, _ = fmt.Fprintf(errOut, "lionkey：已透過本機代理提供 %s（假金鑰，真金鑰不會交給程式）\n", strings.Join(providerNames, "、"))
	}

	cmd := &exec.Cmd{
		Path:   resolvedPath,
		Args:   command,
		Env:    childEnv,
		Stdin:  in,
		Stdout: out,
		Stderr: errOut,
	}
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("client: start command: %w", err)
	}

	signals := make(chan os.Signal, 2)
	signal.Notify(signals, os.Interrupt, syscall.SIGTERM)
	done := make(chan struct{})
	go func() {
		select {
		case received := <-signals:
			_ = cmd.Process.Signal(received)
		case <-done:
		}
	}()
	waitErr := cmd.Wait()
	signal.Stop(signals)
	close(done)
	_ = proxy.Close()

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

func buildScrubbedProxyEnv(proxy *keyProxy, bindings []proxyBinding) ([]string, string) {
	kept := make(map[string]string, len(proxyAllowedParentEnv)+8)
	var order []string
	var scrubbedPath string

	for _, entry := range os.Environ() {
		name, val, ok := strings.Cut(entry, "=")
		if !ok || !proxyAllowedParentEnv[name] {
			continue
		}
		if _, exists := kept[name]; !exists {
			order = append(order, name)
		}
		kept[name] = val
		if name == "PATH" {
			scrubbedPath = val
		}
	}

	setVar := func(k, v string) {
		if _, exists := kept[k]; !exists {
			order = append(order, k)
		}
		kept[k] = v
	}

	setVar("NO_PROXY", "127.0.0.1,localhost")

	for _, b := range bindings {
		fn := proxyEnv[b.Provider]
		if fn == nil {
			continue
		}
		vars := fn(proxy.BaseURL(b.Provider), proxy.FakeKey(b.Provider))
		for k, v := range vars {
			setVar(k, v)
		}
	}

	env := make([]string, 0, len(order))
	for _, k := range order {
		env = append(env, k+"="+kept[k])
	}
	return env, scrubbedPath
}

func resolveCommandInPath(name, scrubbedPath string) (string, error) {
	var looked string
	var err error
	if strings.ContainsRune(name, filepath.Separator) {
		looked, err = exec.LookPath(name)
	} else {
		looked, err = lookPathWithEnv(name, scrubbedPath)
	}
	if err != nil {
		return "", err
	}
	resolved, err := filepath.EvalSymlinks(looked)
	if err != nil {
		return "", err
	}
	abs, err := filepath.Abs(resolved)
	if err != nil {
		return resolved, nil
	}
	return abs, nil
}

func lookPathWithEnv(file, pathEnv string) (string, error) {
	for _, dir := range filepath.SplitList(pathEnv) {
		// An empty or relative PATH entry means "the current directory", where the AI can plant a binary.
		if dir == "" || !filepath.IsAbs(dir) {
			continue
		}
		candidate := filepath.Join(dir, file)
		info, err := os.Stat(candidate)
		if err != nil || info.IsDir() {
			continue
		}
		if info.Mode()&0111 != 0 {
			return candidate, nil
		}
	}
	return "", &exec.Error{Name: file, Err: exec.ErrNotFound}
}
