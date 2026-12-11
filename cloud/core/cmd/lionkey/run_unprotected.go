package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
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
	"strconv"
	"strings"
	"syscall"
	"time"

	core "lionkey.com.tw/core"
	"lionkey.com.tw/core/client"
)

const maxUnprotectedBinaryBytes = 512 << 20 // 512 MiB

var refusedUnprotectedInterpreters = map[string]bool{
	"sh":        true,
	"bash":      true,
	"zsh":       true,
	"fish":      true,
	"dash":      true,
	"ksh":       true,
	"csh":       true,
	"tcsh":      true,
	"env":       true,
	"sudo":      true,
	"doas":      true,
	"osascript": true,
	"python":    true,
	"node":      true,
	"deno":      true,
	"bun":       true,
	"ruby":      true,
	"perl":      true,
	"php":       true,
	"lua":       true,
	"java":      true,
	"npx":       true,
	"npm":       true,
	"pnpm":      true,
	"yarn":      true,
	"make":      true,
	"xargs":     true,
}

type unprotectedUseParams struct {
	Path string   `json:"path"`
	Argv []string `json:"argv"`
	Cwd  string   `json:"cwd"`
	Env  []string `json:"env"`
}

type unprotectedApproverDeps struct {
	Trust      core.TrustState
	MachineID  string
	RequestUse func(ctx context.Context, text string) (client.ApprovalRequestResponseV3, error)
	UseStatus  func(ctx context.Context, id string) (client.UseStatusV3, error)
	ClaimUse   func(ctx context.Context, id string) error
	Now        func() time.Time
	Sleep      func(ctx context.Context, d time.Duration) error
	Tell       io.Writer
}

var unprotectedApprovalSetup = func(ctx context.Context, api string, labels []string, tell io.Writer) (approveRun func(ctx context.Context, text string) error, itemIDs map[string]string, trust core.TrustState, machineID string, err error) {
	dir, device, err := findProxyDevice()
	if err != nil {
		return nil, nil, core.TrustState{}, "", err
	}
	snap, err := loadMachineSnapshotV3(ctx, dir, device, api)
	if err != nil {
		return nil, nil, core.TrustState{}, "", err
	}
	if snap.httpClient == nil || snap.device.DeviceID == "" || snap.trust.VaultID == "" {
		return nil, nil, core.TrustState{}, "", errors.New("machine snapshot incomplete")
	}

	labelToItem := make(map[string]string, len(snap.labels))
	for itemID, label := range snap.labels {
		if label != "" {
			labelToItem[label] = itemID
		}
	}

	resolvedItemIDs := make(map[string]string, len(labels))
	for _, label := range labels {
		itemID, ok := labelToItem[label]
		if !ok || itemID == "" {
			return nil, nil, core.TrustState{}, "", fmt.Errorf("label %q not found in machine snapshot", label)
		}
		resolvedItemIDs[label] = itemID
	}

	approver := newUnprotectedApprover(unprotectedApproverDeps{
		Trust:      snap.trust,
		MachineID:  snap.device.DeviceID,
		RequestUse: snap.httpClient.RequestUse,
		UseStatus:  snap.httpClient.UseStatus,
		ClaimUse:   snap.httpClient.ClaimUse,
		Now:        time.Now,
		Sleep:      sleepWithContext,
		Tell:       tell,
	})
	return approver, resolvedItemIDs, snap.trust, snap.device.DeviceID, nil
}

func newUnprotectedApprover(d unprotectedApproverDeps) func(ctx context.Context, text string) error {
	nowFn := d.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	sleepFn := d.Sleep
	if sleepFn == nil {
		sleepFn = sleepWithContext
	}
	tell := d.Tell
	if tell == nil {
		tell = io.Discard
	}

	return func(ctx context.Context, text string) error {
		if d.RequestUse == nil || d.UseStatus == nil || d.ClaimUse == nil {
			return errors.New("phone approver missing client callbacks")
		}

		reqResp, err := d.RequestUse(ctx, text)
		if err != nil {
			return err
		}
		if reqResp.ApprovalID == "" {
			return errors.New("request use returned empty approval id")
		}

		approvalID := reqResp.ApprovalID
		go func() {
			// H8: Mac reminder window (best effort; the stderr link below is always printed).
			nctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
			defer cancel()
			_ = unprotectedNotify(nctx, approvalID, "在『看得到金鑰』的模式執行指令")
		}()
		_, _ = fmt.Fprintf(tell, "請用手機打開這個連結核准：\n  %s\n", reqResp.URL)

		expiresMS := nowFn().UnixMilli() + proxyUseLifetimeMS
		for {
			if nowFn().UnixMilli() >= expiresMS {
				_, _ = fmt.Fprintln(tell, "lionkey：手機核准逾時，這次執行已取消。")
				return errors.New("phone use approval timed out")
			}

			status, err := d.UseStatus(ctx, reqResp.ApprovalID)
			if err != nil {
				return err
			}

			switch status.State {
			case "approved":
				assertion := core.Assertion{
					CredentialID:      status.CredentialID,
					AuthenticatorData: status.AuthenticatorData,
					ClientDataJSON:    status.ClientDataJSON,
					Signature:         status.Signature,
				}
				if _, err := verifyUseApproval(d.Trust, d.MachineID, text, assertion, nowFn().UnixMilli()); err != nil {
					return err
				}
				if err := d.ClaimUse(ctx, reqResp.ApprovalID); err != nil {
					return err
				}
				return nil
			case "pending":
				if err := sleepFn(ctx, proxyUsePollInterval); err != nil {
					return err
				}
			case "expired", "claimed":
				return fmt.Errorf("use approval %s", status.State)
			default:
				return fmt.Errorf("unexpected use approval state %q", status.State)
			}
		}
	}
}

func parseRunUnprotectedArgs(args []string) (string, []envMapping, []string, error) {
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
	var mappings []envMapping

	for i := 0; i < separator; i++ {
		arg := args[i]
		switch {
		case arg == "--unprotected":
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
		case arg == "--item":
			if i+1 >= separator {
				return "", nil, nil, usageError(errors.New("用法錯誤：--item 需要指定 LABEL=ENV"))
			}
			m, err := parseUnprotectedItemSpec(args[i+1])
			if err != nil {
				return "", nil, nil, err
			}
			mappings = append(mappings, m)
			i++
		case strings.HasPrefix(arg, "--item="):
			m, err := parseUnprotectedItemSpec(strings.TrimPrefix(arg, "--item="))
			if err != nil {
				return "", nil, nil, err
			}
			mappings = append(mappings, m)
		default:
			return "", nil, nil, usageError(fmt.Errorf("用法錯誤：不支援的選項 %q", arg))
		}
	}

	if len(mappings) == 0 {
		return "", nil, nil, usageError(errors.New("用法錯誤：請至少指定一組 --item LABEL=ENV"))
	}
	if err := checkMappingNames(mappings); err != nil {
		return "", nil, nil, err
	}
	return api, mappings, command, nil
}

func parseUnprotectedItemSpec(spec string) (envMapping, error) {
	m, err := parseEnvMapping(spec)
	if err != nil {
		return envMapping{}, err
	}
	if proxyAllowedParentEnv[m.env] || m.env == "NO_PROXY" {
		return envMapping{}, usageError(fmt.Errorf("用法錯誤：環境變數名稱 %q 不可用於 --item", m.env))
	}
	return m, nil
}

func scrubbedBaseEnv() ([]string, string) {
	kept := make(map[string]string, len(proxyAllowedParentEnv)+1)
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

	if _, exists := kept["NO_PROXY"]; !exists {
		order = append(order, "NO_PROXY")
	}
	kept["NO_PROXY"] = "127.0.0.1,localhost"

	env := make([]string, 0, len(order))
	for _, k := range order {
		env = append(env, k+"="+kept[k])
	}
	return env, scrubbedPath
}

func normalizeCommandName(base string) string {
	s := strings.ToLower(base)
	s = strings.TrimSuffix(s, ".exe")
	i := len(s)
	for i > 0 && ((s[i-1] >= '0' && s[i-1] <= '9') || s[i-1] == '.') {
		i--
	}
	if i < len(s) {
		s = s[:i]
		s = strings.TrimRight(s, "-_")
	}
	return s
}

func checkUnprotectedCommand(resolvedPath string) error {
	targetPath := resolvedPath
	if evalPath, err := filepath.EvalSymlinks(resolvedPath); err == nil {
		targetPath = evalPath
	}
	base := filepath.Base(targetPath)
	if refusedUnprotectedInterpreters[normalizeCommandName(base)] {
		return usageError(fmt.Errorf("不保護模式不能直接執行腳本直譯器或 shell（%s）：它執行的內容核准不到。請改成直接執行工具本身。", base))
	}
	return nil
}

func classifyUnprotectedWaitError(waitErr error) error {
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

func hashExecutableFile(absPath string) (string, error) {
	f, err := os.Open(absPath)
	if err != nil {
		return "", fmt.Errorf("open command %q: %w", absPath, err)
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil {
		return "", fmt.Errorf("stat command %q: %w", absPath, err)
	}
	if info.IsDir() {
		return "", usageError(fmt.Errorf("command %q is a directory", absPath))
	}
	if info.Size() > maxUnprotectedBinaryBytes {
		return "", usageError(fmt.Errorf("command binary %q exceeds 512 MiB limit", absPath))
	}

	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(f, maxUnprotectedBinaryBytes+1))
	if err != nil {
		return "", fmt.Errorf("hash command %q: %w", absPath, err)
	}
	if n > maxUnprotectedBinaryBytes {
		return "", usageError(fmt.Errorf("command binary %q exceeds 512 MiB limit", absPath))
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// unprotectedNotify shows the Mac reminder window; a package var so tests can stub it.
var unprotectedNotify = notifyApprovalViaAgent

func runUnprotectedCommand(args []string, in io.Reader, out, errOut io.Writer) error {
	api, mappings, command, err := parseRunUnprotectedArgs(args)
	if err != nil {
		return err
	}

	labels := make([]string, 0, len(mappings))
	seenLabels := make(map[string]bool, len(mappings))
	envNames := make([]string, len(mappings))
	for i, m := range mappings {
		envNames[i] = m.env
		if !seenLabels[m.label] {
			seenLabels[m.label] = true
			labels = append(labels, m.label)
		}
	}

	baseEnv, scrubbedPath := scrubbedBaseEnv()
	resolvedPath, err := resolveCommandInPath(command[0], scrubbedPath)
	if err != nil {
		return fmt.Errorf("client: start command: %w", err)
	}
	if err := checkUnprotectedCommand(resolvedPath); err != nil {
		return err
	}

	tmpl, err := hashExecutableFile(resolvedPath)
	if err != nil {
		return err
	}

	cwd, err := os.Getwd()
	if err != nil {
		return fmt.Errorf("get working directory: %w", err)
	}

	paramsJSON, err := json.Marshal(unprotectedUseParams{
		Path: resolvedPath,
		Argv: command,
		Cwd:  cwd,
		Env:  envNames,
	})
	if err != nil {
		return err
	}
	if len(paramsJSON) > proxyMaxParamsBytes {
		return usageError(errors.New("用法錯誤：指令過長，無法在手機核准畫面顯示 (command too long to show)"))
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	approveRun, itemIDs, trust, machineID, err := unprotectedApprovalSetup(ctx, api, labels, errOut)
	if err != nil {
		return err
	}
	if approveRun == nil {
		return errors.New("phone approval setup returned nil approver")
	}

	type itemPair struct {
		itemID string
		label  string
	}
	pairs := make([]itemPair, 0, len(labels))
	for _, label := range labels {
		id := itemIDs[label]
		if id == "" {
			return fmt.Errorf("missing item id for label %q", label)
		}
		pairs = append(pairs, itemPair{itemID: id, label: label})
	}
	sort.Slice(pairs, func(i, j int) bool {
		return pairs[i].itemID < pairs[j].itemID
	})
	itemEntries := make([]string, len(pairs))
	for i, p := range pairs {
		itemEntries[i] = p.itemID + "=" + p.label
	}

	summary := truncateUTF8(
		strings.ToValidUTF8("AI 想在『看得到金鑰』的模式執行："+strings.Join(command, " "), "\uFFFD"),
		proxyMaxSummaryBytes,
	)

	var nonce [16]byte
	if _, err := io.ReadFull(rand.Reader, nonce[:]); err != nil {
		return fmt.Errorf("read nonce: %w", err)
	}
	issuedMS := time.Now().UnixMilli()
	expiresMS := issuedMS + proxyUseLifetimeMS

	fields := map[string]string{
		"vault":   trust.VaultID,
		"rp":      trust.RPID,
		"machine": machineID,
		"mode":    "run",
		"cap":     "run.unprotected",
		"tmpl":    tmpl,
		"host":    "localhost",
		"items":   strings.Join(itemEntries, ","),
		"params":  base64.RawURLEncoding.EncodeToString(paramsJSON),
		"summary": base64.RawURLEncoding.EncodeToString([]byte(summary)),
		"trust":   "0",
		"issued":  strconv.FormatInt(issuedMS, 10),
		"expires": strconv.FormatInt(expiresMS, 10),
		"nonce":   core.EncodeBase64(nonce[:]),
	}

	text, err := core.BuildCanonical(useCanonicalHeader, fields)
	if err != nil {
		return fmt.Errorf("build use canonical: %w", err)
	}

	if errOut != nil {
		_, _ = fmt.Fprintln(errOut, "⚠️ 這次執行 AI 看得到金鑰。")
		_, _ = fmt.Fprintln(errOut, "⚠️ 執行後 AI 可能已經看到這把金鑰；用完建議到服務端換一把新的。")
	}
	if err := approveRun(ctx, text); err != nil {
		return err
	}

	loadedValues, err := proxyLoadValues(api, labels)
	defer func() {
		for _, v := range loadedValues {
			zeroBytes(v)
		}
	}()
	if err != nil {
		return err
	}
	for _, label := range labels {
		if len(loadedValues[label]) == 0 {
			return &verificationError{err: fmt.Errorf("item label %q was not found", label)}
		}
	}

	childEnv := make([]string, len(baseEnv), len(baseEnv)+len(mappings))
	copy(childEnv, baseEnv)
	for _, m := range mappings {
		val := loadedValues[m.label]
		if bytes.IndexByte(val, 0) >= 0 {
			return &verificationError{err: errors.New("item value cannot be placed in an environment variable")}
		}
		childEnv = append(childEnv, m.env+"="+string(val))
	}

	// The phone approved this exact binary (tmpl = its sha256). Approval can take minutes, so check the file
	// was not swapped in the meantime; a mismatch refuses to run.
	if again, err := hashExecutableFile(resolvedPath); err != nil || again != tmpl {
		return &verificationError{err: errors.New("核准後執行檔被改過，這次沒有執行")}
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

	return classifyUnprotectedWaitError(waitErr)
}
