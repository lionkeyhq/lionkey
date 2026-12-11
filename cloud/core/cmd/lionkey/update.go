package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"
)

// version is set at build time with -ldflags "-X main.version=<tag>".
var version = "0.0.0-dev"

const (
	// npmRegistry is the only npm registry the updater talks to.
	npmRegistry = "https://registry.npmjs.org/"
	// T_E8_UPDATE_ASK asks the user to confirm an update.
	T_E8_UPDATE_ASK = "要把 lionkey 從 %s 更新到 %s 嗎？"
	// T_E8_UPDATE_DONE reports a finished update.
	T_E8_UPDATE_DONE = "lionkey 已更新到 %s，背景程式已重新啟動。"
	// T_E8_UPDATE_LATEST reports that no update is needed.
	T_E8_UPDATE_LATEST = "lionkey 已經是最新版本（%s）。"
	// T_E8_UPDATE_LATER acknowledges a postponed update.
	T_E8_UPDATE_LATER = "好的，之後要更新時再執行 lionkey update。"
)

// errStableHash means the binary did not match the npm-verified SHA-256.
var errStableHash = errors.New("下載的程式檔案與官方簽章雜湊值不符，可能遭到竄改，已停止安裝")

// stableCopyFile copies the executable into its temporary stable file.
var stableCopyFile = io.Copy

// validVersion accepts N.N.N with an optional -prerelease of [0-9A-Za-z.-]{1,32}.
func validVersion(v string) bool {
	core, pre, hasPre := strings.Cut(v, "-")
	parts := strings.Split(core, ".")
	if len(parts) != 3 {
		return false
	}
	for _, p := range parts {
		if len(p) == 0 || len(p) > 6 {
			return false
		}
		for i := 0; i < len(p); i++ {
			if p[i] < '0' || p[i] > '9' {
				return false
			}
		}
		if len(p) > 1 && p[0] == '0' {
			return false
		}
	}
	if hasPre {
		if len(pre) < 1 || len(pre) > 32 {
			return false
		}
		for i := 0; i < len(pre); i++ {
			c := pre[i]
			if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c == '.' || c == '-') {
				return false
			}
		}
	}
	return true
}

// stableBinDir is ~/Library/Application Support/lionkey/bin.
func stableBinDir(home string) string {
	return filepath.Join(home, "Library", "Application Support", "lionkey", "bin")
}

// fileSHA256Hex streams a file through SHA-256 and returns the hex digest.
func fileSHA256Hex(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// trimOut trims command output and caps it at 300 bytes for error messages.
func trimOut(b []byte) string {
	s := strings.TrimSpace(string(b))
	if len(s) > 300 {
		s = s[len(s)-300:]
	}
	return s
}

// installStableCopy copies exe to stableBinDir(home)/lionkey-<version> only if
// its SHA-256 equals shimSHA, swaps the "lionkey" symlink atomically, keeps one
// previous version and deletes older ones; it returns the symlink path.
func installStableCopy(exe, home, version, shimSHA string) (string, error) {
	if !validVersion(version) {
		return "", errors.New("lionkey: 版本號格式不對")
	}
	if len(shimSHA) != 64 || strings.ToLower(shimSHA) != shimSHA {
		return "", errStableHash
	}
	_, err := hex.DecodeString(shimSHA)
	if err != nil {
		return "", errStableHash
	}
	data, err := os.ReadFile(exe)
	if err != nil {
		return "", err
	}
	return installStableBytes(data, home, version, shimSHA)
}

func installStableBytes(data []byte, home, version, shimSHA string) (string, error) {
	if !validVersion(version) {
		return "", errors.New("lionkey: 版本號格式不對")
	}
	shim, err := hex.DecodeString(shimSHA)
	if err != nil || len(shim) != sha256.Size || strings.ToLower(shimSHA) != shimSHA {
		return "", errStableHash
	}
	sum := sha256.Sum256(data)
	got := hex.EncodeToString(sum[:])
	gotb, _ := hex.DecodeString(got)
	if subtle.ConstantTimeCompare(gotb, shim) != 1 {
		return "", errStableHash
	}
	dir := stableBinDir(home)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return "", err
	}
	tmp, err := os.CreateTemp(dir, ".lionkey-*.tmp")
	if err != nil {
		return "", err
	}
	tmpName := tmp.Name()
	written := false
	defer func() {
		if !written {
			os.Remove(tmpName)
		}
	}()
	_, cpyErr := stableCopyFile(tmp, bytes.NewReader(data))
	if cpyErr != nil {
		tmp.Close()
		return "", cpyErr
	}
	if err := tmp.Chmod(0o700); err != nil {
		tmp.Close()
		return "", err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return "", err
	}
	if err := tmp.Close(); err != nil {
		return "", err
	}
	// Verify the completed temporary copy before replacing any installed binary.
	re, err := fileSHA256Hex(tmpName)
	if err != nil {
		return "", err
	}
	reb, _ := hex.DecodeString(re)
	if subtle.ConstantTimeCompare(reb, shim) != 1 {
		return "", errStableHash
	}
	dst := filepath.Join(dir, "lionkey-"+version)
	if err := os.Rename(tmpName, dst); err != nil {
		return "", err
	}
	written = true
	prev := ""
	if p, err := os.Readlink(filepath.Join(dir, "lionkey")); err == nil {
		if b := filepath.Base(p); strings.HasPrefix(b, "lionkey-") {
			prev = b
		}
	}
	var rnd [8]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return "", err
	}
	tmpLink := filepath.Join(dir, ".lionkey-link-"+hex.EncodeToString(rnd[:]))
	if err := os.Symlink("lionkey-"+version, tmpLink); err != nil {
		return "", err
	}
	if err := os.Rename(tmpLink, filepath.Join(dir, "lionkey")); err != nil {
		os.Remove(tmpLink)
		return "", err
	}
	ents, err := os.ReadDir(dir)
	if err == nil {
		for _, e := range ents {
			n := e.Name()
			if !strings.HasPrefix(n, "lionkey-") || n == "lionkey-"+version || n == prev {
				continue
			}
			os.RemoveAll(filepath.Join(dir, n))
		}
	}
	return filepath.Join(dir, "lionkey"), nil
}

// updateDeps bundles everything the manual update flow needs.
// releaseManifestURL is provisional and awaits owner confirmation.
const releaseManifestURL = "https://releases.lionkey.com.tw/v1/manifest.json"

type updateDeps struct {
	GOOS, GOARCH, Version, Home string
	UID                         int
	Prompter                    humanPrompter
	RunCmd                      func(context.Context, string, ...string) ([]byte, error)
	Fetch                       func(context.Context, string, int) ([]byte, error)
	Keys                        []trustedReleaseKey
	Now                         func() time.Time
	ForceNow                    bool
	DeviceID                    string
	Setup                       setupDeps
}

func fetchRelease(ctx context.Context, address string, limit int) ([]byte, error) {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	if transport.TLSClientConfig == nil {
		transport.TLSClientConfig = &tls.Config{}
	} else {
		transport.TLSClientConfig = transport.TLSClientConfig.Clone()
	}
	transport.TLSClientConfig.MinVersion = tls.VersionTLS12
	client := &http.Client{Timeout: 15 * time.Second, Transport: transport, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if len(via) >= 10 || req.URL.Scheme != "https" || req.URL.Host != via[0].URL.Host {
			return errors.New("禁止跨來源重新導向")
		}
		return nil
	}}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return nil, err
	}
	if req.URL.Scheme != "https" {
		return nil, errors.New("更新網址必須使用 HTTPS")
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, int64(limit)+1))
	if err != nil {
		return nil, err
	}
	if len(b) > limit {
		return nil, errors.New("更新清單過大")
	}
	return b, nil
}

type releaseCheck struct {
	manifest *releaseManifest
	artifact releaseArtifact
	decision rolloutDecision
	npmArch  string
	current  bool
}
type availableRelease struct {
	Version string `json:"version"`
	Urgent  bool   `json:"urgent"`
}

func inspectRelease(ctx context.Context, d updateDeps) (releaseCheck, error) {
	fetch := d.Fetch
	if fetch == nil {
		fetch = fetchRelease
	}
	now := time.Now
	if d.Now != nil {
		now = d.Now
	}
	keys := d.Keys
	if keys == nil {
		keys = releaseKeys
	}
	if err := checkReleaseKeys(d.Version, keys); err != nil {
		return releaseCheck{}, err
	}
	raw, err := fetch(ctx, releaseManifestURL, manifestLimit)
	if err != nil {
		return releaseCheck{}, fmt.Errorf("無法取得更新資訊（網路或伺服器異常），請稍後再試：%w", err)
	}
	sig, err := fetch(ctx, releaseManifestURL+".sig", signatureLimit)
	if err != nil {
		return releaseCheck{}, fmt.Errorf("無法取得更新簽章，已停止安裝：%w", err)
	}
	currentTime := now()
	m, err := verifyRelease(raw, sig, keys, currentTime)
	if err != nil {
		return releaseCheck{}, err
	}
	cmp, err := checkReleaseVersion(m, d.Version)
	if err != nil {
		return releaseCheck{}, err
	}
	home := d.Home
	if home == "" {
		home, err = os.UserHomeDir()
		if err != nil {
			return releaseCheck{}, err
		}
	}
	if err = recordReleaseSeen(home, m); err != nil {
		return releaseCheck{}, err
	}
	if cmp == 0 {
		return releaseCheck{manifest: m, current: true}, nil
	}
	arch := d.GOARCH
	if arch == "" {
		arch = runtime.GOARCH
	}
	npmArch := arch
	if arch == "amd64" {
		npmArch = "x64"
	}
	platform := d.GOOS + "-" + npmArch
	a, ok := m.Artifacts[platform]
	if !ok {
		return releaseCheck{}, fmt.Errorf("此更新尚未支援您的系統平台（%s）", platform)
	}
	decision, err := releaseEligibility(m, currentTime, "")
	if err != nil {
		return releaseCheck{}, err
	}
	if decision.paused {
		return releaseCheck{manifest: m, decision: decision}, nil
	}
	if !decision.allowed && !decision.cooling {
		id := d.DeviceID
		if id == "" {
			id, err = updateDeviceID(home)
			if err != nil {
				return releaseCheck{}, fmt.Errorf("無法決定更新批次：%w", err)
			}
		}
		decision, err = releaseEligibility(m, currentTime, id)
		if err != nil {
			return releaseCheck{}, err
		}
	}
	return releaseCheck{manifest: m, artifact: a, decision: decision, npmArch: npmArch}, nil
}

func checkAvailableRelease(ctx context.Context, d updateDeps) (availableRelease, error) {
	if d.GOOS == "windows" {
		return availableRelease{}, nil
	}
	checked, err := inspectRelease(ctx, d)
	if err != nil {
		return availableRelease{}, err
	}
	if checked.current || !checked.decision.allowed {
		return availableRelease{}, nil
	}
	if checked.artifact.NPMPackage != "@lionkey/"+d.GOOS+"-"+checked.npmArch {
		return availableRelease{}, errors.New("更新清單的平台套件名稱無效")
	}
	m := checked.manifest
	return availableRelease{Version: m.Version, Urgent: m.SecurityAdvisory != nil && m.SecurityAdvisory.Urgent}, nil
}

func updateWith(ctx context.Context, d updateDeps, out io.Writer) error {
	if d.GOOS == "windows" {
		return usageError(errors.New("lionkey update 目前只支援 macOS 和 Linux"))
	}
	if d.Prompter == nil {
		return errNoHuman
	}
	checked, err := inspectRelease(ctx, d)
	if err != nil {
		return err
	}
	m, a, decision, npmArch := checked.manifest, checked.artifact, checked.decision, checked.npmArch
	if checked.current {
		fmt.Fprintf(out, T_E8_UPDATE_LATEST+"\n", m.Version)
		return nil
	}
	if decision.paused {
		fmt.Fprintf(out, "新版本 %s 的更新目前已暫停，請稍後再試。\n", m.Version)
		return nil
	}
	if !decision.allowed && !d.ForceNow {
		if decision.cooling {
			fmt.Fprintf(out, "新版本 %s 仍在 72 小時安全觀察期內，預計於 %s 後逐步開放。若要提前安裝，請執行 lionkey update --now。\n", m.Version, func() string { t, _ := utcTime(m.IssuedAt); return t.Add(releaseCooldown).Format(time.RFC3339) }())
		} else {
			fmt.Fprintf(out, "新版本 %s 正在分批發布，尚未輪到本機。若要提前安裝，請執行 lionkey update --now。\n", m.Version)
		}
		return nil
	}
	home := d.Home
	if home == "" {
		home, err = os.UserHomeDir()
		if err != nil {
			return err
		}
	}
	// npm uses x64 in package names while Go uses amd64 in platform keys.
	expectedPackage := "@lionkey/" + d.GOOS + "-" + npmArch
	if a.NPMPackage != expectedPackage {
		return errors.New("更新清單的平台套件名稱無效")
	}
	prompt := fmt.Sprintf(T_E8_UPDATE_ASK, d.Version, m.Version)
	confirm := "更新"
	if !decision.allowed && d.ForceNow {
		prompt = fmt.Sprintf("⚠️ 警告：您選擇提早安裝 lionkey %s，略過安全觀察期或分批等待。這可能遇到尚未發現的問題，增加使用風險。數位簽章已驗證。\n%s", m.Version, prompt)
		confirm = "仍要立即更新"
	}
	if m.SecurityAdvisory != nil && m.SecurityAdvisory.Urgent {
		prompt = fmt.Sprintf("⚠️ 緊急安全更新 %s：%s\n%s", m.SecurityAdvisory.ID, m.SecurityAdvisory.Summary, prompt)
	}
	yes, err := d.Prompter.YesNo(ctx, "lionkey", prompt, confirm, "取消")
	if err != nil {
		return err
	}
	if !yes {
		fmt.Fprintln(out, T_E8_UPDATE_LATER)
		return nil
	}
	tmp, err := os.MkdirTemp("", "lionkey-update-*")
	if err != nil {
		return fmt.Errorf("無法建立更新暫存目錄：%w", err)
	}
	defer os.RemoveAll(tmp)
	result, err := d.RunCmd(ctx, "npm", "install", "--prefix", tmp, "--ignore-scripts", "--registry="+npmRegistry, "lionkey@"+m.Version)
	if err != nil {
		return fmt.Errorf("無法從 npm 下載已簽章的版本 %s：%s：%w", m.Version, trimOut(result), err)
	}
	bin := filepath.Join(tmp, "node_modules", filepath.FromSlash(a.NPMPackage), filepath.FromSlash(a.BinaryRelpath))
	// Reject symlinks in every component, including the final file.
	rel, err := filepath.Rel(tmp, bin)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return errStableHash
	}
	current := tmp
	for _, part := range strings.Split(rel, string(filepath.Separator)) {
		current = filepath.Join(current, part)
		fi, e := os.Lstat(current)
		if e != nil || fi.Mode()&os.ModeSymlink != 0 {
			return errStableHash
		}
	}
	f, err := os.Open(bin)
	if err != nil {
		return errStableHash
	}
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() || fi.Size() != a.Size {
		f.Close()
		return errStableHash
	}
	data, err := io.ReadAll(io.LimitReader(f, a.Size))
	f.Close()
	if err != nil || int64(len(data)) != a.Size {
		return errStableHash
	}
	link, err := installStableBytes(data, home, m.Version, a.SHA256)
	if err != nil {
		return fmt.Errorf("無法安裝已驗證的更新：%w", err)
	}
	if d.GOOS == "darwin" {
		if err = installAgentService(ctx, d.Setup, "darwin", link, d.UID, out); err != nil {
			return fmt.Errorf("更新已安裝，但無法重啟背景服務：%w", err)
		}
		if err = installMenubarService(ctx, d.Setup, "darwin", link, d.UID, out); err != nil {
			return fmt.Errorf("更新已安裝，但無法重啟選單服務：%w", err)
		}
	}
	fmt.Fprintf(out, T_E8_UPDATE_DONE+"\n", m.Version)
	return nil
}

// runUpdate implements `lionkey update` from the CLI.
func runUpdate(args []string, in io.Reader, out io.Writer) error {
	fs := newFlagSet("update")
	forceNow := fs.Bool("now", false, "略過更新觀察期及分批等待")
	if err := fs.Parse(args); err != nil {
		return usageError(err)
	}
	if fs.NArg() != 0 {
		return usageError(errors.New("lionkey update 不接受參數"))
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	p, err := defaultPrompter(in, out)
	if err != nil {
		p = nil
	}
	d := updateDeps{
		GOOS:     runtime.GOOS,
		ForceNow: *forceNow,
		GOARCH:   runtime.GOARCH,
		UID:      os.Getuid(),
		Setup: setupDeps{home: func() string { h, _ := os.UserHomeDir(); return h }(), runCmd: func(ctx context.Context, name string, a ...string) ([]byte, error) {
			return exec.CommandContext(ctx, name, a...).CombinedOutput()
		}},
		Version:  version,
		Prompter: p,
		// stdout only (npm may print warnings on stderr); stderr is appended to the output only on failure.
		RunCmd: func(ctx context.Context, name string, a ...string) ([]byte, error) {
			b, err := exec.CommandContext(ctx, name, a...).Output()
			var ee *exec.ExitError
			if errors.As(err, &ee) {
				b = append(b, ee.Stderr...)
			}
			return b, err
		},
	}
	return updateWith(ctx, d, out)
}

// internalInstallDeps bundles everything internal-install needs.
type internalInstallDeps struct {
	GOOS, Home, Exe, ShimSHA, Version string
	UID                               int
	Setup                             setupDeps
}

// internalInstallWith installs the stable copy and reloads the LaunchAgents.
func internalInstallWith(ctx context.Context, d internalInstallDeps, out io.Writer) error {
	if d.GOOS != "darwin" {
		return nil
	}
	if d.ShimSHA == "" {
		return errors.New("請用 npm 安裝的 lionkey 執行這個指令")
	}
	link, err := installStableCopy(d.Exe, d.Home, d.Version, d.ShimSHA)
	if err != nil {
		return err
	}
	if err := installAgentService(ctx, d.Setup, "darwin", link, d.UID, out); err != nil {
		return err
	}
	if err := installMenubarService(ctx, d.Setup, "darwin", link, d.UID, out); err != nil {
		return err
	}
	printReleaseKeyInfo(out)
	return nil
}

// runInternalInstall implements `lionkey internal-install` from the CLI.
func runInternalInstall(args []string, out io.Writer) error {
	fs := newFlagSet("internal-install")
	if err := fs.Parse(args); err != nil {
		return usageError(err)
	}
	if fs.NArg() != 0 {
		return usageError(errors.New("lionkey internal-install 不接受參數"))
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	exe, err = filepath.EvalSymlinks(exe)
	if err != nil {
		return err
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	d := internalInstallDeps{
		GOOS:    runtime.GOOS,
		Home:    home,
		Exe:     exe,
		ShimSHA: os.Getenv("LIONKEY_SHIM_VERIFIED"),
		Version: version,
		UID:     os.Getuid(),
		Setup: setupDeps{home: home, runCmd: func(ctx context.Context, name string, a ...string) ([]byte, error) {
			return exec.CommandContext(ctx, name, a...).CombinedOutput()
		}},
	}
	return internalInstallWith(context.Background(), d, out)
}
