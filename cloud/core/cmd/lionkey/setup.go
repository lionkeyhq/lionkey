package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"lionkey.com.tw/core/client"
)

const (
	setupPollInterval = 3 * time.Second
	setupTimeout      = 10 * time.Minute
)

// setupDeps holds everything setup touches outside the lionkey state directory,
// so tests can use fake home directories, PATH lookups and command runners.
type setupDeps struct {
	home         string
	lookPath     func(string) (string, error)
	runCmd       func(ctx context.Context, name string, args ...string) ([]byte, error)
	pollInterval time.Duration
	timeout      time.Duration
	noColor      bool
	// installService installs the background agent (nil: only print how to run it; tests leave it nil).
	installService func(ctx context.Context, out io.Writer) error
}

func defaultSetupDeps() setupDeps {
	home, _ := os.UserHomeDir()
	return setupDeps{
		home:     home,
		lookPath: exec.LookPath,
		runCmd: func(ctx context.Context, name string, args ...string) ([]byte, error) {
			return exec.CommandContext(ctx, name, args...).CombinedOutput()
		},
		pollInterval: setupPollInterval,
		timeout:      setupTimeout,
		noColor:      os.Getenv("NO_COLOR") != "",
		installService: func(ctx context.Context, out io.Writer) error {
			exe, err := os.Executable()
			if err != nil {
				return err
			}
			if resolved, err := filepath.EvalSymlinks(exe); err == nil {
				exe = resolved
			}
			// E2E-8 N3: stable copy (when the npm shim verified this binary) + agent + menu-bar LaunchAgents.
			return installServicesFor(ctx, setupDeps{home: home, runCmd: func(ctx context.Context, name string, args ...string) ([]byte, error) {
				return exec.CommandContext(ctx, name, args...).CombinedOutput()
			}}, runtime.GOOS, exe, os.Getuid(), os.Getenv, out)
		},
	}
}

// setupAgentService installs the background agent unless skipped; a failure only prints how to run it by hand.
func setupAgentService(ctx context.Context, deps setupDeps, skip bool, out io.Writer) {
	if skip || deps.installService == nil {
		fmt.Fprintln(out, "background agent: run `lionkey agent` (or rerun setup without --no-service to install it)")
		return
	}
	if err := deps.installService(ctx, out); err != nil {
		fmt.Fprintf(out, "background agent: not installed (%v); run `lionkey agent` yourself\n", err)
	}
}

func runSetup(args []string, in io.Reader, out, errOut io.Writer) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	err := runSetupWith(ctx, args, in, out, defaultSetupDeps())
	if err == nil {
		printReleaseKeyInfo(out)
	}
	return err
}

func runSetupWith(ctx context.Context, args []string, in io.Reader, out io.Writer, deps setupDeps) error {
	for _, arg := range args {
		if arg == "--confirm" || strings.HasPrefix(arg, "--confirm=") || arg == "-confirm" || strings.HasPrefix(arg, "-confirm=") {
			return usageError(errors.New("為了安全，lionkey 不接受指令裡的確認字。請照新電腦視窗的指示，在視窗裡輸入。"))
		}
	}
	flags := newFlagSet("setup")
	name := flags.String("name", "", "computer name")
	trust := flags.String("trust", "", "sha256 fingerprint of the owner roster signer")
	yes := flags.Bool("yes", false, "register with AI tools without asking")
	api := flags.String("api", "", "Worker API base URL")
	noBrowser := flags.Bool("no-browser", false, "do not open a browser automatically")
	lenientJoin := flags.Bool("lenient-join", false, "allow joining even without a native dialog")
	noService := flags.Bool("no-service", false, "do not install the background agent service")
	pairCode := flags.String("pair-code", "", "pairing code from the existing computer")
	genesisCode := flags.String("genesis-code", "", `"-" reads the activation code from stdin (a code typed on the command line is refused)`)
	genesisCodeFile := flags.String("genesis-code-file", "", "read the activation code from a file only you can read (0600)")
	if err := flags.Parse(args); err != nil {
		return usageError(err)
	}
	if *trust != "" {
		return errors.New(legacyConfigMessage)
	}
	if flags.NArg() != 0 {
		return usageError(errors.New("setup does not take positional arguments"))
	}
	dir, err := stateDir()
	if err != nil {
		return err
	}
	reader := bufio.NewReader(in)

	exists, err := deviceFileExists(dir)
	if err != nil {
		return err
	}
	v3, err := v3Mode(dir)
	if err != nil {
		return err
	}
	if exists && !v3 {
		return errors.New(legacyConfigMessage)
	}
	if exists {
		return setupExistingV3(ctx, dir, out, deps, reader, *yes)
	}

	base := selectAPI(*api, nil)
	c0, err := client.NewClient(base, nil)
	if err != nil {
		return err
	}
	vs, err := c0.GetVault(ctx)
	if err != nil {
		var he *client.HTTPError
		if errors.As(err, &he) && he.StatusCode == 404 {
			return errors.New("找不到保險箱，請確認 --api 網址")
		}
		return err
	}

	machineName := *name
	if machineName == "" {
		machineName = defaultMachineName()
	}
	if !validDeviceName(machineName) {
		return usageError(errors.New("setup --name must be 1-60 letters, digits, spaces or . _ : -"))
	}

	if !vs.Initialized {
		supplied := false
		flags.Visit(func(f *flag.Flag) {
			if f.Name == "genesis-code" || f.Name == "genesis-code-file" {
				supplied = true
			}
		})
		if supplied {
			code, err := readGenesisCodeInput(*genesisCode, *genesisCodeFile, in)
			if err != nil {
				return err
			}
			*genesisCode = code
		}
		var p humanPrompter
		if !supplied {
			p, _ = defaultPrompter(in, out)
		}
		device, ts, err := setupGenesis(ctx, dir, base, machineName, out, deps, *noBrowser, *genesisCode, supplied, p)
		if err != nil {
			return err
		}
		p, perr := defaultPrompter(in, out)
		if perr != nil {
			p = nil
		}
		if err := offerRecoveryKit(ctx, dir, device, *api, ts, p, out); err != nil {
			return err
		}
		setupAgentService(ctx, deps, *noService, out)
		return registerAITools(ctx, reader, out, deps, *yes)
	}

	p, err := defaultPrompter(in, out)
	if err != nil {
		return err
	}
	if err := joinV3(ctx, dir, base, machineName, !*lenientJoin, *pairCode, out, deps, p); err != nil {
		return err
	}
	setupAgentService(ctx, deps, *noService, out)
	return registerAITools(ctx, reader, out, deps, *yes)
}

func defaultMachineName() string {
	host, err := os.Hostname()
	if err != nil || !validDeviceName(host) {
		return "computer"
	}
	return host
}

// registerAITools registers `lionkey mcp` with every installed AI tool, asking first
// unless yes is set. Tools that are not installed are never touched.
func registerAITools(ctx context.Context, in *bufio.Reader, out io.Writer, deps setupDeps, yes bool) error {
	found := false
	ask := func(prompt string) bool {
		if yes {
			return true
		}
		fmt.Fprintf(out, "%s [y/N] ", prompt)
		line, _ := in.ReadString('\n')
		answer := strings.ToLower(strings.TrimSpace(line))
		return answer == "y" || answer == "yes"
	}
	var failures []string

	if _, err := deps.lookPath("claude"); err == nil {
		found = true
		if _, err := deps.runCmd(ctx, "claude", "mcp", "get", "lionkey"); err == nil {
			fmt.Fprintln(out, "Claude Code: lionkey is already registered")
		} else if ask("Register lionkey with Claude Code (claude mcp add --scope user lionkey -- lionkey mcp)?") {
			if output, err := deps.runCmd(ctx, "claude", "mcp", "add", "--scope", "user", "lionkey", "--", "lionkey", "mcp"); err != nil {
				failures = append(failures, "Claude Code")
				fmt.Fprintf(out, "Claude Code: registration failed: %v %s\n", err, strings.TrimSpace(string(output)))
			} else {
				fmt.Fprintln(out, "Claude Code: registered lionkey (user scope)")
			}
		} else {
			fmt.Fprintln(out, "Claude Code: skipped")
		}
	}

	codexDir := filepath.Join(deps.home, ".codex")
	if installed(deps, "codex", codexDir) {
		found = true
		path := filepath.Join(codexDir, "config.toml")
		if codexRegistered(path) {
			fmt.Fprintf(out, "Codex: lionkey is already in %s\n", path)
		} else if ask(fmt.Sprintf("Add [mcp_servers.lionkey] to %s?", path)) {
			if err := addCodexServer(path); err != nil {
				failures = append(failures, "Codex")
				fmt.Fprintf(out, "Codex: registration failed: %v\n", err)
			} else {
				fmt.Fprintf(out, "Codex: added [mcp_servers.lionkey] to %s (backup: %s.bak if the file existed)\n", path, path)
			}
		} else {
			fmt.Fprintln(out, "Codex: skipped")
		}
	}

	cursorDir := filepath.Join(deps.home, ".cursor")
	if installed(deps, "cursor", cursorDir) {
		found = true
		path := filepath.Join(cursorDir, "mcp.json")
		registered, err := cursorRegistered(path)
		switch {
		case err != nil:
			failures = append(failures, "Cursor")
			fmt.Fprintf(out, "Cursor: not touched: %v\n", err)
		case registered:
			fmt.Fprintf(out, "Cursor: lionkey is already in %s\n", path)
		case ask(fmt.Sprintf("Add lionkey to %s?", path)):
			if err := addCursorServer(path); err != nil {
				failures = append(failures, "Cursor")
				fmt.Fprintf(out, "Cursor: registration failed: %v\n", err)
			} else {
				fmt.Fprintf(out, "Cursor: added lionkey to %s (backup: %s.bak if the file existed)\n", path, path)
			}
		default:
			fmt.Fprintln(out, "Cursor: skipped")
		}
	}

	if !found {
		fmt.Fprintln(out, "no supported AI tool found (Claude Code, Codex, Cursor); nothing registered")
	}
	if len(failures) > 0 {
		return fmt.Errorf("could not register with: %s", strings.Join(failures, ", "))
	}
	return nil
}

func installed(deps setupDeps, binary, dir string) bool {
	if _, err := deps.lookPath(binary); err == nil {
		return true
	}
	info, err := os.Stat(dir)
	return err == nil && info.IsDir()
}

const codexHeader = "[mcp_servers.lionkey]"

func codexRegistered(path string) bool {
	data, err := os.ReadFile(path)
	if err != nil {
		return false
	}
	for _, line := range strings.Split(string(data), "\n") {
		if strings.TrimSpace(line) == codexHeader {
			return true
		}
	}
	return false
}

func addCodexServer(path string) error {
	existing, mode, err := readForEdit(path, 0o600)
	if err != nil {
		return err
	}
	if err := backupFile(path, existing, mode); err != nil {
		return err
	}
	var buf bytes.Buffer
	buf.Write(existing)
	if len(existing) > 0 && !bytes.HasSuffix(existing, []byte("\n")) {
		buf.WriteByte('\n')
	}
	if len(existing) > 0 {
		buf.WriteByte('\n')
	}
	buf.WriteString(codexHeader + "\ncommand = \"lionkey\"\nargs = [\"mcp\"]\n")
	return writeFileAtomic(path, buf.Bytes(), mode)
}

func readCursorConfig(path string) (map[string]json.RawMessage, []byte, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return map[string]json.RawMessage{}, nil, nil
	}
	if err != nil {
		return nil, nil, err
	}
	root := map[string]json.RawMessage{}
	if len(bytes.TrimSpace(data)) > 0 {
		if err := json.Unmarshal(data, &root); err != nil || root == nil {
			return nil, nil, fmt.Errorf("%s is not a JSON object; fix it by hand", path)
		}
	}
	return root, data, nil
}

func cursorServers(root map[string]json.RawMessage, path string) (map[string]json.RawMessage, error) {
	servers := map[string]json.RawMessage{}
	if raw, ok := root["mcpServers"]; ok {
		if err := json.Unmarshal(raw, &servers); err != nil || servers == nil {
			return nil, fmt.Errorf("mcpServers in %s is not an object; fix it by hand", path)
		}
	}
	return servers, nil
}

func cursorRegistered(path string) (bool, error) {
	root, _, err := readCursorConfig(path)
	if err != nil {
		return false, err
	}
	servers, err := cursorServers(root, path)
	if err != nil {
		return false, err
	}
	_, ok := servers["lionkey"]
	return ok, nil
}

func addCursorServer(path string) error {
	root, existing, err := readCursorConfig(path)
	if err != nil {
		return err
	}
	servers, err := cursorServers(root, path)
	if err != nil {
		return err
	}
	if _, ok := servers["lionkey"]; ok {
		return nil
	}
	entry, _ := json.Marshal(map[string]any{"command": "lionkey", "args": []string{"mcp"}})
	servers["lionkey"] = entry
	rawServers, err := json.Marshal(servers)
	if err != nil {
		return err
	}
	root["mcpServers"] = rawServers
	encoded, err := json.MarshalIndent(root, "", "  ")
	if err != nil {
		return err
	}
	mode := os.FileMode(0o600)
	if existing != nil {
		if _, m, err := readForEdit(path, 0o600); err == nil {
			mode = m
		}
		if err := backupFile(path, existing, mode); err != nil {
			return err
		}
	}
	return writeFileAtomic(path, append(encoded, '\n'), mode)
}

// readForEdit returns the file content (empty if missing) and its permission bits.
func readForEdit(path string, defaultMode os.FileMode) ([]byte, os.FileMode, error) {
	info, err := os.Stat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, defaultMode, nil
	}
	if err != nil {
		return nil, 0, err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, 0, err
	}
	return data, info.Mode().Perm(), nil
}

func backupFile(path string, content []byte, mode os.FileMode) error {
	if content == nil {
		return nil
	}
	return writeFileAtomic(path+".bak", content, mode)
}

func writeFileAtomic(path string, data []byte, mode os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".lionkey-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name)
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(mode); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(name, path)
}

// readGenesisCodeInput takes the activation code from stdin ("-") or a private file, never from
// the command line itself: argv is visible to other processes and kept in shell history (12/02 review).
func readGenesisCodeInput(flagValue, file string, in io.Reader) (string, error) {
	switch {
	case flagValue != "" && file != "":
		return "", usageError(errors.New("--genesis-code 和 --genesis-code-file 只能擇一"))
	case file != "":
		info, err := os.Stat(file)
		if err != nil {
			return "", usageError(errors.New("讀不到開通碼檔案"))
		}
		if runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
			return "", usageError(errors.New("開通碼檔案只能讓你自己讀取（請先執行 chmod 600）"))
		}
		data, err := os.ReadFile(file)
		if err != nil {
			return "", usageError(errors.New("讀不到開通碼檔案"))
		}
		return strings.TrimSpace(string(data)), nil
	case flagValue == "-":
		line, err := bufio.NewReader(io.LimitReader(in, 4096)).ReadString('\n')
		if err != nil && !errors.Is(err, io.EOF) {
			return "", err
		}
		return strings.TrimSpace(line), nil
	default:
		return "", usageError(errors.New("為了安全，開通碼不能直接寫在指令上。請改用 --genesis-code -（從標準輸入讀）或 --genesis-code-file <檔案>，或不加參數直接執行、依提示輸入"))
	}
}
