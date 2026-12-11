package main

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"unicode"

	core "lionkey.com.tw/core"
	"lionkey.com.tw/core/client"
)

const legacyConfigMessage = "這台電腦的 lionkey 設定是舊版，請執行 lionkey setup 重新加入"

const (
	exitOK           = 0
	exitUsage        = 1
	exitServer       = 2
	exitLocal        = 3
	exitVerification = 4
)

type cliError struct {
	code int
	err  error
}

func (e *cliError) Error() string { return e.err.Error() }
func (e *cliError) Unwrap() error { return e.err }

type verificationError struct {
	err error
}

func (e *verificationError) Error() string { return "verification failed: " + e.err.Error() }
func (e *verificationError) Unwrap() error { return e.err }

// Run executes lionkey with injectable standard streams and returns its exit code.
func Run(args []string, in io.Reader, out, errOut io.Writer) int {
	// Check persisted retirement before dispatching any command.
	if dir, err := stateDir(); err == nil {
		state, loadErr := client.NewFileStateStore(dir).Load()
		if loadErr == nil && state.Join != nil && state.Join.ConfirmPending {
			if err := retryPendingConfirm(dir); err != nil {
				fmt.Fprintln(errOut, err)
				return exitVerification
			}
			fmt.Fprintln(out, "這台電腦已加入 lionkey。")
			return 0
		}
		if loadErr == nil && state.Join != nil && state.Join.RetirePending {
			if err := retryPendingRetire(dir, out); err != nil {
				fmt.Fprintln(errOut, retirePendingMessage)
				return exitVerification
			}
		}
	}
	if !allowTestAPI && (len(args) == 0 || args[0] != "get") {
		// C3b: the production build only ever talks to the lionkey API; an override is refused, not offered.
		if err := rejectAPIOverride(args, os.Getenv("LIONKEY_API")); err != nil {
			fmt.Fprintf(errOut, "error: %v\n", err)
			return classifyError(err)
		}
	}
	if len(args) == 0 {
		// E2E-8 N3: a bare `lionkey` on a computer without a device (and with a person at it) starts setup.
		if handled, code := runFirstRun(in, out, errOut); handled {
			return code
		}
		fmt.Fprintln(errOut, "usage: lionkey <setup|status|whoami|dashboard|add|allow|run|ai|ai-add|tier|unmount|session|scan|mcp|agent|add-computer|remove-computer|recovery-kit|recovery-card|recover|recovery|reset|sync|update|seal-device|enroll|--version> [options]")
		return exitUsage
	}
	var err error
	switch args[0] {
	case "enroll":
		err = usageError(errors.New(legacyConfigMessage))
	case "setup":
		err = runSetup(args[1:], in, out, errOut)
	case "mcp":
		err = runMCP(args[1:], in, out, errOut)
	case "status":
		err = runStatus(args[1:], out)
	case "sync":
		err = runSync(args[1:], out, errOut)
	case "seal-device":
		err = runSealDevice(args[1:], out)
	case "add":
		err = runAddDispatch(args[1:], in, out)
	case "allow":
		err = runAllow(args[1:], out)
	case "agent":
		err = runAgent(args[1:], in, out, errOut)
	case "add-computer":
		err = runAddComputer(args[1:], in, out)
	case "recovery-kit":
		err = runRecoveryKit(args[1:], in, out)
	case "recovery-card":
		err = runRecoveryCard(args[1:], in, out)
	case "recover":
		err = runRecover(args[1:], in, out)
	case "recovery":
		err = runRecovery(args[1:], in, out)
	case "whoami":
		err = runWhoami(args[1:], out)
	case "remove-computer":
		err = runRemoveComputer(args[1:], out)
	case "reset":
		err = runReset(args[1:], in, out)
	case "run":
		err = runCommand(args[1:], in, out, errOut)
	case "ai":
		err = runAICommand(args[1:], in, out, errOut)
	case "ai-add":
		err = runAIAdd(args[1:], out, errOut)
	case "tier":
		err = runTier(args[1:], out)
	case "unmount":
		err = runUnmount(args[1:], out)
	case "session":
		err = runSession(args[1:], out)
	case "scan":
		err = runScan(args[1:], os.Stdin, out)
	case "version", "--version":
		fmt.Fprintln(out, "lionkey "+version)
		return exitOK
	case "dashboard":
		err = runDashboard(args[1:], out)
	case "menubar":
		err = runMenubar(args[1:], out, errOut)
	case "update":
		err = runUpdate(args[1:], in, out)
	case "internal-install":
		err = runInternalInstall(args[1:], out)
	case "help", "--help", "-h":
		fmt.Fprintln(errOut, "usage: lionkey <setup|status|whoami|dashboard|add|allow|run|ai|ai-add|tier|unmount|session|scan|mcp|agent|add-computer|remove-computer|recovery-kit|recovery-card|recover|recovery|reset|sync|update|seal-device|enroll|--version> [options]")
		return exitUsage
	default:
		fmt.Fprintf(errOut, "usage: unknown command %q\n", args[0])
		if args[0] == "get" {
			fmt.Fprintln(errOut, "lionkey 不會把金鑰值顯示出來；需要時請到供應商重新產生。")
		}
		return exitUsage
	}
	if err == nil {
		return exitOK
	}
	var childErr *childExitError
	if errors.As(err, &childErr) {
		return childErr.code
	}
	fmt.Fprintf(errOut, "error: %v\n", err)
	return classifyError(err)
}

func main() {
	os.Exit(Run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func runStatus(args []string, out io.Writer) error {
	flags := newFlagSet("status")
	flags.String("api", "", "Worker API base URL")
	if err := flags.Parse(args); err != nil {
		return usageError(err)
	}
	if flags.NArg() != 0 {
		return usageError(errors.New("status does not take positional arguments"))
	}
	dir, err := stateDir()
	if err != nil {
		return err
	}
	if v3, err := v3Mode(dir); err != nil {
		return err
	} else if v3 {
		return runStatusV3(args, out)
	}
	return errors.New(legacyConfigMessage)
}

func verifiedLatestRoster(state client.State, rosters []core.Roster) (uint64, error) {
	latest, err := verifyRosterState(&state, rosters)
	if err != nil {
		return 0, err
	}
	return latest.Version, nil
}

func verifyRosterState(state *client.State, rosters []core.Roster) (core.Roster, error) {
	if state == nil || len(rosters) == 0 {
		return core.Roster{}, &verificationError{err: errors.New("missing roster response")}
	}
	start := 0
	if state.PinnedRoster.Version == 0 {
		if rosters[0].Version != 1 {
			return core.Roster{}, &verificationError{err: errors.New("first roster response is not a genesis roster")}
		}
		if err := core.VerifyPinnedRoster(rosters[0]); err != nil {
			return core.Roster{}, &verificationError{err: err}
		}
		fingerprint, err := rosterSignerFingerprint(rosters[0])
		if err != nil {
			return core.Roster{}, &verificationError{err: errors.New("genesis roster signer is invalid")}
		}
		if state.TrustAnchor == "" && !state.TrustOnFirstUse {
			return core.Roster{}, &verificationError{err: errors.New("no trust anchor; enroll with --trust or --trust-on-first-use")}
		}
		if state.TrustAnchor != "" && state.TrustAnchor != fingerprint {
			return core.Roster{}, &verificationError{err: errors.New("genesis roster signer does not match the trust anchor")}
		}
		state.PinnedRoster = rosters[0]
		start = 1 // the genesis roster just pinned is not part of the chain that follows it
	} else if rosters[0].Version == state.PinnedRoster.Version {
		if !reflect.DeepEqual(rosters[0], state.PinnedRoster) {
			return core.Roster{}, &verificationError{err: errors.New("pinned roster changed")}
		}
		start = 1
	}
	if state.TrustAnchor != "" {
		fingerprint, err := rosterSignerFingerprint(state.PinnedRoster)
		if err != nil || fingerprint != state.TrustAnchor {
			return core.Roster{}, &verificationError{err: errors.New("pinned roster signer does not match the trust anchor")}
		}
	}
	if err := core.VerifyRosterChain(state.PinnedRoster, rosters[start:]); err != nil {
		return core.Roster{}, &verificationError{err: err}
	}
	latest := state.PinnedRoster
	if len(rosters) > start {
		latest = rosters[len(rosters)-1]
	}
	if latest.Version < state.RosterVersion {
		return core.Roster{}, client.ErrRollback{Resource: "roster", Accepted: state.RosterVersion, Received: latest.Version}
	}
	if err := state.AcceptRoster(latest.Version); err != nil {
		return core.Roster{}, err
	}
	return latest, nil
}

func fingerprint(encoded string) (string, error) {
	public, err := core.DecodeBase64(encoded)
	if err != nil || len(public) != 32 {
		return "", errors.New("invalid public key")
	}
	hash := sha256.Sum256(public)
	return hex.EncodeToString(hash[:8]), nil
}

func stateDir() (string, error) {
	dir, err := client.DefaultStateDir()
	if err != nil {
		return "", err
	}
	if dir == "" {
		return "", client.ErrInvalidState
	}
	return dir, nil
}

func loadOptionalState(dir string) (client.State, error) {
	state, err := client.NewFileStateStore(dir).Load()
	if err == nil {
		return state, nil
	}
	if errors.Is(err, os.ErrNotExist) {
		return client.NewState(core.Roster{}), nil
	}
	return client.State{}, err
}

// saveDevice stores a newly created device record: in the macOS keychain when that
// store is selected, otherwise in device.json.
func saveDevice(dir string, device client.Device) error {
	if store := client.NewKeyStore(dir); client.UsesKeychain(store) {
		return store.Save(device)
	}
	return client.NewFileKeyStore(dir).Save(device)
}

func deviceFileExists(dir string) (bool, error) {
	if store := client.NewKeyStore(dir); client.UsesKeychain(store) {
		if _, err := store.Load(); err == nil {
			return true, nil
		}
	}
	_, err := os.Lstat(filepath.Join(dir, client.DeviceFileName))
	if err == nil {
		return true, nil
	}
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	return false, fmt.Errorf("%w: inspect device state: %v", client.ErrInvalidState, err)
}

func newDeviceID() (string, error) {
	raw := make([]byte, 16)
	if _, err := io.ReadFull(rand.Reader, raw); err != nil {
		return "", fmt.Errorf("client: generate device id: %w", err)
	}
	return core.EncodeBase64(raw), nil
}

func validDeviceName(value string) bool {
	runes := []rune(value)
	if len(runes) == 0 || len(runes) > 60 {
		return false
	}
	for _, r := range runes {
		if unicode.IsLetter(r) || unicode.IsNumber(r) || strings.ContainsRune(" ._:-", r) {
			continue
		}
		return false
	}
	return true
}

var tenantAPIURL = regexp.MustCompile(`^https://[a-z0-9][a-z0-9-]{1,18}[a-z0-9]-api\.lionkey\.com\.tw/?$`)

// rejectAPIOverride permits only the production and tenant API hosts in production builds.
func rejectAPIOverride(args []string, env string) error {
	override := env
	for i := 1; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			break
		}
		if arg == "--api" || arg == "-api" {
			if i+1 < len(args) {
				i++
				if args[i] != "" {
					override = args[i]
				}
			}
		} else if strings.HasPrefix(arg, "--api=") || strings.HasPrefix(arg, "-api=") {
			value := strings.SplitN(arg, "=", 2)[1]
			if value != "" {
				override = value
			}
		}
	}
	if override == "" || override == client.DefaultAPIBase || tenantAPIURL.MatchString(override) {
		return nil
	}
	u, err := url.Parse(override)
	if err != nil || u.Hostname() == "" || u.User != nil {
		return errors.New("invalid API override")
	}
	return fmt.Errorf("正式版只會連到 lionkey 的伺服器，不能改連 %s", u.Host)
}

func selectAPI(explicit string, device *client.Device) string {
	if !allowTestAPI {
		if explicit != "" {
			if tenantAPIURL.MatchString(explicit) {
				return explicit
			}
			return client.DefaultAPIBase
		}
		if value := os.Getenv("LIONKEY_API"); value != "" {
			if tenantAPIURL.MatchString(value) {
				return value
			}
			return client.DefaultAPIBase
		}
		if device != nil && tenantAPIURL.MatchString(device.API) {
			return device.API
		}
		return client.DefaultAPIBase
	}
	if explicit != "" {
		return explicit
	}
	if value := os.Getenv("LIONKEY_API"); value != "" {
		return value
	}
	if device != nil && device.API != "" {
		return device.API
	}
	return client.DefaultAPIBase
}

func newFlagSet(name string) *flag.FlagSet {
	flags := flag.NewFlagSet(name, flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	return flags
}

func moveKnownFlagsFirst(args []string, valueFlags map[string]bool) []string {
	var flags, positional []string
	for i := 0; i < len(args); i++ {
		arg := args[i]
		name := arg
		if index := strings.IndexByte(arg, '='); index >= 0 {
			name = arg[:index]
		}
		if _, ok := valueFlags[name]; !ok {
			positional = append(positional, arg)
			continue
		}
		flags = append(flags, arg)
		if valueFlags[name] && !strings.Contains(arg, "=") && i+1 < len(args) {
			i++
			flags = append(flags, args[i])
		}
	}
	return append(flags, positional...)
}

func usageError(err error) error { return &cliError{code: exitUsage, err: err} }

func classifyError(err error) int {
	var commandErr *cliError
	if errors.As(err, &commandErr) {
		return commandErr.code
	}
	var rollback client.ErrRollback
	if errors.As(err, &rollback) {
		return exitVerification
	}
	var verification *verificationError
	if errors.As(err, &verification) {
		return exitVerification
	}
	if errors.Is(err, client.ErrInsecureAPI) {
		return exitUsage
	}
	if errors.Is(err, client.ErrInvalidAPI) {
		return exitUsage
	}
	if errors.Is(err, client.ErrInvalidState) || errors.Is(err, client.ErrInsecurePermissions) || errors.Is(err, client.ErrMissingStepUp) || errors.Is(err, os.ErrNotExist) {
		return exitLocal
	}
	var httpErr *client.HTTPError
	if errors.As(err, &httpErr) {
		return exitServer
	}
	return exitServer
}

func isUnauthorized(err error) bool {
	var httpErr *client.HTTPError
	return errors.As(err, &httpErr) && httpErr.StatusCode == http.StatusUnauthorized
}

// runAddDispatch runs the lk3 `add` on a v3 machine; without lk3 setup it asks for lionkey setup.
func runAddDispatch(args []string, in io.Reader, out io.Writer) error {
	if dir, err := stateDir(); err == nil {
		if v3, err := v3Mode(dir); err != nil {
			return err
		} else if v3 {
			return runAddV3(args, in, out)
		}
	}
	return usageError(errors.New("這台電腦還沒有設定 lionkey，請先執行 lionkey setup"))
}
