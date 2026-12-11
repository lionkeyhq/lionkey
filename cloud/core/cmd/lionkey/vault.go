package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"strconv"
	"strings"
	"syscall"

	core "lionkey.com.tw/core"
	"lionkey.com.tw/core/client"
)

const (
	maxItemVersion        = 1<<53 - 1
	runDisabledErrMessage = "lionkey run 暫時停用：為了不讓 AI 拿到金鑰，接下來會改成「本機代理＋假金鑰」。"
)

type envMapping struct {
	label string
	env   string
}

type childExitError struct {
	code int
}

func (e *childExitError) Error() string {
	return fmt.Sprintf("child exited with status %d", e.code)
}

func normalizeTrustAnchor(value string) (string, error) {
	if value == "" {
		return "", nil
	}
	if len(value) != sha256.Size*2 {
		return "", errors.New("--trust must be a full 64-hex fingerprint")
	}
	decoded, err := hex.DecodeString(value)
	if err != nil || len(decoded) != sha256.Size {
		return "", errors.New("--trust must be a full 64-hex fingerprint")
	}
	return strings.ToLower(value), nil
}

func rosterSignerFingerprint(roster core.Roster) (string, error) {
	public, err := core.DecodeBase64(roster.Signer)
	if err != nil || len(public) != ed25519.PublicKeySize {
		return "", errors.New("invalid roster signer")
	}
	hash := sha256.Sum256(public)
	return hex.EncodeToString(hash[:]), nil
}

func validLabel(value string) bool {
	if len(value) == 0 || len(value) > 128 {
		return false
	}
	if !((value[0] >= 'a' && value[0] <= 'z') || (value[0] >= '0' && value[0] <= '9')) {
		return false
	}
	for i := 1; i < len(value); i++ {
		char := value[i]
		if (char >= 'a' && char <= 'z') || (char >= '0' && char <= '9') || strings.ContainsRune("._:-", rune(char)) {
			continue
		}
		return false
	}
	return true
}

func parseItemVersion(value string) (uint64, error) {
	if value == "" || (len(value) > 1 && value[0] == '0') {
		return 0, client.ErrInvalidState
	}
	version, err := strconv.ParseUint(value, 10, 64)
	if err != nil || version == 0 || version > maxItemVersion {
		return 0, client.ErrInvalidState
	}
	return version, nil
}

func verifyMachineSyncState(state *client.State, device client.Device, sync client.MachineSyncResponse) (core.Roster, error) {
	latest, err := verifyRosterState(state, sync.Rosters)
	if err != nil {
		return core.Roster{}, err
	}
	if _, err := verifyMachineItems(latest, device, sync, state); err != nil {
		return core.Roster{}, err
	}
	return latest, nil
}

func verifyMachineItems(roster core.Roster, device client.Device, sync client.MachineSyncResponse, state *client.State) (map[string]client.MachineItem, error) {
	highest := make(map[string]client.MachineItem)
	for _, item := range sync.Items {
		if !validLabel(item.Label) {
			return nil, &verificationError{err: errors.New("machine sync contained an invalid item label")}
		}
		itemPublic, err := core.DecodeBase64(item.ItemSignedByPub)
		if err != nil || len(itemPublic) != ed25519.PublicKeySize {
			return nil, &verificationError{err: errors.New("machine item signer key is invalid")}
		}
		itemSignature, err := core.DecodeBase64(item.ItemSig)
		if err != nil {
			return nil, &verificationError{err: errors.New("machine item signature is invalid")}
		}
		if err := core.VerifyItemWithRoster(roster, itemPublic, item.ItemID, item.Version, item.Ciphertext, item.Label, itemSignature); err != nil {
			return nil, &verificationError{err: err}
		}
		grantPublic, err := core.DecodeBase64(item.GrantSignedByPub)
		if err != nil || len(grantPublic) != ed25519.PublicKeySize {
			return nil, &verificationError{err: errors.New("machine grant signer key is invalid")}
		}
		grantSignature, err := core.DecodeBase64(item.GrantSig)
		if err != nil {
			return nil, &verificationError{err: errors.New("machine grant signature is invalid")}
		}
		if err := core.VerifyGrantWithRoster(roster, grantPublic, item.ItemID, item.Version, device.DeviceID, item.WrappedDEK, grantSignature); err != nil {
			return nil, &verificationError{err: err}
		}
		version, err := parseItemVersion(item.Version)
		if err != nil {
			return nil, &verificationError{err: errors.New("machine item version is invalid")}
		}
		previous, exists := highest[item.ItemID]
		if !exists {
			highest[item.ItemID] = item
			continue
		}
		previousVersion, previousErr := parseItemVersion(previous.Version)
		if previousErr != nil || version > previousVersion {
			highest[item.ItemID] = item
		}
	}
	for id, item := range highest {
		if err := state.AcceptItemVersion(id, item.Version); err != nil {
			return nil, &verificationError{err: err}
		}
	}
	return highest, nil
}

func readPipedValue(in io.Reader) ([]byte, error) {
	// Terminal input is refused rather than echoed; callers must pipe the value.
	if file, ok := in.(*os.File); ok {
		info, err := file.Stat()
		if err == nil && info.Mode()&os.ModeCharDevice != 0 {
			return nil, usageError(errors.New("stdin is a terminal; pipe the value to lionkey add"))
		}
	}
	value, err := io.ReadAll(in)
	if err != nil {
		return nil, fmt.Errorf("client: read item value: %w", err)
	}
	return value, nil
}

func newItemID() (string, error) {
	raw := make([]byte, 16)
	if _, err := io.ReadFull(rand.Reader, raw); err != nil {
		return "", fmt.Errorf("client: generate item id: %w", err)
	}
	return core.EncodeBase64(raw), nil
}

func zeroBytes(value []byte) {
	for i := range value {
		value[i] = 0
	}
}

func zeroDeviceKeys(keys *core.DeviceKeys) {
	if keys == nil {
		return
	}
	zeroBytes(keys.EncryptionPrivate)
	zeroBytes(keys.EncryptionPublic)
	zeroBytes(keys.SigningPrivate)
	zeroBytes(keys.SigningPublic)
}

func parseRunArgs(args []string) (string, []envMapping, []string, error) {
	separator := -1
	for i, arg := range args {
		if arg == "--" {
			separator = i
			break
		}
	}
	if separator < 0 || separator == len(args)-1 {
		return "", nil, nil, usageError(errors.New("run requires mappings followed by -- COMMAND [ARGS...]"))
	}
	api := ""
	var mappingArgs []string
	for i := 0; i < separator; i++ {
		arg := args[i]
		if arg == "--api" {
			if i+1 >= separator {
				return "", nil, nil, usageError(errors.New("run --api requires a URL"))
			}
			api = args[i+1]
			i++
			continue
		}
		if strings.HasPrefix(arg, "--api=") {
			api = strings.TrimPrefix(arg, "--api=")
			if api == "" {
				return "", nil, nil, usageError(errors.New("run --api requires a URL"))
			}
			continue
		}
		if strings.HasPrefix(arg, "-") {
			return "", nil, nil, usageError(fmt.Errorf("unknown run option %q", arg))
		}
		mappingArgs = append(mappingArgs, arg)
	}
	var mappings []envMapping
	if len(mappingArgs) == 0 {
		var err error
		mappings, err = readRunConfig()
		if err != nil {
			return "", nil, nil, err
		}
	} else {
		for _, value := range mappingArgs {
			mapping, err := parseEnvMapping(value)
			if err != nil {
				return "", nil, nil, err
			}
			mappings = append(mappings, mapping)
		}
	}
	return api, mappings, args[separator+1:], nil
}

func parseEnvMapping(value string) (envMapping, error) {
	label, env, ok := strings.Cut(value, "=")
	if !ok || !validLabel(label) || !validEnvName(env) {
		return envMapping{}, usageError(errors.New("run mappings must be LABEL=ENV"))
	}
	return envMapping{label: label, env: env}, nil
}

func validEnvName(value string) bool {
	return value != "" && !strings.ContainsAny(value, "=\x00")
}

func readRunConfig() ([]envMapping, error) {
	data, err := os.ReadFile("lionkey.json")
	if err != nil {
		return nil, fmt.Errorf("%w: read lionkey.json: %v", client.ErrInvalidState, err)
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	var config struct {
		Env map[string]string `json:"env"`
	}
	if err := decoder.Decode(&config); err != nil {
		return nil, usageError(fmt.Errorf("invalid lionkey.json: %w", err))
	}
	var extra any
	if err := decoder.Decode(&extra); err != io.EOF {
		if err == nil {
			return nil, usageError(errors.New("invalid lionkey.json: trailing JSON value"))
		}
		return nil, usageError(fmt.Errorf("invalid lionkey.json: %w", err))
	}
	if config.Env == nil {
		return nil, usageError(errors.New("lionkey.json is missing env"))
	}
	mappings := make([]envMapping, 0, len(config.Env))
	for env, label := range config.Env {
		if !validEnvName(env) || !validLabel(label) {
			return nil, usageError(errors.New("lionkey.json contains an invalid env mapping"))
		}
		mappings = append(mappings, envMapping{label: label, env: env})
	}
	return mappings, nil
}

func checkMappingNames(mappings []envMapping) error {
	seen := make(map[string]bool, len(mappings))
	for _, mapping := range mappings {
		if seen[mapping.env] {
			return usageError(fmt.Errorf("environment variable %q is mapped more than once", mapping.env))
		}
		seen[mapping.env] = true
	}
	return nil
}

func runCommand(args []string, in io.Reader, out, errOut io.Writer) error {
	for _, arg := range args {
		if arg == "--" {
			break
		}
		if arg == "--check" {
			return runProxyCheck(args, out)
		}
	}
	for _, arg := range args {
		if arg == "--" {
			break
		}
		if arg == "--proxy" {
			return runProxyCommand(args, in, out, errOut)
		}
		if arg == "--unprotected" {
			return runUnprotectedCommand(args, in, out, errOut)
		}
	}
	return usageError(errors.New(runDisabledErrMessage))
}

// loadRunValues verifies the vault state and returns the decrypted value of each
// mapping keyed by environment variable name. The caller must zero the values.
func loadRunValues(mappings []envMapping, api string) (map[string][]byte, error) {
	dir, err := stateDir()
	if err != nil {
		return nil, err
	}
	device, err := client.NewKeyStore(dir).Load()
	if err != nil {
		return nil, err
	}
	if v3, err := v3Mode(dir); err != nil {
		return nil, err
	} else if v3 {
		if device.Kind != "machine" {
			return nil, &verificationError{err: errors.New("device kind is invalid")}
		}
		return loadRunValuesV3(context.Background(), dir, device, api, mappings)
	}
	return nil, errors.New(legacyConfigMessage)
}

func runChild(command []string, in io.Reader, out, errOut io.Writer, values map[string][]byte) error {
	if len(command) == 0 || command[0] == "" {
		return usageError(errors.New("run requires COMMAND"))
	}
	environment := os.Environ()
	filtered := make([]string, 0, len(environment)+len(values))
	for _, entry := range environment {
		name, _, ok := strings.Cut(entry, "=")
		if ok {
			if _, replace := values[name]; replace {
				continue
			}
		}
		filtered = append(filtered, entry)
	}
	for name, value := range values {
		if bytes.IndexByte(value, 0) >= 0 {
			return &verificationError{err: errors.New("item value cannot be placed in an environment variable")}
		}
		filtered = append(filtered, name+"="+string(value))
	}
	commandProcess := exec.Command(command[0], command[1:]...)
	commandProcess.Env = filtered
	commandProcess.Stdin = in
	commandProcess.Stdout = out
	commandProcess.Stderr = errOut
	if err := commandProcess.Start(); err != nil {
		return fmt.Errorf("client: start command: %w", err)
	}
	signals := make(chan os.Signal, 2)
	signal.Notify(signals, os.Interrupt, syscall.SIGTERM)
	done := make(chan struct{})
	go func() {
		select {
		case received := <-signals:
			_ = commandProcess.Process.Signal(received)
		case <-done:
		}
	}()
	err := commandProcess.Wait()
	signal.Stop(signals)
	close(done)
	if err == nil {
		return nil
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		code := exitErr.ProcessState.ExitCode()
		if code < 0 {
			code = 128
		}
		return &childExitError{code: code}
	}
	return fmt.Errorf("client: wait for command: %w", err)
}
