package client

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"

	core "lionkey.com.tw/core"
)

const (
	// SecurityBinary is the macOS keychain tool.
	SecurityBinary = "/usr/bin/security"
	// KeychainService and KeychainAccount name the generic-password item holding device.json.
	KeychainService = "lionkey"
	KeychainAccount = "device"

	keychainItemNotFound = 44 // exit status of `security` when the item does not exist
)

// CommandRunner runs one command and returns its stdout and exit status.
// A non-nil error means the command could not be run at all.
type CommandRunner interface {
	Run(ctx context.Context, argv []string, stdin []byte) (stdout []byte, exitCode int, err error)
}

type execRunner struct{}

func (execRunner) Run(ctx context.Context, argv []string, stdin []byte) ([]byte, int, error) {
	if len(argv) == 0 {
		return nil, 0, ErrInvalidState
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	command := exec.CommandContext(ctx, argv[0], argv[1:]...)
	command.Stdin = bytes.NewReader(stdin)
	var stdout bytes.Buffer
	command.Stdout = &stdout
	err := command.Run()
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		return stdout.Bytes(), exit.ExitCode(), nil
	}
	if err != nil {
		return nil, 0, err
	}
	return stdout.Bytes(), 0, nil
}

// KeychainKeyStore keeps the device record in the macOS login keychain.
//
// The secret never appears in argv: `security -i` reads its commands from stdin, and
// the record is stored as base64url text (no spaces or quotes) inside the
// `add-generic-password -U ... -w <text>` line written to that stdin. (`security
// add-generic-password -w -` would store a literal "-", and a bare `-w` prompts on
// the terminal, so neither can be driven non-interactively.)
type KeychainKeyStore struct {
	Runner  CommandRunner
	Binary  string
	Service string
	Account string
}

// NewKeychainKeyStore returns a store using the real /usr/bin/security.
func NewKeychainKeyStore() *KeychainKeyStore {
	return &KeychainKeyStore{Runner: execRunner{}, Binary: SecurityBinary, Service: KeychainService, Account: KeychainAccount}
}

func (s *KeychainKeyStore) fill() (CommandRunner, string, string, string) {
	runner, binary, service, account := s.Runner, s.Binary, s.Service, s.Account
	if runner == nil {
		runner = execRunner{}
	}
	if binary == "" {
		binary = SecurityBinary
	}
	if service == "" {
		service = KeychainService
	}
	if account == "" {
		account = KeychainAccount
	}
	return runner, binary, service, account
}

// Load reads and validates the device record from the keychain.
func (s *KeychainKeyStore) Load() (Device, error) {
	runner, binary, service, account := s.fill()
	stdout, code, err := runner.Run(context.Background(), []string{binary, "find-generic-password", "-s", service, "-a", account, "-w"}, nil)
	if err != nil {
		return Device{}, localError(errors.New("run security"))
	}
	if code == keychainItemNotFound {
		return Device{}, localError(os.ErrNotExist)
	}
	if code != 0 {
		return Device{}, localError(fmt.Errorf("security find-generic-password exited %d", code))
	}
	text := strings.TrimSpace(string(stdout))
	raw, decodeErr := core.DecodeBase64(text)
	if decodeErr != nil {
		raw = []byte(text) // tolerate a record stored as plain JSON
	}
	var device Device
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&device); err != nil {
		return Device{}, localError(errors.New("read device record from keychain"))
	}
	if err := validateDevice(device); err != nil {
		return Device{}, localError(err)
	}
	return device, nil
}

// Save stores the device record, replacing an existing item.
func (s *KeychainKeyStore) Save(device Device) error {
	if err := validateDevice(device); err != nil {
		return err
	}
	runner, binary, service, account := s.fill()
	data, err := json.Marshal(device)
	if err != nil {
		return localError(errors.New("encode device record"))
	}
	line := "add-generic-password -U -s " + service + " -a " + account + " -w " + core.EncodeBase64(data) + "\n"
	_, code, err := runner.Run(context.Background(), []string{binary, "-i"}, []byte(line))
	if err != nil {
		return localError(errors.New("run security"))
	}
	if code != 0 {
		return localError(fmt.Errorf("security add-generic-password exited %d", code))
	}
	return nil
}

// Delete removes the device record from the keychain; a missing item is not an error.
func (s *KeychainKeyStore) Delete() error {
	runner, binary, service, account := s.fill()
	_, code, err := runner.Run(context.Background(), []string{binary, "delete-generic-password", "-s", service, "-a", account}, nil)
	if err != nil {
		return localError(errors.New("run security"))
	}
	if code == 0 || code == keychainItemNotFound {
		return nil
	}
	return localError(fmt.Errorf("security delete-generic-password exited %d", code))
}

func selectKeyStore(goos, dir string, runner CommandRunner) KeyStore {
	if goos == "darwin" && os.Getenv("LIONKEY_HOME") == "" {
		return &KeychainKeyStore{Runner: runner}
	}
	return nil
}

// UsesKeychain reports whether store is the macOS keychain store.
func UsesKeychain(store KeyStore) bool {
	_, ok := store.(*KeychainKeyStore)
	return ok
}
