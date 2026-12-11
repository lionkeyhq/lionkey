package client

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
)

const (
	// DeviceCredentialName is the systemd credential name used for a sealed device record.
	DeviceCredentialName = "lionkey-device"
)

var (
	// ErrReadOnlyKeyStore indicates that a store can load but cannot persist device state.
	ErrReadOnlyKeyStore = errors.New("client: key store is read-only")
)

// CredentialKeyStore loads a device record supplied by systemd in memory.
// The credential file is never written by this store.
type CredentialKeyStore struct {
	Dir string
}

// NewCredentialKeyStore returns a read-only store rooted at a systemd credentials directory.
func NewCredentialKeyStore(dir string) *CredentialKeyStore {
	return &CredentialKeyStore{Dir: dir}
}

// NewKeyStore selects systemd's device credential when available, the macOS login
// keychain on darwin when LIONKEY_HOME is unset, and otherwise device.json.
func NewKeyStore(dir string) KeyStore {
	// A service without LoadCredentialEncrypted=lionkey-device still has a
	// CREDENTIALS_DIRECTORY for its other credentials; only use it when it carries ours.
	if credentialsDir := os.Getenv("CREDENTIALS_DIRECTORY"); credentialsDir != "" {
		if _, err := os.Lstat(filepath.Join(credentialsDir, DeviceCredentialName)); err == nil {
			return NewCredentialKeyStore(credentialsDir)
		}
	}
	if store := selectKeyStore(runtime.GOOS, dir, nil); store != nil {
		return store
	}
	return NewFileKeyStore(dir)
}

// Load reads and validates the device record supplied by systemd.
func (s *CredentialKeyStore) Load() (Device, error) {
	if s == nil || s.Dir == "" {
		return Device{}, ErrInvalidState
	}
	path := filepath.Join(s.Dir, DeviceCredentialName)
	if err := checkSecretFile(path); err != nil {
		return Device{}, localError(err)
	}
	var device Device
	if err := readStrictJSON(path, &device); err != nil {
		return Device{}, localError(errors.New("read device credential"))
	}
	if err := validateDevice(device); err != nil {
		return Device{}, localError(err)
	}
	return device, nil
}

// Save always fails because systemd credentials are read-only to the service.
func (s *CredentialKeyStore) Save(Device) error {
	return ErrReadOnlyKeyStore
}
