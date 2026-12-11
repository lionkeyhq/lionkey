package client

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCredentialKeyStoreLoadsSystemdCredential(t *testing.T) {
	credentialDir := t.TempDir()
	device := testDevice(t)
	data, err := json.Marshal(device)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(credentialDir, DeviceCredentialName)
	if err := os.WriteFile(path, data, 0o400); err != nil {
		t.Fatal(err)
	}

	store := NewCredentialKeyStore(credentialDir)
	got, err := store.Load()
	if err != nil {
		t.Fatal(err)
	}
	if got != device {
		t.Fatalf("credential device mismatch: got %q", got.DeviceID)
	}
	if err := store.Save(device); !errors.Is(err, ErrReadOnlyKeyStore) {
		t.Fatalf("credential store save error = %v, want ErrReadOnlyKeyStore", err)
	}
}

func TestNewKeyStoreUsesCredentialDirectory(t *testing.T) {
	credentialDir := t.TempDir()
	device := testDevice(t)
	data, err := json.Marshal(device)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(credentialDir, DeviceCredentialName), data, 0o400); err != nil {
		t.Fatal(err)
	}
	plainDir := filepath.Join(t.TempDir(), "device")
	if err := NewFileKeyStore(plainDir).Save(device); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CREDENTIALS_DIRECTORY", credentialDir)

	got, err := NewKeyStore(plainDir).Load()
	if err != nil {
		t.Fatal(err)
	}
	if got.DeviceID != device.DeviceID {
		t.Fatalf("selected key store returned device %q", got.DeviceID)
	}
}

func TestCredentialKeyStoreRejectsSymlinkAndUnknownFields(t *testing.T) {
	credentialDir := t.TempDir()
	path := filepath.Join(credentialDir, DeviceCredentialName)
	if err := os.WriteFile(path, []byte(`{"device_id":"x","extra":true}`), 0o400); err != nil {
		t.Fatal(err)
	}
	if _, err := NewCredentialKeyStore(credentialDir).Load(); err == nil {
		t.Fatal("unknown credential field was accepted")
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	plain := filepath.Join(credentialDir, "plain-device.json")
	if err := os.WriteFile(plain, []byte("not a device"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(plain, path); err != nil {
		t.Fatal(err)
	}
	if _, err := NewCredentialKeyStore(credentialDir).Load(); err == nil {
		t.Fatal("symlink credential was accepted")
	}
}

func TestCredentialKeyStoreNeverStoresPlaintextInErrors(t *testing.T) {
	credentialDir := t.TempDir()
	secret := []byte("private-key-material")
	if err := os.WriteFile(filepath.Join(credentialDir, DeviceCredentialName), secret, 0o400); err != nil {
		t.Fatal(err)
	}
	_, err := NewCredentialKeyStore(credentialDir).Load()
	if err == nil || bytes.Contains([]byte(err.Error()), secret) {
		t.Fatalf("credential error leaked input: %v", err)
	}
}

type fakeRunner struct {
	calls  [][]string
	stdins []string
	stdout string
	code   int
}

func (f *fakeRunner) Run(_ context.Context, argv []string, stdin []byte) ([]byte, int, error) {
	f.calls = append(f.calls, append([]string(nil), argv...))
	f.stdins = append(f.stdins, string(stdin))
	return []byte(f.stdout), f.code, nil
}

func TestKeychainKeyStoreSaveKeepsSecretOutOfArgv(t *testing.T) {
	device := testDevice(t)
	runner := &fakeRunner{}
	store := &KeychainKeyStore{Runner: runner}
	if err := store.Save(device); err != nil {
		t.Fatal(err)
	}
	if len(runner.calls) != 1 {
		t.Fatalf("calls: %v", runner.calls)
	}
	if got := strings.Join(runner.calls[0], " "); got != "/usr/bin/security -i" {
		t.Fatalf("argv = %q", got)
	}
	for _, secret := range []string{device.SigningSeed, device.EncryptionPrivate} {
		for _, arg := range runner.calls[0] {
			if strings.Contains(arg, secret) {
				t.Fatal("secret in argv")
			}
		}
		if strings.Contains(runner.stdins[0], secret) {
			t.Fatal("secret stored unencoded in stdin command") // it must be wrapped (base64 of JSON)
		}
	}
	line := runner.stdins[0]
	if !strings.HasPrefix(line, "add-generic-password -U -s lionkey -a device -w ") || !strings.HasSuffix(line, "\n") || strings.Count(line, "\n") != 1 || strings.Contains(strings.TrimSuffix(line, "\n")[len("add-generic-password -U -s lionkey -a device -w "):], " ") {
		t.Fatalf("unexpected command line shape: %q", line)
	}

	// round trip: Load decodes what Save wrote
	encoded := strings.TrimSpace(strings.TrimPrefix(line, "add-generic-password -U -s lionkey -a device -w "))
	load := &fakeRunner{stdout: encoded + "\n"}
	got, err := (&KeychainKeyStore{Runner: load}).Load()
	if err != nil || got != device {
		t.Fatalf("load: %v", err)
	}
	if want := "/usr/bin/security find-generic-password -s lionkey -a device -w"; strings.Join(load.calls[0], " ") != want {
		t.Fatalf("load argv = %v", load.calls[0])
	}
}

func TestKeychainKeyStoreLoadMissingItem(t *testing.T) {
	_, err := (&KeychainKeyStore{Runner: &fakeRunner{code: 44}}).Load()
	if !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("err = %v", err)
	}
	if _, err := (&KeychainKeyStore{Runner: &fakeRunner{code: 1}}).Load(); err == nil {
		t.Fatal("nonzero exit accepted")
	}
}

func TestSelectKeyStoreOnlyOnDarwinWithoutHome(t *testing.T) {
	t.Setenv("LIONKEY_HOME", "")
	if !UsesKeychain(selectKeyStore("darwin", "dir", &fakeRunner{})) {
		t.Fatal("darwin without LIONKEY_HOME should use the keychain")
	}
	if selectKeyStore("linux", "dir", nil) != nil {
		t.Fatal("linux must not use the keychain")
	}
	t.Setenv("LIONKEY_HOME", t.TempDir())
	if selectKeyStore("darwin", "dir", nil) != nil {
		t.Fatal("LIONKEY_HOME must select the file store")
	}
}

func TestKeychainKeyStoreDelete(t *testing.T) {
	for _, tc := range []struct {
		code    int
		wantErr bool
	}{{0, false}, {keychainItemNotFound, false}, {1, true}} {
		runner := &fakeRunner{code: tc.code}
		err := (&KeychainKeyStore{Runner: runner}).Delete()
		if (err != nil) != tc.wantErr {
			t.Fatalf("code %d: err = %v", tc.code, err)
		}
		if got := strings.Join(runner.calls[0], " "); got != "/usr/bin/security delete-generic-password -s lionkey -a device" {
			t.Fatalf("argv = %q", got)
		}
	}
}
