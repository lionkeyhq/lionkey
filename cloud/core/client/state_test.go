package client

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	core "lionkey.com.tw/core"
)

func testDevice(t *testing.T) Device {
	t.Helper()
	keys, err := core.GenerateDeviceKeys(bytes.NewReader(bytes.Repeat([]byte{7}, 64)))
	if err != nil {
		t.Fatal(err)
	}
	device, err := NewDevice("device-1", "machine", "host", "https://api.example", keys)
	if err != nil {
		t.Fatal(err)
	}
	return device
}

func TestFileKeyStoreRoundTripAndPermissions(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "lionkey")
	store := NewFileKeyStore(dir)
	want := testDevice(t)
	if err := store.Save(want); err != nil {
		t.Fatal(err)
	}
	got, err := store.Load()
	if err != nil {
		t.Fatal(err)
	}
	if got != want {
		t.Fatalf("device mismatch for id %q", want.DeviceID)
	}
	if runtime.GOOS != "windows" {
		for _, path := range []string{dir, filepath.Join(dir, DeviceFileName)} {
			info, err := os.Stat(path)
			if err != nil {
				t.Fatal(err)
			}
			expected := os.FileMode(0o700)
			if path != dir {
				expected = 0o600
			}
			if info.Mode().Perm() != expected {
				t.Fatalf("unexpected permissions for %s: %o", path, info.Mode().Perm())
			}
		}
	}
}

func TestFileKeyStoreRejectsAccessibleDirectoryAndFile(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX permission checks are not used on Windows")
	}
	dir := filepath.Join(t.TempDir(), "lionkey")
	store := NewFileKeyStore(dir)
	if err := store.Save(testDevice(t)); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Load(); err == nil {
		t.Fatal("permissive directory was accepted")
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(dir, DeviceFileName), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Load(); err == nil {
		t.Fatal("permissive secret file was accepted")
	}
}

func TestStateMovesOnlyForward(t *testing.T) {
	keys, err := core.GenerateDeviceKeys(bytes.NewReader(bytes.Repeat([]byte{3}, 64)))
	if err != nil {
		t.Fatal(err)
	}
	roster, err := core.NewGenesisRoster(keys.SigningPrivate)
	if err != nil {
		t.Fatal(err)
	}
	state := NewState(roster)
	if err := state.AcceptRoster(2); err != nil {
		t.Fatal(err)
	}
	if err := state.AcceptRoster(1); err == nil {
		t.Fatal("roster rollback was accepted")
	} else {
		var rollback ErrRollback
		if !errors.As(err, &rollback) {
			t.Fatalf("wrong error type: %T", err)
		}
	}
	if err := state.AcceptItemVersion("item-1", "2"); err != nil {
		t.Fatal(err)
	}
	if err := state.AcceptItemVersion("item-1", "1"); err == nil {
		t.Fatal("item rollback was accepted")
	} else {
		var rollback ErrRollback
		if !errors.As(err, &rollback) {
			t.Fatalf("wrong error type: %T", err)
		}
	}
	if err := state.AcceptItemVersion("item-1", "2"); err != nil {
		t.Fatalf("equal item version should be idempotent: %v", err)
	}
}

func TestFileStateStoreUsesAtomicStrictJSON(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "lionkey")
	store := NewFileStateStore(dir)
	state := State{RosterVersion: 0, Items: map[string]string{}}
	if err := store.Save(state); err != nil {
		t.Fatal(err)
	}
	got, err := store.Load()
	if err != nil {
		t.Fatal(err)
	}
	if got.RosterVersion != 0 || len(got.Items) != 0 {
		t.Fatalf("unexpected state: %#v", got)
	}
	if err := os.WriteFile(filepath.Join(dir, StateFileName), []byte(`{"roster_version":0,"pinned_roster":{},"items":{},"extra":true}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Load(); err == nil {
		t.Fatal("unknown state field was accepted")
	}
}

func TestFileStateStoreDoesNotPersistAnOlderSnapshot(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "lionkey")
	store := NewFileStateStore(dir)
	keys, err := core.GenerateDeviceKeys(bytes.NewReader(bytes.Repeat([]byte{8}, 64)))
	if err != nil {
		t.Fatal(err)
	}
	roster, err := core.NewGenesisRoster(keys.SigningPrivate)
	if err != nil {
		t.Fatal(err)
	}
	current := NewState(roster)
	if err := current.AcceptItemVersion("item-1", "2"); err != nil {
		t.Fatal(err)
	}
	if err := store.Save(current); err != nil {
		t.Fatal(err)
	}
	older := NewState(roster)
	if err := older.AcceptItemVersion("item-1", "1"); err != nil {
		t.Fatal(err)
	}
	if err := store.Save(older); err == nil {
		t.Fatal("older snapshot was accepted")
	} else {
		var rollback ErrRollback
		if !errors.As(err, &rollback) {
			t.Fatalf("wrong error type: %T", err)
		}
	}
	loaded, err := store.Load()
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Items["item-1"] != "2" {
		t.Fatalf("older snapshot replaced current version: %#v", loaded.Items)
	}
}

func TestDefaultStateDirHonorsEnvironment(t *testing.T) {
	t.Setenv("LIONKEY_HOME", filepath.Join(t.TempDir(), "configured"))
	dir, err := DefaultStateDir()
	if err != nil {
		t.Fatal(err)
	}
	if dir != os.Getenv("LIONKEY_HOME") {
		t.Fatalf("got %q", dir)
	}
}

func TestStatePersistsTrustSettings(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "lionkey")
	store := NewFileStateStore(dir)
	want := NewEnrollmentState(strings.Repeat("a", 64), false)
	if err := store.Save(want); err != nil {
		t.Fatal(err)
	}
	got, err := store.Load()
	if err != nil {
		t.Fatal(err)
	}
	if got.TrustAnchor != want.TrustAnchor || got.TrustOnFirstUse {
		t.Fatalf("trust settings changed: %#v", got)
	}

	tofu := NewEnrollmentState("", true)
	tofuStore := NewFileStateStore(filepath.Join(t.TempDir(), "lionkey-tofu"))
	if err := tofuStore.Save(tofu); err != nil {
		t.Fatal(err)
	}
	got, err = tofuStore.Load()
	if err != nil {
		t.Fatal(err)
	}
	if got.TrustAnchor != "" || !got.TrustOnFirstUse {
		t.Fatalf("TOFU settings changed: %#v", got)
	}
}

func TestStateRejectsInvalidTrustAnchor(t *testing.T) {
	state := NewEnrollmentState("not-a-fingerprint", false)
	if err := state.Validate(); !errors.Is(err, ErrInvalidState) {
		t.Fatalf("expected invalid trust anchor, got %v", err)
	}
	state = NewEnrollmentState(strings.Repeat("a", 64), true)
	if err := state.Validate(); !errors.Is(err, ErrInvalidState) {
		t.Fatalf("expected mutually exclusive trust settings, got %v", err)
	}
}

func TestStatePersistsSyncMetadataAndInitializesNewMaps(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "lionkey")
	store := NewFileStateStore(dir)
	now := int64(1700000000)
	state := NewEnrollmentState(strings.Repeat("a", 64), false)
	state.Credentials["lk.api.key"] = CredentialRecord{
		Label:       "api:key",
		Fingerprint: "0123456789ab",
		ItemID:      "item-1",
		Version:     "2",
	}
	state.PreviousCredentials["lk.api.key"] = state.Credentials["lk.api.key"]
	state.LastSuccess = &now
	state.LastFailure = &now
	state.FailureReason = "verification"
	state.OfflineSince = &now
	state.OfflineReason = "network"
	state.WarnedOfflineHours = []float64{24, 72}
	state.StaleWiped = true
	state.AlertTimes["offline:network"] = now
	state.Held["lk.api.key"] = "abcdef012345"
	if err := store.Save(state); err != nil {
		t.Fatal(err)
	}
	got, err := store.Load()
	if err != nil {
		t.Fatal(err)
	}
	if got.Credentials["lk.api.key"] != state.Credentials["lk.api.key"] || got.FailureReason != "verification" || !got.StaleWiped {
		t.Fatalf("sync metadata changed during round trip: %#v", got)
	}
	if got.LastSuccess == nil || *got.LastSuccess != now || got.AlertTimes["offline:network"] != now {
		t.Fatalf("sync timestamps changed during round trip: %#v", got)
	}

	legacy := filepath.Join(t.TempDir(), "legacy")
	legacyStore := NewFileStateStore(legacy)
	if err := os.MkdirAll(legacy, 0o700); err != nil {
		t.Fatal(err)
	}
	legacyJSON := `{"roster_version":0,"pinned_roster":{},"items":{}}`
	if err := os.WriteFile(filepath.Join(legacy, StateFileName), []byte(legacyJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	legacyState, err := legacyStore.Load()
	if err != nil {
		t.Fatal(err)
	}
	if legacyState.Credentials == nil || legacyState.AlertTimes == nil || legacyState.Held == nil {
		t.Fatal("legacy state did not receive initialized sync maps")
	}
}
