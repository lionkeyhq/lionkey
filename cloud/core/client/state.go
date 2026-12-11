// Package client implements the local state and HTTP client for lionkey v2.
package client

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"os/user"
	"path/filepath"
	"reflect"
	"runtime"
	"strconv"
	"strings"

	core "lionkey.com.tw/core"
)

const (
	// DeviceFileName is the file containing the local device record.
	DeviceFileName = "device.json"
	// StateFileName is the file containing local freshness state.
	StateFileName   = "state.json"
	maxStateVersion = 1<<53 - 1
)

var (
	// ErrInsecurePermissions indicates that state is exposed to another user.
	ErrInsecurePermissions = errors.New("client: insecure state permissions")
	// ErrInvalidState indicates malformed or inconsistent local state.
	ErrInvalidState = errors.New("client: invalid local state")
)

// LocalError marks an operating-system or decoding failure while accessing
// local state. Its cause remains available through errors.Is and errors.As.
type LocalError struct {
	Err error
}

func (e *LocalError) Error() string { return "client: local state: " + e.Err.Error() }
func (e *LocalError) Unwrap() error { return e.Err }
func (e *LocalError) Is(target error) bool {
	return target == ErrInvalidState || errors.Is(e.Err, target)
}

// ErrRollback reports an attempt to accept a version older than local state.
type ErrRollback struct {
	Resource string
	ID       string
	Accepted uint64
	Received uint64
}

func (e ErrRollback) Error() string {
	if e.Resource == "roster" {
		return fmt.Sprintf("client: roster rollback from %d to %d", e.Accepted, e.Received)
	}
	return fmt.Sprintf("client: %s %q rollback from %d to %d", e.Resource, e.ID, e.Accepted, e.Received)
}

// Device is the JSON-safe local device record. Private key material is stored
// as base64url text but is never included in its formatted error messages.
type Device struct {
	DeviceID          string `json:"device_id"`
	Kind              string `json:"kind"`
	Name              string `json:"name"`
	API               string `json:"api"`
	EncryptionPrivate string `json:"encryption_private"`
	EncryptionPublic  string `json:"encryption_public"`
	SigningSeed       string `json:"signing_seed"`
	SigningPublic     string `json:"signing_public"`
}

// State is the local freshness record. PinnedRoster is the verified genesis
// roster; TrustAnchor is its signer's full SHA-256 fingerprint. A zero roster
// is allowed only before a device has learned one.
type State struct {
	RosterVersion       uint64                      `json:"roster_version"`
	PinnedRoster        core.Roster                 `json:"pinned_roster"`
	TrustAnchor         string                      `json:"trust_anchor"`
	TrustOnFirstUse     bool                        `json:"trust_on_first_use"`
	Items               map[string]string           `json:"items"`
	Credentials         map[string]CredentialRecord `json:"credentials,omitempty"`
	PreviousCredentials map[string]CredentialRecord `json:"previous_credentials,omitempty"`
	LastSuccess         *int64                      `json:"last_success,omitempty"`
	LastFailure         *int64                      `json:"last_failure,omitempty"`
	FailureReason       string                      `json:"failure_reason,omitempty"`
	OfflineSince        *int64                      `json:"offline_since,omitempty"`
	OfflineReason       string                      `json:"offline_reason,omitempty"`
	WarnedOfflineHours  []float64                   `json:"warned_offline_hours,omitempty"`
	StaleWiped          bool                        `json:"stale_wiped,omitempty"`
	AlertTimes          map[string]int64            `json:"alert_times,omitempty"`
	Held                map[string]string           `json:"held,omitempty"`
	// ApproverPasskeys is unused since X1 removed owner devices (E2E-7); the field stays so state files
	// written by older builds still load under strict decoding.
	ApproverPasskeys []ApproverPasskey `json:"approver_passkeys,omitempty"`
	// SeenNonces maps executed action nonces to their issued_at (ms); kept 7 days.
	SeenNonces map[string]int64 `json:"seen_nonces,omitempty"`
	// lk3 (E2E-7) machine state. Saving keeps these from the stored file when the incoming value is nil
	// (mergeTrustFields); a Ceremony or Join with an empty ID clears the stored one.
	AIAllowed          map[string]bool   `json:"ai_allowed,omitempty"`           // item id -> the AI on this machine may use it
	SelfGrantApprovals map[string]string `json:"self_grant_approvals,omitempty"` // item id -> executed self-grant approval id
	ItemAuthors        map[string]string `json:"item_authors,omitempty"`         // item id -> pinned author machine id
	GrantPins          map[string]string `json:"grant_pins,omitempty"`           // item id -> pinned grant approval id
	Ceremony           *PendingCeremony  `json:"ceremony,omitempty"`             // enroll ceremony this machine verifies
	CeremonyFailures   []int64           `json:"ceremony_failures,omitempty"`    // ms timestamps of SAS mismatches
	Join               *PendingJoin      `json:"join,omitempty"`                 // this machine joining a vault
	NotifiedRecoveries []uint64          `json:"notified_recoveries,omitempty"`  // recover-machine seqs already shown
	// CancelConfirmed maps a recovery approval id to the recover seq a human confirmed in this
	// computer's dialog; the agent executes a recovery duty only when it is listed here.
	CancelConfirmed       map[string]uint64 `json:"cancel_confirmed,omitempty"`
	RecoveryReminderTimes map[uint64]int64  `json:"recovery_reminder_times,omitempty"`
	// PendingRecovery is a display line for the menu bar while another machine's recovery is pending ("" when none).
	PendingRecovery string `json:"pending_recovery,omitempty"`
}

// ApproverPasskey is one pinned passkey public key (COSE, base64url) and its fingerprint.
type ApproverPasskey struct {
	ID          string `json:"id"`
	COSE        string `json:"cose"`
	Fingerprint string `json:"fingerprint"`
	Name        string `json:"name,omitempty"`
}

// CredentialRecord is the non-secret freshness record for one managed host credential.
type CredentialRecord struct {
	Label       string `json:"label"`
	Fingerprint string `json:"fingerprint"`
	ItemID      string `json:"item_id"`
	Version     string `json:"version"`
}

// KeyStore persists a single device record.
type KeyStore interface {
	Load() (Device, error)
	Save(Device) error
}

// FileKeyStore stores a device record in device.json under Dir.
type FileKeyStore struct {
	Dir string
}

// NewFileKeyStore returns a file-backed key store rooted at dir. An empty dir
// uses DefaultStateDir when the store is used.
func NewFileKeyStore(dir string) *FileKeyStore {
	return &FileKeyStore{Dir: dir}
}

// FileStateStore stores freshness state in state.json under Dir.
type FileStateStore struct {
	Dir string
}

// NewFileStateStore returns a file-backed state store rooted at dir. An empty
// dir uses DefaultStateDir when the store is used.
func NewFileStateStore(dir string) *FileStateStore {
	return &FileStateStore{Dir: dir}
}

// CheckWritable verifies that the state directory can safely create and sync
// a temporary 0600 file without changing either JSON state file.
func CheckWritable(dir string) error {
	if err := ensureStateDir(dir); err != nil {
		return localError(err)
	}
	for _, name := range []string{DeviceFileName, StateFileName} {
		path := filepath.Join(dir, name)
		if _, err := os.Lstat(path); err == nil {
			if err := checkSecretFile(path); err != nil {
				return localError(err)
			}
			if name == StateFileName {
				if _, err := NewFileStateStore(dir).Load(); err != nil {
					return err
				}
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			return localError(fmt.Errorf("inspect state file: %w", err))
		}
	}
	temp, err := os.CreateTemp(dir, ".lionkey-check-")
	if err != nil {
		return localError(fmt.Errorf("create state check file: %w", err))
	}
	tempPath := temp.Name()
	if err := temp.Chmod(0o600); err != nil {
		_ = temp.Close()
		_ = os.Remove(tempPath)
		return localError(fmt.Errorf("protect state check file: %w", err))
	}
	if err := temp.Sync(); err != nil {
		_ = temp.Close()
		_ = os.Remove(tempPath)
		return localError(fmt.Errorf("sync state check file: %w", err))
	}
	if err := temp.Close(); err != nil {
		_ = os.Remove(tempPath)
		return localError(fmt.Errorf("close state check file: %w", err))
	}
	if err := os.Remove(tempPath); err != nil {
		return localError(fmt.Errorf("remove state check file: %w", err))
	}
	if err := syncDirectory(dir); err != nil {
		return localError(err)
	}
	return nil
}

// DefaultStateDir returns the platform-specific local state directory.
func DefaultStateDir() (string, error) {
	if dir := os.Getenv("LIONKEY_HOME"); dir != "" {
		return dir, nil
	}
	if runtime.GOOS == "linux" {
		current, err := user.Current()
		if err == nil && current.Uid == "0" {
			return "/var/lib/lionkey", nil
		}
	}
	base, err := os.UserConfigDir()
	if err != nil {
		return "", fmt.Errorf("client: find user config directory: %w", err)
	}
	return filepath.Join(base, "lionkey"), nil
}

// NewDevice encodes generated core keys into a validated local record.
func NewDevice(deviceID, kind, name, api string, keys core.DeviceKeys) (Device, error) {
	if len(keys.EncryptionPrivate) != 32 || len(keys.EncryptionPublic) != 32 ||
		len(keys.SigningPrivate) != ed25519.PrivateKeySize || len(keys.SigningPublic) != ed25519.PublicKeySize {
		return Device{}, ErrInvalidState
	}
	device := Device{
		DeviceID:          deviceID,
		Kind:              kind,
		Name:              name,
		API:               api,
		EncryptionPrivate: core.EncodeBase64(keys.EncryptionPrivate),
		EncryptionPublic:  core.EncodeBase64(keys.EncryptionPublic),
		SigningSeed:       core.EncodeBase64(keys.SigningPrivate[:ed25519.SeedSize]),
		SigningPublic:     core.EncodeBase64(keys.SigningPublic),
	}
	if err := validateDevice(device); err != nil {
		return Device{}, err
	}
	return device, nil
}

// Keys decodes and validates the private/public key pairs in the device.
func (d Device) Keys() (core.DeviceKeys, error) {
	if err := validateDeviceShape(d); err != nil {
		return core.DeviceKeys{}, err
	}
	encPrivate, err := core.DecodeBase64(d.EncryptionPrivate)
	if err != nil {
		return core.DeviceKeys{}, ErrInvalidState
	}
	encPublic, err := core.DecodeBase64(d.EncryptionPublic)
	if err != nil {
		return core.DeviceKeys{}, ErrInvalidState
	}
	seed, err := core.DecodeBase64(d.SigningSeed)
	if err != nil {
		return core.DeviceKeys{}, ErrInvalidState
	}
	signingPublic, err := core.DecodeBase64(d.SigningPublic)
	if err != nil {
		return core.DeviceKeys{}, ErrInvalidState
	}
	if len(encPrivate) != 32 || len(encPublic) != 32 || len(seed) != ed25519.SeedSize || len(signingPublic) != ed25519.PublicKeySize {
		return core.DeviceKeys{}, ErrInvalidState
	}
	private, err := ecdh.X25519().NewPrivateKey(encPrivate)
	if err != nil || !bytes.Equal(private.PublicKey().Bytes(), encPublic) {
		return core.DeviceKeys{}, ErrInvalidState
	}
	signingPrivate := ed25519.NewKeyFromSeed(seed)
	if !bytes.Equal(signingPrivate[ed25519.SeedSize:], signingPublic) {
		return core.DeviceKeys{}, ErrInvalidState
	}
	return core.DeviceKeys{
		Alg:               "x25519-ed25519",
		EncryptionPublic:  append([]byte(nil), encPublic...),
		EncryptionPrivate: append([]byte(nil), encPrivate...),
		SigningPublic:     append([]byte(nil), signingPublic...),
		SigningPrivate:    signingPrivate,
	}, nil
}

// SigningPrivateKey returns the validated Ed25519 private key for requests.
func (d Device) SigningPrivateKey() (ed25519.PrivateKey, error) {
	keys, err := d.Keys()
	if err != nil {
		return nil, err
	}
	return keys.SigningPrivate, nil
}

// NewState returns empty freshness state pinned to roster.
func NewState(roster core.Roster) State {
	state := State{RosterVersion: roster.Version, PinnedRoster: roster, Items: make(map[string]string)}
	normalizeSyncState(&state)
	return state
}

// NewEnrollmentState returns empty freshness state with the enrollment trust policy.
func NewEnrollmentState(trustAnchor string, trustOnFirstUse bool) State {
	state := State{TrustAnchor: trustAnchor, TrustOnFirstUse: trustOnFirstUse, Items: make(map[string]string)}
	normalizeSyncState(&state)
	return state
}

// AcceptRoster records a roster version if it is not older than local state.
func (s *State) AcceptRoster(version uint64) error {
	if s == nil || version == 0 || version > maxStateVersion {
		return ErrInvalidState
	}
	if version < s.RosterVersion {
		return ErrRollback{Resource: "roster", Accepted: s.RosterVersion, Received: version}
	}
	s.RosterVersion = version
	if s.Items == nil {
		s.Items = make(map[string]string)
	}
	return nil
}

// AcceptItemVersion records an item version if it is not older than local state.
func (s *State) AcceptItemVersion(itemID, version string) error {
	if s == nil || !validStateField(itemID) {
		return ErrInvalidState
	}
	received, err := parseStateVersion(version)
	if err != nil {
		return err
	}
	if s.Items == nil {
		s.Items = make(map[string]string)
	}
	previousText, ok := s.Items[itemID]
	if !ok {
		s.Items[itemID] = version
		return nil
	}
	previous, err := parseStateVersion(previousText)
	if err != nil {
		return err
	}
	if received < previous {
		return ErrRollback{Resource: "item", ID: itemID, Accepted: previous, Received: received}
	}
	if received > previous {
		s.Items[itemID] = version
	}
	return nil
}

// Load reads a device record after checking the state directory and file.
func (s *FileKeyStore) Load() (Device, error) {
	dir, err := s.directory()
	if err != nil {
		return Device{}, err
	}
	if err := checkStateDir(dir); err != nil {
		return Device{}, localError(err)
	}
	path := filepath.Join(dir, DeviceFileName)
	if err := checkSecretFile(path); err != nil {
		return Device{}, localError(err)
	}
	var device Device
	if err := readStrictJSON(path, &device); err != nil {
		return Device{}, localError(fmt.Errorf("read device state: %w", err))
	}
	if err := validateDevice(device); err != nil {
		return Device{}, localError(err)
	}
	return device, nil
}

// Save atomically writes a validated device record with mode 0600.
func (s *FileKeyStore) Save(device Device) error {
	dir, err := s.directory()
	if err != nil {
		return err
	}
	if err := validateDevice(device); err != nil {
		return err
	}
	if err := ensureStateDir(dir); err != nil {
		return localError(err)
	}
	path := filepath.Join(dir, DeviceFileName)
	if _, err := os.Lstat(path); err == nil {
		if err := checkSecretFile(path); err != nil {
			return localError(err)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return localError(fmt.Errorf("inspect device state: %w", err))
	}
	data, err := json.MarshalIndent(device, "", "  ")
	if err != nil {
		return localError(fmt.Errorf("encode device state: %w", err))
	}
	data = append(data, '\n')
	return localError(atomicWrite(path, data))
}

// Load reads and validates freshness state.
func (s *FileStateStore) Load() (State, error) {
	dir, err := s.directory()
	if err != nil {
		return State{}, err
	}
	if err := checkStateDir(dir); err != nil {
		return State{}, localError(err)
	}
	path := filepath.Join(dir, StateFileName)
	if err := checkSecretFile(path); err != nil {
		return State{}, localError(err)
	}
	var state State
	if err := readStrictJSON(path, &state); err != nil {
		return State{}, localError(fmt.Errorf("read freshness state: %w", err))
	}
	normalizeSyncState(&state)
	if err := state.Validate(); err != nil {
		return State{}, localError(err)
	}
	return state, nil
}

// Save atomically writes validated freshness state with mode 0600.
func (s *FileStateStore) Save(state State) error {
	if err := state.Validate(); err != nil {
		return localError(err)
	}
	dir, err := s.directory()
	if err != nil {
		return err
	}
	if err := ensureStateDir(dir); err != nil {
		return localError(err)
	}
	state, err = mergeForwardState(s, state)
	if err != nil {
		return err
	}
	data, err := json.MarshalIndent(state, "", "  ")
	if err != nil {
		return localError(fmt.Errorf("encode freshness state: %w", err))
	}
	data = append(data, '\n')
	return localError(atomicWrite(filepath.Join(dir, StateFileName), data))
}

func mergeForwardState(store *FileStateStore, incoming State) (State, error) {
	existing, err := store.Load()
	if errors.Is(err, os.ErrNotExist) {
		return incoming, nil
	}
	if err != nil {
		return State{}, err
	}
	if incoming.ApproverPasskeys == nil {
		incoming.ApproverPasskeys = existing.ApproverPasskeys
	}
	if incoming.SeenNonces == nil {
		incoming.SeenNonces = existing.SeenNonces
	}
	mergeTrustFields(&incoming, existing)
	preserveCredentials := incoming.Credentials == nil
	preservePrevious := incoming.PreviousCredentials == nil
	normalizeSyncState(&incoming)
	normalizeSyncState(&existing)
	if existing.TrustAnchor != "" {
		if incoming.TrustAnchor == "" {
			incoming.TrustAnchor = existing.TrustAnchor
		} else if incoming.TrustAnchor != existing.TrustAnchor {
			return State{}, ErrInvalidState
		}
	}
	if existing.TrustOnFirstUse {
		incoming.TrustOnFirstUse = true
	}
	if incoming.RosterVersion < existing.RosterVersion {
		return State{}, ErrRollback{Resource: "roster", Accepted: existing.RosterVersion, Received: incoming.RosterVersion}
	}
	if existing.PinnedRoster.Version != 0 {
		if incoming.PinnedRoster.Version == 0 {
			incoming.PinnedRoster = existing.PinnedRoster
		} else if !reflect.DeepEqual(incoming.PinnedRoster, existing.PinnedRoster) {
			return State{}, ErrInvalidState
		}
	} else if incoming.PinnedRoster.Version != 0 && existing.RosterVersion != 0 {
		return State{}, ErrInvalidState
	}
	if incoming.Items == nil {
		incoming.Items = make(map[string]string)
	}
	for itemID, previousVersion := range existing.Items {
		currentVersion, ok := incoming.Items[itemID]
		if !ok {
			incoming.Items[itemID] = previousVersion
			continue
		}
		previous, previousErr := parseStateVersion(previousVersion)
		current, currentErr := parseStateVersion(currentVersion)
		if previousErr != nil || currentErr != nil {
			return State{}, ErrInvalidState
		}
		if current < previous {
			return State{}, ErrRollback{Resource: "item", ID: itemID, Accepted: previous, Received: current}
		}
	}
	for name, previous := range existing.Credentials {
		current, ok := incoming.Credentials[name]
		if !ok {
			if preserveCredentials {
				incoming.Credentials[name] = previous
			}
			continue
		}
		previousVersion, previousErr := parseStateVersion(previous.Version)
		currentVersion, currentErr := parseStateVersion(current.Version)
		if previousErr != nil || currentErr != nil {
			return State{}, ErrInvalidState
		}
		if currentVersion < previousVersion {
			return State{}, ErrRollback{Resource: "credential", ID: name, Accepted: previousVersion, Received: currentVersion}
		}
	}
	if preservePrevious {
		for name, previous := range existing.PreviousCredentials {
			if _, ok := incoming.PreviousCredentials[name]; !ok {
				incoming.PreviousCredentials[name] = previous
			}
		}
	}
	normalizeSyncState(&incoming)
	if err := incoming.Validate(); err != nil {
		return State{}, err
	}
	return incoming, nil
}

func localError(err error) error {
	if err == nil {
		return nil
	}
	var local *LocalError
	if errors.As(err, &local) {
		return err
	}
	return &LocalError{Err: err}
}

func (s *FileKeyStore) directory() (string, error) {
	if s == nil {
		return "", ErrInvalidState
	}
	if s.Dir != "" {
		return s.Dir, nil
	}
	return DefaultStateDir()
}

func (s *FileStateStore) directory() (string, error) {
	if s == nil {
		return "", ErrInvalidState
	}
	if s.Dir != "" {
		return s.Dir, nil
	}
	return DefaultStateDir()
}

func normalizeSyncState(state *State) {
	if state == nil {
		return
	}
	if state.Items == nil {
		state.Items = make(map[string]string)
	}
	if state.Credentials == nil {
		state.Credentials = make(map[string]CredentialRecord)
	}
	if state.PreviousCredentials == nil {
		state.PreviousCredentials = make(map[string]CredentialRecord)
	}
	if state.AlertTimes == nil {
		state.AlertTimes = make(map[string]int64)
	}
	if state.Held == nil {
		state.Held = make(map[string]string)
	}
	if state.WarnedOfflineHours == nil {
		state.WarnedOfflineHours = []float64{}
	}
	if state.Ceremony != nil && state.Ceremony.ID == "" {
		state.Ceremony = nil
	}
	if state.Join != nil && state.Join.CeremonyID == "" {
		state.Join = nil
	}
}

// Validate verifies roster anchoring, item-version encoding, and map shape.
func (s State) Validate() error {
	if s.Items == nil {
		return ErrInvalidState
	}
	if !validTrustAnchor(s.TrustAnchor) || (s.TrustAnchor != "" && s.TrustOnFirstUse) {
		return ErrInvalidState
	}
	if s.RosterVersion > maxStateVersion {
		return ErrInvalidState
	}
	if s.RosterVersion == 0 {
		if s.PinnedRoster.Version != 0 {
			return ErrInvalidState
		}
	} else {
		if s.PinnedRoster.Version != 1 || s.PinnedRoster.Version > s.RosterVersion || core.VerifyPinnedRoster(s.PinnedRoster) != nil {
			return ErrInvalidState
		}
		if s.TrustAnchor != "" {
			public, err := core.DecodeBase64(s.PinnedRoster.Signer)
			if err != nil || len(public) != ed25519.PublicKeySize {
				return ErrInvalidState
			}
			hash := sha256.Sum256(public)
			if hex.EncodeToString(hash[:]) != s.TrustAnchor {
				return ErrInvalidState
			}
		}
	}
	for itemID, version := range s.Items {
		if !validStateField(itemID) {
			return ErrInvalidState
		}
		if _, err := parseStateVersion(version); err != nil {
			return ErrInvalidState
		}
	}
	for name, record := range s.Credentials {
		if !validCredentialStateName(name) || !validCredentialRecord(record) {
			return ErrInvalidState
		}
	}
	for name, record := range s.PreviousCredentials {
		if !validCredentialStateName(name) || !validCredentialRecord(record) {
			return ErrInvalidState
		}
	}
	for _, hours := range s.WarnedOfflineHours {
		if math.IsNaN(hours) || math.IsInf(hours, 0) || hours < 0 {
			return ErrInvalidState
		}
	}
	for key := range s.AlertTimes {
		if key == "" || strings.ContainsRune(key, '\x00') {
			return ErrInvalidState
		}
	}
	for name, fingerprint := range s.Held {
		if !validCredentialStateName(name) || !validStateField(fingerprint) {
			return ErrInvalidState
		}
	}
	seen := make(map[string]bool, len(s.ApproverPasskeys))
	for _, passkey := range s.ApproverPasskeys {
		raw, err := core.DecodeBase64(passkey.COSE)
		if err != nil || !validStateField(passkey.ID) || len(passkey.Name) > 200 || seen[passkey.ID] || PasskeyFingerprint(raw) != passkey.Fingerprint {
			return ErrInvalidState
		}
		seen[passkey.ID] = true
	}
	for nonce, issued := range s.SeenNonces {
		if !validStateField(nonce) || issued <= 0 {
			return ErrInvalidState
		}
	}
	if err := validateTrustFields(s); err != nil {
		return err
	}
	return nil
}

func validCredentialRecord(record CredentialRecord) bool {
	return validStateField(record.Label) && validStateField(record.Fingerprint) &&
		validStateField(record.ItemID) && parseStateVersionOK(record.Version)
}

func parseStateVersionOK(value string) bool {
	_, err := parseStateVersion(value)
	return err == nil
}

func validCredentialStateName(value string) bool {
	if value == "" || len(value) > 200 || value == "." || value == ".." {
		return false
	}
	for _, character := range value {
		if (character >= 'A' && character <= 'Z') || (character >= 'a' && character <= 'z') ||
			(character >= '0' && character <= '9') || strings.ContainsRune("._-", character) {
			continue
		}
		return false
	}
	return true
}

func validTrustAnchor(value string) bool {
	if value == "" {
		return true
	}
	decoded, err := hex.DecodeString(value)
	return err == nil && len(decoded) == sha256.Size && hex.EncodeToString(decoded) == value
}

func validateDevice(device Device) error {
	if err := validateDeviceShape(device); err != nil {
		return ErrInvalidState
	}
	if _, err := normalizeBaseURL(device.API, false); err != nil {
		return ErrInvalidState
	}
	_, err := device.Keys()
	if err != nil {
		return ErrInvalidState
	}
	return nil
}

func validateDeviceShape(device Device) error {
	if !validDeviceID(device.DeviceID) || (device.Kind != "owner" && device.Kind != "machine") || device.Name == "" || device.API == "" {
		return ErrInvalidState
	}
	return nil
}

func validDeviceID(value string) bool {
	if value == "" || len(value) > 128 {
		return false
	}
	for _, r := range value {
		if !((r >= 'A' && r <= 'Z') || (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '_' || r == '-') {
			return false
		}
	}
	return true
}

func validStateField(value string) bool {
	return value != "" && !strings.Contains(value, "|")
}

func parseStateVersion(value string) (uint64, error) {
	if value == "" || (len(value) > 1 && value[0] == '0') {
		return 0, ErrInvalidState
	}
	version, err := strconv.ParseUint(value, 10, 64)
	if err != nil || version == 0 || version > maxStateVersion {
		return 0, ErrInvalidState
	}
	return version, nil
}

func checkStateDir(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return fmt.Errorf("client: inspect state directory: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return ErrInvalidState
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
		return ErrInsecurePermissions
	}
	return nil
}

func ensureStateDir(path string) error {
	if path == "" {
		return ErrInvalidState
	}
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		if err := os.MkdirAll(path, 0o700); err != nil {
			return fmt.Errorf("client: create state directory: %w", err)
		}
		if err := os.Chmod(path, 0o700); err != nil {
			return fmt.Errorf("client: protect state directory: %w", err)
		}
		return checkStateDir(path)
	}
	if err != nil {
		return fmt.Errorf("client: inspect state directory: %w", err)
	}
	if err := checkStateDir(path); err != nil {
		return err
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
		return ErrInsecurePermissions
	}
	return nil
}

func checkSecretFile(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return fmt.Errorf("client: inspect state file: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return ErrInvalidState
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
		return ErrInsecurePermissions
	}
	return nil
}

func readStrictJSON(path string, value any) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(value); err != nil {
		return err
	}
	var extra any
	if err := decoder.Decode(&extra); err != io.EOF {
		if err == nil {
			return errors.New("client: trailing JSON value")
		}
		return err
	}
	return nil
}

func atomicWrite(path string, data []byte) error {
	dir := filepath.Dir(path)
	temp, err := os.CreateTemp(dir, ".lionkey-state-")
	if err != nil {
		return fmt.Errorf("client: create state temp file: %w", err)
	}
	tempPath := temp.Name()
	defer func() {
		if tempPath != "" {
			_ = os.Remove(tempPath)
		}
	}()
	if err := temp.Chmod(0o600); err != nil {
		_ = temp.Close()
		return fmt.Errorf("client: protect state temp file: %w", err)
	}
	if _, err := temp.Write(data); err != nil {
		_ = temp.Close()
		return fmt.Errorf("client: write state temp file: %w", err)
	}
	if err := temp.Sync(); err != nil {
		_ = temp.Close()
		return fmt.Errorf("client: sync state temp file: %w", err)
	}
	if err := temp.Close(); err != nil {
		return fmt.Errorf("client: close state temp file: %w", err)
	}
	if err := os.Rename(tempPath, path); err != nil {
		return fmt.Errorf("client: replace state file: %w", err)
	}
	tempPath = ""
	if err := syncDirectory(dir); err != nil {
		return err
	}
	return nil
}

func syncDirectory(path string) error {
	if runtime.GOOS == "windows" {
		return nil
	}
	dir, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("client: open state directory for sync: %w", err)
	}
	if err := dir.Sync(); err != nil {
		_ = dir.Close()
		return fmt.Errorf("client: sync state directory: %w", err)
	}
	if err := dir.Close(); err != nil {
		return fmt.Errorf("client: close state directory: %w", err)
	}
	return nil
}

// PendingCeremony is the enroll ceremony this machine (the verifier M) is running. An empty ID is the
// "clear" marker: saving a State whose Ceremony has ID "" removes the stored ceremony.
type PendingCeremony struct {
	PairCode    string `json:"pair_code,omitempty"`
	ID          string `json:"id"`
	NewDeviceID string `json:"new_device_id,omitempty"`
	CommitHex   string `json:"commit_hex,omitempty"`
	NonceM      string `json:"nonce_m,omitempty"`
	RN          string `json:"r_n,omitempty"`
	EncPub      string `json:"enc_pub,omitempty"`
	SignPub     string `json:"sign_pub,omitempty"`
	Name        string `json:"name,omitempty"`
	Text        string `json:"text,omitempty"`
	ArmedUntil  int64  `json:"armed_until,omitempty"`
	WordsOK     bool   `json:"words_ok,omitempty"`
	Attempted   bool   `json:"attempted,omitempty"`
	// E2E-8 (G11): the transport this ceremony uses ("lan" or "relay"), whether the LAN was tried,
	// how many wrong phone codes were retried, and whether the 3-digit confirm was shown.
	Transport    string `json:"transport,omitempty"`
	LanTried     bool   `json:"lan_tried,omitempty"`
	SasAttempts  int    `json:"sas_attempts,omitempty"`
	ConfirmShown bool   `json:"confirm_shown,omitempty"`
}

// PendingJoin is this machine's (N's) side of joining a vault. An empty CeremonyID is the clear marker.
type PendingJoin struct {
	CeremonyID      string `json:"ceremony_id"`
	RN              string `json:"r_n,omitempty"`
	NonceM          string `json:"nonce_m,omitempty"`
	VerifierSignPub string `json:"verifier_sign_pub,omitempty"`
	VaultID         string `json:"vault_id,omitempty"`
	Strict          bool   `json:"strict,omitempty"`
	Confirmed       bool   `json:"confirmed,omitempty"`
	ConfirmFails    int    `json:"confirm_fails,omitempty"`
	RetirePending   bool   `json:"retire_pending,omitempty"`
	ConfirmPending  bool   `json:"confirm_pending,omitempty"`
	Transport       string `json:"transport,omitempty"` // E2E-8 (G12): "lan" or "relay", the transport that revealed r_N
}

// mergeTrustFields keeps lk3 fields that a stale writer left nil, and turns the empty-ID clear markers into nil.
func mergeTrustFields(incoming *State, existing State) {
	if incoming.AIAllowed == nil && existing.AIAllowed != nil {
		m := make(map[string]bool, len(existing.AIAllowed))
		for k, v := range existing.AIAllowed {
			m[k] = v
		}
		incoming.AIAllowed = m
	}
	if incoming.SelfGrantApprovals == nil && existing.SelfGrantApprovals != nil {
		m := make(map[string]string, len(existing.SelfGrantApprovals))
		for k, v := range existing.SelfGrantApprovals {
			m[k] = v
		}
		incoming.SelfGrantApprovals = m
	}
	if incoming.ItemAuthors == nil && existing.ItemAuthors != nil {
		m := make(map[string]string, len(existing.ItemAuthors))
		for k, v := range existing.ItemAuthors {
			m[k] = v
		}
		incoming.ItemAuthors = m
	}
	if incoming.GrantPins == nil && existing.GrantPins != nil {
		m := make(map[string]string, len(existing.GrantPins))
		for k, v := range existing.GrantPins {
			m[k] = v
		}
		incoming.GrantPins = m
	}
	if incoming.CeremonyFailures == nil && existing.CeremonyFailures != nil {
		s := make([]int64, len(existing.CeremonyFailures))
		copy(s, existing.CeremonyFailures)
		incoming.CeremonyFailures = s
	}
	if incoming.CancelConfirmed == nil && existing.CancelConfirmed != nil {
		m := make(map[string]uint64, len(existing.CancelConfirmed))
		for k, v := range existing.CancelConfirmed {
			m[k] = v
		}
		incoming.CancelConfirmed = m
	}
	if incoming.RecoveryReminderTimes == nil && existing.RecoveryReminderTimes != nil {
		m := make(map[uint64]int64, len(existing.RecoveryReminderTimes))
		for k, v := range existing.RecoveryReminderTimes {
			m[k] = v
		}
		incoming.RecoveryReminderTimes = m
	}
	if incoming.NotifiedRecoveries == nil && existing.NotifiedRecoveries != nil {
		s := make([]uint64, len(existing.NotifiedRecoveries))
		copy(s, existing.NotifiedRecoveries)
		incoming.NotifiedRecoveries = s
	}
	if incoming.Ceremony == nil {
		incoming.Ceremony = existing.Ceremony
	} else if incoming.Ceremony.ID == "" {
		incoming.Ceremony = nil
	}
	if incoming.Join == nil {
		incoming.Join = existing.Join
	} else if incoming.Join.CeremonyID == "" {
		incoming.Join = nil
	}
}

// validateTrustFields checks the shapes of the lk3 fields; it returns ErrInvalidState on any violation.
func validateTrustFields(s State) error {
	validItemID := func(v string) bool {
		if len(v) < 1 || len(v) > 64 {
			return false
		}
		for i := 0; i < len(v); i++ {
			c := v[i]
			if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '_' || c == '-') {
				return false
			}
		}
		return true
	}
	validB64Len := func(v string, n int) bool {
		b, err := core.DecodeBase64(v)
		if err != nil {
			return false
		}
		return len(b) == n
	}
	validHex64 := func(v string) bool {
		if len(v) != 64 {
			return false
		}
		for i := 0; i < len(v); i++ {
			c := v[i]
			if !('0' <= c && c <= '9' || 'a' <= c && c <= 'f') {
				return false
			}
		}
		return true
	}
	for id := range s.AIAllowed {
		if !validItemID(id) {
			return ErrInvalidState
		}
	}
	for id, approval := range s.SelfGrantApprovals {
		if !validItemID(id) || !validDeviceID(approval) {
			return ErrInvalidState
		}
	}
	for id, dev := range s.ItemAuthors {
		if !validItemID(id) || !validDeviceID(dev) {
			return ErrInvalidState
		}
	}
	for id, dev := range s.GrantPins {
		if !validItemID(id) || !validDeviceID(dev) {
			return ErrInvalidState
		}
	}
	if c := s.Ceremony; c != nil && c.ID != "" {
		if !validDeviceID(c.ID) {
			return ErrInvalidState
		}
		if c.NewDeviceID != "" && !validDeviceID(c.NewDeviceID) {
			return ErrInvalidState
		}
		if c.CommitHex != "" && !validHex64(c.CommitHex) {
			return ErrInvalidState
		}
		if c.NonceM != "" && !validB64Len(c.NonceM, 16) {
			return ErrInvalidState
		}
		if c.RN != "" && !validB64Len(c.RN, 32) {
			return ErrInvalidState
		}
		if c.EncPub != "" && !validB64Len(c.EncPub, 32) {
			return ErrInvalidState
		}
		if c.SignPub != "" && !validB64Len(c.SignPub, 32) {
			return ErrInvalidState
		}
		if len(c.Name) > 200 || len(c.Text) > 16384 {
			return ErrInvalidState
		}
		if c.ArmedUntil <= 0 {
			return ErrInvalidState
		}
		if c.WordsOK && !c.Attempted {
			return ErrInvalidState
		}
	}
	if len(s.CeremonyFailures) > 100 {
		return ErrInvalidState
	}
	for _, ts := range s.CeremonyFailures {
		if ts <= 0 {
			return ErrInvalidState
		}
	}
	if j := s.Join; j != nil && j.CeremonyID != "" {
		if !validDeviceID(j.CeremonyID) {
			return ErrInvalidState
		}
		if !validB64Len(j.RN, 32) {
			return ErrInvalidState
		}
		if j.NonceM != "" && !validB64Len(j.NonceM, 16) {
			return ErrInvalidState
		}
		if j.VerifierSignPub != "" && !validB64Len(j.VerifierSignPub, 32) {
			return ErrInvalidState
		}
		if j.VaultID != "" && !validHex64(j.VaultID) {
			return ErrInvalidState
		}
		if j.ConfirmFails < 0 {
			return ErrInvalidState
		}
		if j.Confirmed && !j.Strict {
			return ErrInvalidState
		}
	}
	if len(s.NotifiedRecoveries) > 1000 {
		return ErrInvalidState
	}
	seen := make(map[uint64]struct{}, len(s.NotifiedRecoveries))
	for _, seq := range s.NotifiedRecoveries {
		if seq > 1<<53-1 {
			return ErrInvalidState
		}
		if _, dup := seen[seq]; dup {
			return ErrInvalidState
		}
		seen[seq] = struct{}{}
	}
	return nil
}
