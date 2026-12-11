package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"

	core "lionkey.com.tw/core"
	"lionkey.com.tw/core/client"
)

const (
	defaultSyncConfigPath = "/etc/lionkey/sync.json"
	defaultCredstoreDir   = "/etc/credstore.encrypted"
	maxSyncItems          = 500
	maxSyncValueBytes     = 32 * 1024
	alertDedupDuration    = 6 * time.Hour
	syncCommandTimeout    = 20 * time.Second
	syncRestartTimeout    = 20 * time.Second
)

var defaultSystemdRoots = []string{"/etc/systemd/system", "/run/systemd/system"}

type syncConfig struct {
	CredstoreDir     string
	SystemdRoots     []string
	MaxOfflineDays   float64
	WarnOfflineHours []float64
	AlertCommand     []string
}

type syncConfigFile struct {
	CredstoreDir     *string   `json:"credstore_dir"`
	SystemdRoots     []string  `json:"systemd_roots"`
	MaxOfflineDays   *float64  `json:"max_offline_days"`
	WarnOfflineHours []float64 `json:"warn_offline_hours"`
	AlertCommand     []string  `json:"alert_command"`
}

type commandResult struct {
	ExitCode int
	Stdout   []byte
	Stderr   []byte
}

type commandRunner interface {
	Run(context.Context, []string, []byte) (commandResult, error)
}

type execCommandRunner struct{}

func (execCommandRunner) Run(ctx context.Context, argv []string, stdin []byte) (commandResult, error) {
	if len(argv) == 0 || argv[0] == "" {
		return commandResult{ExitCode: 1}, errors.New("empty command")
	}
	command := exec.CommandContext(ctx, argv[0], argv[1:]...)
	command.Stdin = bytes.NewReader(stdin)
	var stdout bytes.Buffer
	var stderr bytes.Buffer
	command.Stdout = &stdout
	command.Stderr = &stderr
	err := command.Run()
	result := commandResult{Stdout: stdout.Bytes(), Stderr: stderr.Bytes()}
	if err == nil {
		return result, nil
	}
	result.ExitCode = 1
	var exitError *exec.ExitError
	if errors.As(err, &exitError) {
		result.ExitCode = exitError.ExitCode()
	}
	return result, err
}

type syncDependencies struct {
	API       string
	Fetch     func(context.Context, client.Device) (client.MachineSyncResponse, error)
	Commands  commandRunner
	Now       func() time.Time
	Monotonic func() time.Time
	Sleep     func(time.Duration)
}

type syncSummary struct {
	updated   int
	unchanged int
	removed   int
	restarted []string
}

type syncCredentialUpdate struct {
	name       string
	record     client.CredentialRecord
	value      []byte
	old        *client.CredentialRecord
	hadFile    bool
	backupPath string
	tempPath   string
	applied    bool
}

type syncHostPlan struct {
	updates        []*syncCredentialUpdate
	removed        []string
	removedRecords map[string]client.CredentialRecord
	unchanged      int
	invalidNames   int
	held           []heldItem
	collisions     int
}

type heldItem struct {
	name, label, fingerprint string
}

type syncHostTransaction struct {
	credstore   string
	updates     []*syncCredentialUpdate
	removed     map[string]string
	removedLive map[string]bool
}

type syncStateLock struct {
	file *os.File
}

func defaultSyncConfig() syncConfig {
	return syncConfig{
		CredstoreDir:     defaultCredstoreDir,
		SystemdRoots:     append([]string(nil), defaultSystemdRoots...),
		MaxOfflineDays:   7,
		WarnOfflineHours: []float64{24, 72},
	}
}

func loadSyncConfig(path string) (syncConfig, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return syncConfig{}, usageError(errors.New("sync config is unavailable"))
	}
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return syncConfig{}, usageError(errors.New("sync config is invalid"))
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	var file syncConfigFile
	if err := decoder.Decode(&file); err != nil {
		return syncConfig{}, usageError(errors.New("sync config is invalid"))
	}
	var extra any
	if err := decoder.Decode(&extra); err != io.EOF {
		return syncConfig{}, usageError(errors.New("sync config is invalid"))
	}
	config := defaultSyncConfig()
	if file.CredstoreDir != nil {
		config.CredstoreDir = *file.CredstoreDir
	}
	if file.SystemdRoots != nil {
		config.SystemdRoots = append([]string(nil), file.SystemdRoots...)
	}
	if file.MaxOfflineDays != nil {
		config.MaxOfflineDays = *file.MaxOfflineDays
	}
	if file.WarnOfflineHours != nil {
		config.WarnOfflineHours = append([]float64(nil), file.WarnOfflineHours...)
	}
	if file.AlertCommand != nil {
		config.AlertCommand = append([]string(nil), file.AlertCommand...)
	}
	if err := validateSyncConfig(config); err != nil {
		return syncConfig{}, usageError(err)
	}
	return config, nil
}

func validateSyncConfig(config syncConfig) error {
	if config.CredstoreDir == "" || strings.ContainsRune(config.CredstoreDir, '\x00') {
		return errors.New("sync config has an invalid credential store path")
	}
	if len(config.SystemdRoots) == 0 {
		return errors.New("sync config needs at least one systemd root")
	}
	for _, root := range config.SystemdRoots {
		if root == "" || strings.ContainsRune(root, '\x00') {
			return errors.New("sync config has an invalid systemd root")
		}
	}
	if config.MaxOfflineDays <= 0 || math.IsNaN(config.MaxOfflineDays) || math.IsInf(config.MaxOfflineDays, 0) {
		return errors.New("sync config has an invalid offline limit")
	}
	for _, hours := range config.WarnOfflineHours {
		if hours < 0 || math.IsNaN(hours) || math.IsInf(hours, 0) {
			return errors.New("sync config has an invalid warning threshold")
		}
	}
	for _, argument := range config.AlertCommand {
		if argument == "" || strings.ContainsRune(argument, '\x00') {
			return errors.New("sync config has an invalid alert command")
		}
	}
	return nil
}

func runSync(args []string, out, errOut io.Writer) error {
	flags := newFlagSet("sync")
	configPath := flags.String("config", defaultSyncConfigPath, "sync configuration path")
	api := flags.String("api", "", "API base URL")
	if err := flags.Parse(args); err != nil {
		return usageError(err)
	}
	if flags.NArg() != 0 {
		return usageError(errors.New("sync does not take positional arguments"))
	}
	config, err := loadSyncConfig(*configPath)
	if err != nil {
		return err
	}
	dir, err := stateDir()
	if err != nil {
		return err
	}
	return runSyncWithDeps(context.Background(), config, dir, out, errOut, syncDependencies{API: *api})
}

func runSyncWithDeps(ctx context.Context, config syncConfig, dir string, out, errOut io.Writer, deps syncDependencies) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := validateSyncConfig(config); err != nil {
		return usageError(err)
	}
	if err := ensureSyncPrivateDir(dir); err != nil {
		return err
	}
	lock, err := acquireSyncStateLock(dir)
	if err != nil {
		return err
	}
	defer lock.Close()

	stateStore := client.NewFileStateStore(dir)
	state, err := stateStore.Load()
	if err != nil {
		return err
	}
	device, err := client.NewKeyStore(dir).Load()
	if err != nil {
		return err
	}
	if device.Kind != "machine" {
		return usageError(errors.New("sync is available only on machine devices"))
	}
	if deps.Commands == nil {
		deps.Commands = execCommandRunner{}
	}
	if deps.Now == nil {
		deps.Now = time.Now
	}
	if deps.Monotonic == nil {
		deps.Monotonic = time.Now
	}
	if deps.Sleep == nil {
		deps.Sleep = time.Sleep
	}
	now := deps.Now()
	alert := newSyncAlerter(&state, config, deps.Commands, errOut, now)
	var response client.MachineSyncResponse
	var v3Items map[string]client.MachineItem
	var fetchErr error
	if deps.Fetch != nil {
		response, fetchErr = deps.Fetch(ctx, device)
	} else {
		v3Items, fetchErr = fetchSyncItemsV3(ctx, dir, device, deps.API)
		if fetchErr == nil {
			state, fetchErr = stateStore.Load()
		}
	}
	if fetchErr != nil {
		if isSyncVerificationFetchError(fetchErr) || isSyncAuthError(fetchErr) || isSyncNonOfflineHTTPError(fetchErr) {
			state.LastFailure = syncTimePointer(now.Unix())
			state.FailureReason = "verification"
			alert("verification", "machine sync verification failed; host credentials unchanged.")
			if err := stateStore.Save(state); err != nil {
				return err
			}
			return &cliError{code: exitVerification, err: errors.New("machine sync verification failed")}
		}
		reason := syncOfflineReason(fetchErr)
		state.LastFailure = syncTimePointer(now.Unix())
		state.FailureReason = reason
		if err := handleSyncOffline(&state, config, dir, now, reason, alert); err != nil {
			return err
		}
		if err := stateStore.Save(state); err != nil {
			return err
		}
		return &cliError{code: exitServer, err: errors.New("machine sync unavailable; local credentials retained")}
	}

	candidate := cloneSyncState(state)
	items := v3Items
	if deps.Fetch != nil {
		items, err = verifyMachineItemsForSync(&candidate, device, response)
	}
	if err != nil {
		state.LastFailure = syncTimePointer(now.Unix())
		state.FailureReason = "verification"
		alert("verification", "machine sync verification failed; host credentials unchanged.")
		if saveErr := stateStore.Save(state); saveErr != nil {
			return saveErr
		}
		return &cliError{code: exitVerification, err: errors.New("machine sync verification failed")}
	}
	plan, err := prepareSyncHostPlan(candidate, device, items, config)
	if err != nil {
		if !isSyncVerificationFetchError(err) {
			return err
		}
		state.LastFailure = syncTimePointer(now.Unix())
		state.FailureReason = "verification"
		alert("verification", "machine sync verification failed; host credentials unchanged.")
		if saveErr := stateStore.Save(state); saveErr != nil {
			return saveErr
		}
		return &cliError{code: exitVerification, err: errors.New("machine sync verification failed")}
	}
	defer plan.zeroValues()
	if plan.invalidNames > 0 {
		alert("invalid-name", "machine sync contained credential names that cannot be used; they were skipped.")
	}
	if plan.collisions > 0 {
		alert("name-collision", "machine sync contained colliding credential names; the colliding items were skipped.")
	}
	for _, held := range plan.held {
		alert("held:"+held.name+":"+held.fingerprint, fmt.Sprintf("the new value of %s broke a service earlier and is on hold; store a corrected value.", held.label))
	}
	transaction, err := prepareSyncHostTransaction(ctx, config, dir, plan, deps.Commands)
	if err != nil {
		return err
	}
	transaction.applyState(&candidate)
	summary, err := finishSyncHostTransaction(ctx, config, plan, transaction, &candidate, deps, alert)
	if err != nil {
		transaction.rollbackAll()
		return err
	}
	candidate.LastSuccess = syncTimePointer(now.Unix())
	candidate.OfflineSince = nil
	candidate.OfflineReason = ""
	candidate.WarnedOfflineHours = []float64{}
	candidate.StaleWiped = false
	if err := stateStore.Save(candidate); err != nil {
		transaction.rollbackAll()
		return err
	}
	if err := transaction.cleanupRemovedBackups(); err != nil {
		return err
	}
	if _, err := fmt.Fprintf(out, "updated %d, unchanged %d, removed %d, restarted units: %s\n", summary.updated, summary.unchanged, summary.removed, strings.Join(summary.restarted, ", ")); err != nil {
		return fmt.Errorf("%w: write sync result: %v", client.ErrInvalidState, err)
	}
	return nil
}

// fetchSyncItemsV3 uses the same trust and grant verification as other v3 consumers.
// Refuse the entire update when any row is rejected: treating it as a deletion
// could remove a credential currently used by a host service.
func fetchSyncItemsV3(ctx context.Context, dir string, device client.Device, api string) (map[string]client.MachineItem, error) {
	snapshot, err := loadMachineSnapshotV3(ctx, dir, device, api)
	if err != nil {
		return nil, err
	}
	if len(snapshot.sync.Items) > maxSyncItems || len(snapshot.needsApproval) != 0 {
		return nil, &verificationError{err: errors.New("machine sync contains unverified items")}
	}
	items := make(map[string]client.MachineItem, len(snapshot.items))
	for id, row := range snapshot.items {
		items[id] = client.MachineItem{ItemID: row.ItemID, Version: row.Version,
			Label: snapshot.labels[id], Ciphertext: row.Ciphertext, WrappedDEK: row.WrappedDEK}
	}
	return items, nil
}

func isSyncAuthError(err error) bool {
	var httpErr *client.HTTPError
	if !errors.As(err, &httpErr) {
		return false
	}
	return httpErr.StatusCode == 401 || httpErr.StatusCode == 403
}

func isSyncVerificationFetchError(err error) bool {
	var verification *verificationError
	if errors.As(err, &verification) {
		return true
	}
	var rollback client.ErrRollback
	if errors.As(err, &rollback) {
		return true
	}
	return errors.Is(err, client.ErrResponseBodyTooLarge) || strings.Contains(err.Error(), "decode machine sync response")
}

func isSyncNonOfflineHTTPError(err error) bool {
	var httpErr *client.HTTPError
	if !errors.As(err, &httpErr) {
		return false
	}
	return httpErr.StatusCode < 500 && httpErr.StatusCode != 408 && httpErr.StatusCode != 429
}

func syncOfflineReason(err error) string {
	var httpErr *client.HTTPError
	if errors.As(err, &httpErr) {
		return fmt.Sprintf("http %d", httpErr.StatusCode)
	}
	return "network"
}

func syncTimePointer(value int64) *int64 {
	return &value
}

func cloneSyncState(state client.State) client.State {
	clone := state
	clone.PinnedRoster.Members = append([]string(nil), state.PinnedRoster.Members...)
	clone.Items = make(map[string]string, len(state.Items))
	for key, value := range state.Items {
		clone.Items[key] = value
	}
	clone.Credentials = make(map[string]client.CredentialRecord, len(state.Credentials))
	for key, value := range state.Credentials {
		clone.Credentials[key] = value
	}
	clone.PreviousCredentials = make(map[string]client.CredentialRecord, len(state.PreviousCredentials))
	for key, value := range state.PreviousCredentials {
		clone.PreviousCredentials[key] = value
	}
	clone.WarnedOfflineHours = append([]float64(nil), state.WarnedOfflineHours...)
	clone.AlertTimes = make(map[string]int64, len(state.AlertTimes))
	for key, value := range state.AlertTimes {
		clone.AlertTimes[key] = value
	}
	clone.Held = make(map[string]string, len(state.Held))
	for key, value := range state.Held {
		clone.Held[key] = value
	}
	if state.LastSuccess != nil {
		value := *state.LastSuccess
		clone.LastSuccess = &value
	}
	if state.LastFailure != nil {
		value := *state.LastFailure
		clone.LastFailure = &value
	}
	if state.OfflineSince != nil {
		value := *state.OfflineSince
		clone.OfflineSince = &value
	}
	return clone
}

func ensureSyncPrivateDir(path string) error {
	if path == "" {
		return client.ErrInvalidState
	}
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		if err := os.MkdirAll(path, 0o700); err != nil {
			return fmt.Errorf("%w: create sync state directory: %v", client.ErrInvalidState, err)
		}
		info, err = os.Lstat(path)
	}
	if err != nil || info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return fmt.Errorf("%w: sync state directory unavailable", client.ErrInvalidState)
	}
	if err := os.Chmod(path, 0o700); err != nil {
		return fmt.Errorf("%w: protect sync state directory: %v", client.ErrInvalidState, err)
	}
	return nil
}

func syncCredentialName(label string) (string, error) {
	if label == "" {
		return "", errors.New("invalid credential label")
	}
	var mapped strings.Builder
	for _, character := range label {
		switch {
		case character == ':':
			mapped.WriteByte('.')
		case character >= 'A' && character <= 'Z', character >= 'a' && character <= 'z', character >= '0' && character <= '9', strings.ContainsRune("._-", character):
			mapped.WriteRune(character)
		default:
			mapped.WriteByte('_')
		}
	}
	name := "lk." + mapped.String()
	if name == "." || name == ".." || strings.ContainsRune(name, '/') || len(name) > 200 {
		return "", errors.New("invalid credential name")
	}
	return name, nil
}

func credentialFingerprint(value []byte) string {
	hash := sha256.Sum256(value)
	return hex.EncodeToString(hash[:])[:12]
}

func verifyMachineItemsForSync(state *client.State, device client.Device, response client.MachineSyncResponse) (map[string]client.MachineItem, error) {
	if len(response.Items) > maxSyncItems {
		return nil, &verificationError{err: errors.New("machine sync returned too many items")}
	}
	latest, err := verifyRosterState(state, response.Rosters)
	if err != nil {
		return nil, err
	}
	return verifyMachineItems(latest, device, response, state)
}

func prepareSyncHostPlan(state client.State, device client.Device, items map[string]client.MachineItem, config syncConfig) (syncHostPlan, error) {
	if err := ensureSyncPrivateDir(config.CredstoreDir); err != nil {
		return syncHostPlan{}, err
	}
	if len(items) > maxSyncItems {
		return syncHostPlan{}, &verificationError{err: errors.New("machine sync returned too many items")}
	}
	keys, err := device.Keys()
	if err != nil {
		return syncHostPlan{}, &verificationError{err: errors.New("machine device keys are invalid")}
	}
	defer zeroDeviceKeys(&keys)
	plan := syncHostPlan{removedRecords: make(map[string]client.CredentialRecord)}
	currentNames := make(map[string]bool, len(items))
	ids := make([]string, 0, len(items))
	for itemID := range items {
		ids = append(ids, itemID)
	}
	sort.Strings(ids)
	// Like v1: a label that cannot be mapped is skipped, and two labels that map to the
	// same credential name are both skipped (never let an ambiguous mapping replace a file).
	nameCount := make(map[string]int, len(ids))
	itemNames := make(map[string]string, len(ids))
	for _, itemID := range ids {
		name, err := syncCredentialName(items[itemID].Label)
		if err != nil {
			plan.invalidNames++
			continue
		}
		itemNames[itemID] = name
		nameCount[name]++
	}
	for _, itemID := range ids {
		item := items[itemID]
		name, ok := itemNames[itemID]
		if !ok {
			continue
		}
		currentNames[name] = true
		if nameCount[name] > 1 {
			plan.collisions++
			continue
		}
		dek, err := core.UnwrapForDevice(keys.EncryptionPrivate, item.WrappedDEK, "dek", device.DeviceID, item.ItemID, item.Version)
		if err != nil {
			return syncHostPlan{}, &verificationError{err: errors.New("could not unwrap machine item")}
		}
		value, err := core.OpenItem(dek, item.Ciphertext, item.ItemID, item.Version)
		zeroBytes(dek)
		if err != nil {
			return syncHostPlan{}, &verificationError{err: errors.New("could not decrypt machine item")}
		}
		if len(value) == 0 || len(value) > maxSyncValueBytes {
			zeroBytes(value)
			return syncHostPlan{}, &verificationError{err: errors.New("machine sync item value is too large")}
		}
		fingerprint := credentialFingerprint(value)
		record := client.CredentialRecord{Label: item.Label, Fingerprint: fingerprint, ItemID: item.ItemID, Version: item.Version}
		if state.Held[name] == fingerprint {
			zeroBytes(value)
			plan.held = append(plan.held, heldItem{name: name, label: item.Label, fingerprint: fingerprint})
			plan.unchanged++
			continue
		}
		delete(state.Held, name)
		old, exists := state.Credentials[name]
		hasFile, err := syncRegularFileExists(config.CredstoreDir, name)
		if err != nil {
			zeroBytes(value)
			return syncHostPlan{}, err
		}
		if exists && old.Fingerprint == fingerprint && hasFile {
			state.Credentials[name] = record
			plan.unchanged++
			zeroBytes(value)
			continue
		}
		update := &syncCredentialUpdate{name: name, record: record, value: value, hadFile: hasFile}
		if exists {
			previous := old
			update.old = &previous
		}
		plan.updates = append(plan.updates, update)
	}
	for name := range state.Credentials {
		if !currentNames[name] {
			plan.removed = append(plan.removed, name)
			plan.removedRecords[name] = state.Credentials[name]
		}
	}
	sort.Slice(plan.removed, func(i, j int) bool { return plan.removed[i] < plan.removed[j] })
	return plan, nil
}

func (p *syncHostPlan) zeroValues() {
	if p == nil {
		return
	}
	for _, update := range p.updates {
		zeroBytes(update.value)
		update.value = nil
	}
}

func prepareSyncHostTransaction(ctx context.Context, config syncConfig, stateDir string, plan syncHostPlan, commands commandRunner) (*syncHostTransaction, error) {
	prevDir := filepath.Join(stateDir, "prev")
	if err := ensureSyncPrivateDir(prevDir); err != nil {
		return nil, err
	}
	transaction := &syncHostTransaction{credstore: config.CredstoreDir, updates: plan.updates, removed: make(map[string]string), removedLive: make(map[string]bool)}
	cleanup := func() {
		for _, update := range plan.updates {
			if update.tempPath != "" {
				_ = os.Remove(update.tempPath)
			}
		}
	}
	for _, update := range plan.updates {
		temporary, err := encryptSyncCredential(ctx, commands, config.CredstoreDir, update.name, update.value)
		if err != nil {
			cleanup()
			return nil, err
		}
		update.tempPath = temporary
	}
	for _, update := range plan.updates {
		if update.old != nil && update.hadFile {
			backup, err := backupSyncCredential(config.CredstoreDir, prevDir, update.name)
			if err != nil {
				cleanup()
				return nil, err
			}
			update.backupPath = backup
		}
	}
	for _, name := range plan.removed {
		if _, exists := plan.removedRecords[name]; !exists {
			continue
		}
		hasFile, err := syncRegularFileExists(config.CredstoreDir, name)
		if err != nil {
			cleanup()
			return nil, err
		}
		if hasFile {
			backup, err := backupSyncCredential(config.CredstoreDir, prevDir, name)
			if err != nil {
				cleanup()
				return nil, err
			}
			transaction.removed[name] = backup
		}
	}
	for _, update := range plan.updates {
		if err := replaceSyncCredential(update.tempPath, config.CredstoreDir, update.name); err != nil {
			if _, statErr := os.Lstat(update.tempPath); errors.Is(statErr, os.ErrNotExist) {
				update.applied = true
			}
			transaction.rollbackAll()
			cleanup()
			return nil, err
		}
		update.tempPath = ""
		update.applied = true
	}
	return transaction, nil
}

func finishSyncHostTransaction(ctx context.Context, config syncConfig, plan syncHostPlan, transaction *syncHostTransaction, state *client.State, deps syncDependencies, alert func(string, string)) (syncSummary, error) {
	summary := syncSummary{updated: len(plan.updates), unchanged: plan.unchanged}
	for _, update := range plan.updates {
		units, failedUnit := restartSyncDependents(ctx, update.name, config.SystemdRoots, deps)
		summary.restarted = appendUniqueStrings(summary.restarted, units...)
		if failedUnit == "" {
			continue
		}
		if err := transaction.rollbackUpdate(update); err != nil {
			return syncSummary{}, err
		}
		if update.old != nil {
			state.Credentials[update.name] = *update.old
		} else {
			delete(state.Credentials, update.name)
		}
		state.Held[update.name] = update.record.Fingerprint
		if summary.updated > 0 {
			summary.updated--
		}
		_ = restartSyncUnit(ctx, failedUnit, deps)
		alert("rollback:"+update.name+":"+failedUnit, fmt.Sprintf("new value broke %s, rolled back.", failedUnit))
	}
	for _, name := range plan.removed {
		// v1: delete the file, do not restart; tell the operator which units lose it.
		if units := discoverSyncDependents(ctx, name, config.SystemdRoots, deps.Commands); len(units) > 0 {
			alert("removed:"+name, fmt.Sprintf("%s is no longer granted to this host and the local copy was deleted; %s will not get it on their next restart.", name, strings.Join(units, ", ")))
		}
		removed, err := transaction.removeCredential(name)
		if err != nil {
			return syncSummary{}, err
		}
		if removed {
			transaction.removedLive[name] = true
		}
		summary.removed++
		delete(state.Credentials, name)
		delete(state.PreviousCredentials, name)
		delete(state.Held, name)
	}
	return summary, nil
}

func (transaction *syncHostTransaction) applyState(state *client.State) {
	for _, update := range transaction.updates {
		if update.old != nil && update.backupPath != "" {
			state.PreviousCredentials[update.name] = *update.old
		}
		if update.applied {
			state.Credentials[update.name] = update.record
		}
	}
}

func (transaction *syncHostTransaction) rollbackUpdate(update *syncCredentialUpdate) error {
	if !update.applied {
		return nil
	}
	if update.backupPath != "" {
		if err := restoreSyncBackup(update.backupPath, transaction.credstore, update.name); err != nil {
			return err
		}
	} else {
		if _, err := transaction.removeCredential(update.name); err != nil {
			return err
		}
	}
	update.applied = false
	return nil
}

func (transaction *syncHostTransaction) rollbackAll() {
	for _, update := range transaction.updates {
		_ = transaction.rollbackUpdate(update)
	}
	for name, backup := range transaction.removed {
		if transaction.removedLive[name] {
			_ = restoreSyncBackup(backup, transaction.credstore, name)
		}
	}
}

func (transaction *syncHostTransaction) cleanupRemovedBackups() error {
	for name, backup := range transaction.removed {
		if !transaction.removedLive[name] {
			continue
		}
		if err := removeSyncBackup(backup); err != nil {
			return err
		}
	}
	return nil
}

func (transaction *syncHostTransaction) removeCredential(name string) (bool, error) {
	path, err := syncCredentialPath(transaction.credstore, name)
	if err != nil {
		return false, err
	}
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("%w: inspect credential: %v", client.ErrInvalidState, err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return false, fmt.Errorf("%w: managed credential is not a regular file", client.ErrInvalidState)
	}
	if err := os.Remove(path); err != nil {
		return false, fmt.Errorf("%w: remove credential: %v", client.ErrInvalidState, err)
	}
	if err := syncDirectory(transaction.credstore); err != nil {
		return false, err
	}
	return true, nil
}

func removeSyncBackup(path string) error {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil || info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return fmt.Errorf("%w: inspect previous credential", client.ErrInvalidState)
	}
	if err := os.Remove(path); err != nil {
		return fmt.Errorf("%w: remove previous credential: %v", client.ErrInvalidState, err)
	}
	return syncDirectory(filepath.Dir(path))
}

func encryptSyncCredential(ctx context.Context, commands commandRunner, credstore, name string, value []byte) (string, error) {
	if _, err := syncCredentialPath(credstore, name); err != nil {
		return "", err
	}
	temporary, err := os.CreateTemp(credstore, ".lionkey-credential-")
	if err != nil {
		return "", fmt.Errorf("%w: create credential temp file: %v", client.ErrInvalidState, err)
	}
	temporaryPath := temporary.Name()
	if err := temporary.Chmod(0o600); err != nil {
		_ = temporary.Close()
		_ = os.Remove(temporaryPath)
		return "", fmt.Errorf("%w: protect credential temp file: %v", client.ErrInvalidState, err)
	}
	if err := temporary.Close(); err != nil {
		_ = os.Remove(temporaryPath)
		return "", fmt.Errorf("%w: close credential temp file: %v", client.ErrInvalidState, err)
	}
	result, runErr := runSyncCommand(ctx, commands, []string{"systemd-creds", "encrypt", "--name=" + name, "-", temporaryPath}, value, syncCommandTimeout)
	if runErr != nil || result.ExitCode != 0 {
		_ = os.Remove(temporaryPath)
		return "", fmt.Errorf("%w: credential encryption failed", client.ErrInvalidState)
	}
	info, err := os.Lstat(temporaryPath)
	if err != nil || info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		_ = os.Remove(temporaryPath)
		return "", fmt.Errorf("%w: credential encryption produced no file", client.ErrInvalidState)
	}
	file, err := os.OpenFile(temporaryPath, os.O_RDWR, 0)
	if err != nil {
		_ = os.Remove(temporaryPath)
		return "", fmt.Errorf("%w: open encrypted credential: %v", client.ErrInvalidState, err)
	}
	syncErr := file.Sync()
	closeErr := file.Close()
	if syncErr != nil || closeErr != nil {
		_ = os.Remove(temporaryPath)
		return "", fmt.Errorf("%w: sync encrypted credential", client.ErrInvalidState)
	}
	if err := os.Chmod(temporaryPath, 0o600); err != nil {
		_ = os.Remove(temporaryPath)
		return "", fmt.Errorf("%w: protect encrypted credential", client.ErrInvalidState)
	}
	return temporaryPath, nil
}

func backupSyncCredential(credstore, prevDir, name string) (string, error) {
	source, err := syncCredentialPath(credstore, name)
	if err != nil {
		return "", err
	}
	if _, err := os.Lstat(source); err != nil {
		return "", fmt.Errorf("%w: inspect previous credential: %v", client.ErrInvalidState, err)
	}
	destination, err := syncCredentialPath(prevDir, name)
	if err != nil {
		return "", err
	}
	temporary, err := os.CreateTemp(prevDir, ".lionkey-previous-")
	if err != nil {
		return "", fmt.Errorf("%w: create previous credential: %v", client.ErrInvalidState, err)
	}
	temporaryPath := temporary.Name()
	if err := temporary.Chmod(0o600); err != nil {
		_ = temporary.Close()
		_ = os.Remove(temporaryPath)
		return "", fmt.Errorf("%w: protect previous credential: %v", client.ErrInvalidState, err)
	}
	sourceFile, err := os.Open(source)
	if err != nil {
		_ = temporary.Close()
		_ = os.Remove(temporaryPath)
		return "", fmt.Errorf("%w: open previous credential: %v", client.ErrInvalidState, err)
	}
	_, copyErr := io.Copy(temporary, sourceFile)
	closeSourceErr := sourceFile.Close()
	syncErr := temporary.Sync()
	closeTempErr := temporary.Close()
	if copyErr != nil || closeSourceErr != nil || syncErr != nil || closeTempErr != nil {
		_ = os.Remove(temporaryPath)
		return "", fmt.Errorf("%w: copy previous credential", client.ErrInvalidState)
	}
	if err := os.Rename(temporaryPath, destination); err != nil {
		_ = os.Remove(temporaryPath)
		return "", fmt.Errorf("%w: save previous credential: %v", client.ErrInvalidState, err)
	}
	if err := os.Chmod(destination, 0o600); err != nil {
		return "", fmt.Errorf("%w: protect previous credential: %v", client.ErrInvalidState, err)
	}
	if err := syncDirectory(prevDir); err != nil {
		return "", err
	}
	return destination, nil
}

func replaceSyncCredential(temporary, credstore, name string) error {
	destination, err := syncCredentialPath(credstore, name)
	if err != nil {
		return err
	}
	if err := os.Rename(temporary, destination); err != nil {
		return fmt.Errorf("%w: install credential: %v", client.ErrInvalidState, err)
	}
	if err := os.Chmod(destination, 0o600); err != nil {
		return fmt.Errorf("%w: protect installed credential: %v", client.ErrInvalidState, err)
	}
	return syncDirectory(credstore)
}

func restoreSyncBackup(backup, credstore, name string) error {
	temporary, err := os.CreateTemp(credstore, ".lionkey-rollback-")
	if err != nil {
		return fmt.Errorf("%w: create rollback temp file: %v", client.ErrInvalidState, err)
	}
	temporaryPath := temporary.Name()
	if err := temporary.Chmod(0o600); err != nil {
		_ = temporary.Close()
		_ = os.Remove(temporaryPath)
		return fmt.Errorf("%w: protect rollback temp file: %v", client.ErrInvalidState, err)
	}
	source, err := os.Open(backup)
	if err != nil {
		_ = temporary.Close()
		_ = os.Remove(temporaryPath)
		return fmt.Errorf("%w: open rollback backup: %v", client.ErrInvalidState, err)
	}
	_, copyErr := io.Copy(temporary, source)
	closeSourceErr := source.Close()
	syncErr := temporary.Sync()
	closeTempErr := temporary.Close()
	if copyErr != nil || closeSourceErr != nil || syncErr != nil || closeTempErr != nil {
		_ = os.Remove(temporaryPath)
		return fmt.Errorf("%w: copy rollback backup", client.ErrInvalidState)
	}
	if err := replaceSyncCredential(temporaryPath, credstore, name); err != nil {
		_ = os.Remove(temporaryPath)
		return err
	}
	return nil
}

func syncCredentialPath(root, name string) (string, error) {
	if root == "" || name == "" || name == "." || name == ".." || strings.ContainsAny(name, `/\\`) {
		return "", fmt.Errorf("%w: unsafe credential path", client.ErrInvalidState)
	}
	cleanRoot, err := filepath.Abs(root)
	if err != nil {
		return "", fmt.Errorf("%w: unsafe credential path", client.ErrInvalidState)
	}
	path := filepath.Join(cleanRoot, name)
	if filepath.Dir(path) != cleanRoot {
		return "", fmt.Errorf("%w: unsafe credential path", client.ErrInvalidState)
	}
	return path, nil
}

func syncRegularFileExists(root, name string) (bool, error) {
	path, err := syncCredentialPath(root, name)
	if err != nil {
		return false, err
	}
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("%w: inspect credential: %v", client.ErrInvalidState, err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return false, fmt.Errorf("%w: managed credential is not a regular file", client.ErrInvalidState)
	}
	return true, nil
}

func syncDirectory(path string) error {
	directory, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("%w: open directory for sync: %v", client.ErrInvalidState, err)
	}
	syncErr := directory.Sync()
	closeErr := directory.Close()
	if syncErr != nil || closeErr != nil {
		return fmt.Errorf("%w: sync directory", client.ErrInvalidState)
	}
	return nil
}

func restartSyncDependents(ctx context.Context, name string, roots []string, deps syncDependencies) ([]string, string) {
	units := discoverSyncDependents(ctx, name, roots, deps.Commands)
	restarted := make([]string, 0, len(units))
	for _, unit := range units {
		if !syncUnitActive(ctx, unit, deps.Commands) {
			continue
		}
		if !restartSyncUnit(ctx, unit, deps) {
			return restarted, unit
		}
		restarted = append(restarted, unit)
	}
	return restarted, ""
}

func discoverSyncDependents(ctx context.Context, name string, roots []string, commands commandRunner) []string {
	candidates := make(map[string]bool)
	for _, root := range roots {
		rootPath := filepath.Clean(root)
		info, err := os.Stat(rootPath)
		if err != nil || !info.IsDir() {
			continue
		}
		_ = filepath.WalkDir(rootPath, func(path string, entry os.DirEntry, walkErr error) error {
			if walkErr != nil || entry == nil || entry.IsDir() {
				return nil
			}
			if entry.Type()&os.ModeSymlink != 0 {
				return nil
			}
			data, err := os.ReadFile(path)
			if err != nil || !syncUnitReferences(string(data), name) {
				return nil
			}
			if unit := syncUnitName(rootPath, path); unit != "" {
				candidates[unit] = true
			}
			return nil
		})
	}
	units := make([]string, 0, len(candidates))
	for unit := range candidates {
		units = append(units, unit)
	}
	sort.Strings(units)
	for _, unit := range units {
		_, _ = runSyncCommand(ctx, commands, []string{"systemctl", "cat", unit}, nil, syncCommandTimeout)
	}
	return units
}

func syncUnitName(root, path string) string {
	relative, err := filepath.Rel(root, path)
	if err != nil || relative == "." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
		return ""
	}
	parts := strings.Split(filepath.ToSlash(relative), "/")
	if len(parts) >= 2 && strings.HasSuffix(parts[len(parts)-2], ".d") {
		return strings.TrimSuffix(parts[len(parts)-2], ".d")
	}
	return parts[len(parts)-1]
}

func syncUnitReferences(text, name string) bool {
	for _, rawLine := range strings.Split(text, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, value, found := strings.Cut(line, "=")
		if !found {
			continue
		}
		key = strings.TrimSpace(key)
		if key == "ImportCredential" {
			for _, pattern := range strings.Fields(value) {
				if matched, err := filepath.Match(pattern, name); err == nil && matched {
					return true
				}
			}
			continue
		}
		if key != "LoadCredentialEncrypted" && key != "LoadCredential" && key != "SetCredentialEncrypted" {
			continue
		}
		for _, token := range strings.Fields(value) {
			if syncCredentialTokenMatches(token, name) {
				return true
			}
		}
	}
	return false
}

func syncCredentialTokenMatches(token, name string) bool {
	if token == name {
		return true
	}
	if index := strings.IndexByte(token, ':'); index > 0 && token[:index] == name {
		return true
	}
	return false
}

func syncUnitActive(ctx context.Context, unit string, commands commandRunner) bool {
	result, err := runSyncCommand(ctx, commands, []string{"systemctl", "is-active", unit}, nil, syncCommandTimeout)
	return err == nil && result.ExitCode == 0
}

func restartSyncUnit(ctx context.Context, unit string, deps syncDependencies) bool {
	result, err := runSyncCommand(ctx, deps.Commands, []string{"systemctl", "try-restart", unit}, nil, syncCommandTimeout)
	if err != nil || result.ExitCode != 0 {
		return false
	}
	deadline := deps.Monotonic().Add(syncRestartTimeout)
	for polls := 0; polls <= 40; polls++ {
		if syncUnitActive(ctx, unit, deps.Commands) {
			return true
		}
		if deps.Monotonic().After(deadline) {
			return false
		}
		deps.Sleep(500 * time.Millisecond)
	}
	return false
}

func runSyncCommand(ctx context.Context, commands commandRunner, argv []string, stdin []byte, timeout time.Duration) (commandResult, error) {
	if commands == nil {
		commands = execCommandRunner{}
	}
	commandContext, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	return commands.Run(commandContext, argv, stdin)
}

func appendUniqueStrings(values []string, additions ...string) []string {
	seen := make(map[string]bool, len(values)+len(additions))
	for _, value := range values {
		seen[value] = true
	}
	for _, value := range additions {
		if !seen[value] {
			values = append(values, value)
			seen[value] = true
		}
	}
	sort.Strings(values)
	return values
}

func newSyncAlerter(state *client.State, config syncConfig, commands commandRunner, errOut io.Writer, now time.Time) func(string, string) {
	if errOut == nil {
		errOut = io.Discard
	}
	return func(key, message string) {
		if state.AlertTimes == nil {
			state.AlertTimes = make(map[string]int64)
		}
		current := now.Unix()
		if previous, ok := state.AlertTimes[key]; ok && current-previous < int64(alertDedupDuration/time.Second) {
			return
		}
		state.AlertTimes[key] = current
		if len(config.AlertCommand) == 0 {
			_, _ = fmt.Fprintf(errOut, "lionkey sync alert [priority=err]: %s\n", message)
			return
		}
		result, err := runSyncCommand(context.Background(), commands, config.AlertCommand, []byte(message), syncCommandTimeout)
		if err != nil || result.ExitCode != 0 {
			_, _ = fmt.Fprintf(errOut, "lionkey sync alert [priority=err]: %s\n", message)
		}
	}
}

func handleSyncOffline(state *client.State, config syncConfig, dir string, now time.Time, reason string, alert func(string, string)) error {
	sameState := state.OfflineSince != nil && state.OfflineReason == reason
	if state.OfflineSince == nil {
		state.OfflineSince = syncTimePointer(now.Unix())
	}
	state.OfflineReason = reason
	if !sameState {
		alert("offline:"+reason, syncOfflineAlert(reason))
	}
	if state.LastSuccess == nil {
		return nil
	}
	offlineSeconds := now.Unix() - *state.LastSuccess
	if offlineSeconds < 0 {
		offlineSeconds = 0
	}
	warned := make(map[float64]bool, len(state.WarnedOfflineHours))
	for _, value := range state.WarnedOfflineHours {
		warned[value] = true
	}
	for _, threshold := range config.WarnOfflineHours {
		if float64(offlineSeconds) >= threshold*3600 && !warned[threshold] {
			alert(fmt.Sprintf("offline-warn:%g", threshold), fmt.Sprintf("lionkey has been offline for more than %g hours.", threshold))
			warned[threshold] = true
		}
	}
	state.WarnedOfflineHours = state.WarnedOfflineHours[:0]
	for threshold := range warned {
		state.WarnedOfflineHours = append(state.WarnedOfflineHours, threshold)
	}
	sort.Float64s(state.WarnedOfflineHours)
	if float64(offlineSeconds) > config.MaxOfflineDays*24*3600 && !state.StaleWiped {
		if err := wipeSyncOwned(dir, config.CredstoreDir, state); err != nil {
			return err
		}
		state.StaleWiped = true
		alert("offline-stale", "the local credential cache exceeded the offline limit and was removed.")
	}
	return nil
}

func syncOfflineAlert(reason string) string {
	if reason == "network" {
		return "cloud is temporarily unreachable; keeping the last-known-good credentials."
	}
	return "cloud service is temporarily unavailable; keeping the last-known-good credentials."
}

func wipeSyncOwned(dir, credstore string, state *client.State) error {
	for name := range state.Credentials {
		if err := removeSyncCredentialIfPresent(credstore, name); err != nil {
			return err
		}
	}
	prevDir := filepath.Join(dir, "prev")
	for name := range state.PreviousCredentials {
		if err := removeSyncCredentialIfPresent(prevDir, name); err != nil {
			return err
		}
	}
	state.Credentials = make(map[string]client.CredentialRecord)
	state.PreviousCredentials = make(map[string]client.CredentialRecord)
	state.Held = make(map[string]string)
	return nil
}

func removeSyncCredentialIfPresent(root, name string) error {
	path, err := syncCredentialPath(root, name)
	if err != nil {
		return err
	}
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("%w: inspect managed credential: %v", client.ErrInvalidState, err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return fmt.Errorf("%w: managed credential is not a regular file", client.ErrInvalidState)
	}
	if err := os.Remove(path); err != nil {
		return fmt.Errorf("%w: remove managed credential: %v", client.ErrInvalidState, err)
	}
	return syncDirectory(root)
}
