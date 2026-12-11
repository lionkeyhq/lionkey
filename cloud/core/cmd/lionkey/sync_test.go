package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	core "lionkey.com.tw/core"
	"lionkey.com.tw/core/client"
)

type syncFakeCall struct {
	argv  []string
	stdin []byte
}

type syncFakeRunner struct {
	mu            sync.Mutex
	calls         []syncFakeCall
	unitText      string
	failEncryptAt int
	failRestartAt int
	encrypts      int
	restarts      int
	active        bool
}

func (f *syncFakeRunner) Run(_ context.Context, argv []string, stdin []byte) (commandResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, syncFakeCall{argv: append([]string(nil), argv...), stdin: append([]byte(nil), stdin...)})
	if len(argv) == 1 && argv[0] == "fake-alert" {
		return commandResult{}, nil
	}
	if len(argv) >= 2 && argv[0] == "systemd-creds" && argv[1] == "encrypt" {
		f.encrypts++
		if f.failEncryptAt != 0 && f.encrypts == f.failEncryptAt {
			return commandResult{ExitCode: 1}, errors.New("fake encrypt failure")
		}
		path := argv[len(argv)-1]
		if err := os.WriteFile(path, append([]byte("encrypted:"), stdin...), 0o600); err != nil {
			return commandResult{ExitCode: 1}, err
		}
		return commandResult{}, nil
	}
	if len(argv) >= 2 && argv[0] == "systemctl" {
		switch argv[1] {
		case "cat":
			return commandResult{Stdout: []byte(f.unitText)}, nil
		case "is-active":
			if f.active {
				return commandResult{}, nil
			}
			return commandResult{ExitCode: 3}, nil
		case "try-restart":
			f.restarts++
			if f.failRestartAt != 0 && f.restarts == f.failRestartAt {
				return commandResult{ExitCode: 1}, errors.New("fake restart failure")
			}
			return commandResult{}, nil
		}
	}
	return commandResult{ExitCode: 1}, fmt.Errorf("unexpected fake command")
}

func syncTestConfig(t *testing.T) (string, syncConfig, *syncFakeRunner) {
	t.Helper()
	base := t.TempDir()
	stateDir := filepath.Join(base, "state")
	root := filepath.Join(base, "systemd")
	if err := os.MkdirAll(root, 0o700); err != nil {
		t.Fatal(err)
	}
	runner := &syncFakeRunner{active: true}
	return stateDir, syncConfig{
		CredstoreDir:     filepath.Join(base, "credstore"),
		SystemdRoots:     []string{root},
		MaxOfflineDays:   7,
		WarnOfflineHours: []float64{24, 72},
	}, runner
}

// syncV3Setup gives each sync test an enrolled machine and a v3 Worker.
func syncV3Setup(t *testing.T) (*vaultFixture, *fakeV3, string, syncConfig, *syncFakeRunner) {
	t.Helper()
	fx, server, dir, _, recovery := stdAddSetup(t, "m1")
	t.Cleanup(recovery.Zero)
	_, config, runner := syncTestConfig(t)
	return fx, server, dir, config, runner
}

func syncTestResponse(t *testing.T, fx *vaultFixture, value string) client.MachineSyncResponseV3 {
	t.Helper()
	return client.MachineSyncResponseV3{Items: []client.MachineItemV3{
		syncItemForTest(t, fx, "item-1", "service:key", "1", value),
	}}
}

func syncItemForTest(t *testing.T, fx *vaultFixture, itemID, label, version, value string) client.MachineItemV3 {
	t.Helper()
	return fxItem(t, fx, "m1", "m1", "m1", itemID, version, label, []byte(value), nil)
}

func runSyncTest(t *testing.T, server *fakeV3, stateDir string, config syncConfig, runner *syncFakeRunner, now int64, response client.MachineSyncResponseV3, fetchErr error) (string, error) {
	t.Helper()
	server.mu.Lock()
	server.sync = response
	server.mu.Unlock()
	const route = "GET /v3/machine/sync"
	server.unfail(route)
	server.handle(route, nil)
	if fetchErr != nil {
		var httpErr *client.HTTPError
		if errors.As(fetchErr, &httpErr) {
			server.fail(route, httpErr.StatusCode, "unavailable")
		} else {
			server.handle(route, func(w http.ResponseWriter, _ *http.Request) {
				conn, _, err := w.(http.Hijacker).Hijack()
				if err == nil {
					_ = conn.Close()
				}
			})
		}
	}
	var output, errOutput bytes.Buffer
	err := runSyncWithDeps(context.Background(), config, stateDir, &output, &errOutput, syncDependencies{
		API: server.url(), Commands: runner,
		Now:       func() time.Time { return time.Unix(now, 0) },
		Monotonic: func() time.Time { return time.Unix(now, 0) },
		Sleep:     func(time.Duration) {},
	})
	return output.String(), err
}

func TestSyncCredentialNameMatchesV1Mapping(t *testing.T) {
	for _, test := range []struct {
		label string
		name  string
	}{
		{"secret:opencode-web-server-password", "lk.secret.opencode-web-server-password"},
		{"a/b?c", "lk.a_b_c"},
		{"a:b", "lk.a.b"},
	} {
		got, err := syncCredentialName(test.label)
		if err != nil || got != test.name {
			t.Fatalf("syncCredentialName(%q) = %q, %v; want %q", test.label, got, err, test.name)
		}
	}
	if _, err := syncCredentialName(strings.Repeat("x", 199)); err == nil {
		t.Fatal("overlong credential name was accepted")
	}
}

func TestSyncUnchangedValueDoesNotEncryptOrRestart(t *testing.T) {
	fx, server, stateDir, config, runner := syncV3Setup(t)
	root := config.SystemdRoots[0]
	if err := os.WriteFile(filepath.Join(root, "api.service"), []byte("[Service]\nLoadCredentialEncrypted=lk.service.key\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	response := syncTestResponse(t, fx, "first")
	if _, err := runSyncTest(t, server, stateDir, config, runner, 1000, response, nil); err != nil {
		t.Fatal(err)
	}
	runner.calls = nil
	if _, err := runSyncTest(t, server, stateDir, config, runner, 2000, response, nil); err != nil {
		t.Fatal(err)
	}
	if runner.encrypts != 1 {
		t.Fatalf("encrypt calls = %d, want 1", runner.encrypts)
	}
	for _, call := range runner.calls {
		if len(call.argv) > 1 && call.argv[0] == "systemctl" && call.argv[1] == "try-restart" {
			t.Fatal("unchanged value restarted a unit")
		}
	}
}

func TestSyncSkipsInvalidAndCollidingNamesLikeV1(t *testing.T) {
	fx, server, stateDir, config, runner := syncV3Setup(t)
	response := client.MachineSyncResponseV3{Items: []client.MachineItemV3{
		syncItemForTest(t, fx, "item-1", "ok:key", "1", "good"),
		syncItemForTest(t, fx, "item-2", "a:b", "1", "first"),
		syncItemForTest(t, fx, "item-3", "a.b", "1", "second"),
	}}
	output, err := runSyncTest(t, server, stateDir, config, runner, 1000, response, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(output, "updated 1,") {
		t.Fatalf("output = %q, want exactly one credential written", output)
	}
	entries, err := os.ReadDir(config.CredstoreDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != "lk.ok.key" {
		t.Fatalf("credstore = %v, want only lk.ok.key", entries)
	}
}

func TestSyncUnitReferencesMatching(t *testing.T) {
	for _, test := range []struct {
		text string
		want bool
	}{
		{"[Service]\nLoadCredentialEncrypted=lk.x\n", true},
		{"[Service]\nLoadCredentialEncrypted=lk.x:/etc/credstore.encrypted/lk.x\n", true},
		{"[Service]\nLoadCredential=other lk.x\n", true},
		{"[Service]\nSetCredentialEncrypted=lk.x:abc\n", true},
		{"[Service]\nImportCredential=lk.*\n", true},
		{"[Service]\nImportCredential=other.*\n", false},
		{"[Service]\n# LoadCredentialEncrypted=lk.x\n", false},
		{"[Service]\nLoadCredentialEncrypted=lk.xy\n", false},
		{"[Service]\nEnvironment=lk.x\n", false},
	} {
		if got := syncUnitReferences(test.text, "lk.x"); got != test.want {
			t.Fatalf("syncUnitReferences(%q) = %v, want %v", test.text, got, test.want)
		}
	}
}

func TestSyncChangedValueEncryptsOnStdinAndRestartsExactDependent(t *testing.T) {
	fx, server, stateDir, config, runner := syncV3Setup(t)
	root := config.SystemdRoots[0]
	if err := os.WriteFile(filepath.Join(root, "api.service"), []byte("[Service]\nLoadCredential=lk.service.key:/run/key\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "other.service"), []byte("[Service]\nLoadCredentialEncrypted=lk.other\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	first := syncTestResponse(t, fx, "first")
	if _, err := runSyncTest(t, server, stateDir, config, runner, 1000, first, nil); err != nil {
		t.Fatal(err)
	}
	runner.calls = nil
	second := syncTestResponse(t, fx, "second")
	if output, err := runSyncTest(t, server, stateDir, config, runner, 2000, second, nil); err != nil {
		t.Fatal(err)
	} else if !strings.Contains(output, "updated 1") || !strings.Contains(output, "restarted units: api.service") {
		t.Fatalf("unexpected sync counts: %q", output)
	}
	var restarted []string
	for _, call := range runner.calls {
		if len(call.argv) > 1 && call.argv[0] == "systemctl" && call.argv[1] == "try-restart" {
			restarted = append(restarted, call.argv[len(call.argv)-1])
			if bytes.Contains([]byte(strings.Join(call.argv, " ")), []byte("second")) || bytes.Contains(call.stdin, []byte("second")) {
				t.Fatal("credential value appeared in systemctl argv/stdin")
			}
		}
	}
	if len(restarted) != 1 || restarted[0] != "api.service" {
		t.Fatalf("restarted units = %v", restarted)
	}
	for _, call := range runner.calls {
		if len(call.argv) > 1 && call.argv[0] == "systemd-creds" && call.argv[1] == "encrypt" {
			if string(call.stdin) != "second" || strings.Contains(strings.Join(call.argv, " "), "second") {
				t.Fatalf("encrypt did not receive value only on stdin: %#v", call)
			}
		}
	}
}

func TestSyncRevokedCredentialIsDeletedWithoutRestartAndAlerts(t *testing.T) {
	fx, server, stateDir, config, runner := syncV3Setup(t)
	config.AlertCommand = []string{"fake-alert"}
	root := config.SystemdRoots[0]
	if err := os.WriteFile(filepath.Join(root, "api.service"), []byte("[Service]\nSetCredentialEncrypted=lk.service.key:encrypted\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := runSyncTest(t, server, stateDir, config, runner, 1000, syncTestResponse(t, fx, "first"), nil); err != nil {
		t.Fatal(err)
	}
	runner.calls = nil
	if _, err := runSyncTest(t, server, stateDir, config, runner, 2000, client.MachineSyncResponseV3{}, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(config.CredstoreDir, "lk.service.key")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("revoked credential still exists: %v", err)
	}
	for _, call := range runner.calls {
		if len(call.argv) > 1 && call.argv[0] == "systemctl" && call.argv[1] == "try-restart" {
			t.Fatal("revoked credential restarted a unit")
		}
	}
	alerts := alertMessages(runner)
	if len(alerts) != 1 || !strings.Contains(alerts[0], "lk.service.key") || !strings.Contains(alerts[0], "api.service") {
		t.Fatalf("alerts = %v, want one removal alert naming the credential and api.service", alerts)
	}
}

func TestSyncFailedRestartRestoresPreviousAndHoldsValue(t *testing.T) {
	fx, server, stateDir, config, runner := syncV3Setup(t)
	root := config.SystemdRoots[0]
	if err := os.WriteFile(filepath.Join(root, "api.service"), []byte("[Service]\nLoadCredentialEncrypted=lk.service.key\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	first := syncTestResponse(t, fx, "first")
	if _, err := runSyncTest(t, server, stateDir, config, runner, 1000, first, nil); err != nil {
		t.Fatal(err)
	}
	runner.failRestartAt = runner.restarts + 1
	second := syncTestResponse(t, fx, "second")
	if _, err := runSyncTest(t, server, stateDir, config, runner, 2000, second, nil); err != nil {
		t.Fatal(err)
	}
	credential, err := os.ReadFile(filepath.Join(config.CredstoreDir, "lk.service.key"))
	if err != nil {
		t.Fatal(err)
	}
	if string(credential) != "encrypted:first" {
		t.Fatalf("failed restart did not restore previous credential: %q", credential)
	}
	state, err := client.NewFileStateStore(stateDir).Load()
	if err != nil {
		t.Fatal(err)
	}
	if state.Held["lk.service.key"] != credentialFingerprint([]byte("second")) {
		t.Fatalf("failed value was not held: %#v", state.Held)
	}
	if runner.restarts != 3 {
		t.Fatalf("restart calls = %d, want initial, failed update, and rollback restarts", runner.restarts)
	}
}

func TestSyncVerificationFailureLeavesHostUntouched(t *testing.T) {
	fx, server, stateDir, config, runner := syncV3Setup(t)
	first := syncTestResponse(t, fx, "first")
	if _, err := runSyncTest(t, server, stateDir, config, runner, 1000, first, nil); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(config.CredstoreDir, "lk.service.key")
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	bad := syncTestResponse(t, fx, "second")
	bad.Items[0].ItemSig = strings.Repeat("A", 86)
	bad.Items = append(bad.Items, syncItemForTest(t, fx, "item-2", "other:key", "1", "valid"))
	if _, err := runSyncTest(t, server, stateDir, config, runner, 2000, bad, nil); err == nil {
		t.Fatal("tampered response was accepted")
	}
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Fatal("verification failure changed the host credential")
	}
	state, err := client.NewFileStateStore(stateDir).Load()
	if err != nil {
		t.Fatal(err)
	}
	if state.Credentials["lk.service.key"].Fingerprint != credentialFingerprint([]byte("first")) || state.LastFailure == nil {
		t.Fatalf("verification failure advanced or lost state: %#v", state)
	}
	if runner.encrypts != 1 {
		t.Fatalf("verification failure invoked encryption: %d", runner.encrypts)
	}
	if _, err := os.Stat(filepath.Join(config.CredstoreDir, "lk.other.key")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("valid item was applied despite a rejected item: %v", err)
	}
}

func TestSyncEncryptionFailureRestoresAllPreviousFiles(t *testing.T) {
	fx, server, stateDir, config, runner := syncV3Setup(t)
	first := client.MachineSyncResponseV3{Items: []client.MachineItemV3{
		syncItemForTest(t, fx, "item-1", "one:key", "1", "one-old"),
		syncItemForTest(t, fx, "item-2", "two:key", "1", "two-old"),
	}}
	if _, err := runSyncTest(t, server, stateDir, config, runner, 1000, first, nil); err != nil {
		t.Fatal(err)
	}
	oneBefore, _ := os.ReadFile(filepath.Join(config.CredstoreDir, "lk.one.key"))
	twoBefore, _ := os.ReadFile(filepath.Join(config.CredstoreDir, "lk.two.key"))
	runner.failEncryptAt = runner.encrypts + 2
	second := client.MachineSyncResponseV3{Items: []client.MachineItemV3{
		syncItemForTest(t, fx, "item-1", "one:key", "2", "one-new"),
		syncItemForTest(t, fx, "item-2", "two:key", "2", "two-new"),
	}}
	if _, err := runSyncTest(t, server, stateDir, config, runner, 2000, second, nil); err == nil {
		t.Fatal("midway encryption failure was accepted")
	}
	oneAfter, _ := os.ReadFile(filepath.Join(config.CredstoreDir, "lk.one.key"))
	twoAfter, _ := os.ReadFile(filepath.Join(config.CredstoreDir, "lk.two.key"))
	if !bytes.Equal(oneBefore, oneAfter) || !bytes.Equal(twoBefore, twoAfter) {
		t.Fatal("midway encryption failure changed a previous credential")
	}
}

func TestSyncLockPreventsConcurrentFetches(t *testing.T) {
	fx, server, stateDir, config, runner := syncV3Setup(t)
	response := syncTestResponse(t, fx, "value")
	started := make(chan struct{})
	release := make(chan struct{})
	server.mu.Lock()
	server.sync = response
	server.mu.Unlock()
	server.handle("GET /v3/machine/sync", func(w http.ResponseWriter, r *http.Request) {
		if server.count("GET /v3/machine/sync") == 1 {
			close(started)
			<-release
		}
		server.defaultRoute(w, r)
	})
	deps := syncDependencies{API: server.url(), Commands: runner, Now: func() time.Time { return time.Unix(1000, 0) }, Monotonic: func() time.Time { return time.Unix(1000, 0) }, Sleep: func(time.Duration) {}}
	firstDone := make(chan error, 1)
	go func() {
		firstDone <- runSyncWithDeps(context.Background(), config, stateDir, io.Discard, io.Discard, deps)
	}()
	<-started
	secondDone := make(chan error, 1)
	go func() {
		secondDone <- runSyncWithDeps(context.Background(), config, stateDir, io.Discard, io.Discard, deps)
	}()
	select {
	case <-secondDone:
		t.Fatal("second sync acquired the lock while the first was running")
	case <-time.After(200 * time.Millisecond):
	}
	// Without the lock the second sync reaches fetch almost immediately; with it, it waits.
	fetchedWhileHeld := server.count("GET /v3/machine/sync")
	if fetchedWhileHeld != 1 {
		t.Fatalf("second sync fetched while the first held the lock (fetch count %d)", fetchedWhileHeld)
	}
	close(release)
	if err := <-firstDone; err != nil {
		t.Fatal(err)
	}
	if err := <-secondDone; err != nil {
		t.Fatal(err)
	}
	if fetchCount := server.count("GET /v3/machine/sync"); fetchCount != 2 {
		t.Fatalf("fetch count = %d, want 2", fetchCount)
	}
}

func TestSyncOfflineThresholdsAndAuthExitClassification(t *testing.T) {
	fx, server, stateDir, config, runner := syncV3Setup(t)
	response := syncTestResponse(t, fx, "keep")
	if _, err := runSyncTest(t, server, stateDir, config, runner, 1000, response, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := runSyncTest(t, server, stateDir, config, runner, 1000+25*3600, client.MachineSyncResponseV3{}, errors.New("network unavailable")); !isSyncExit(err, exitServer) {
		t.Fatalf("network error = %v, want exit %d", err, exitServer)
	}
	if _, err := runSyncTest(t, server, stateDir, config, runner, 1000+8*86400, client.MachineSyncResponseV3{}, errors.New("network unavailable")); !isSyncExit(err, exitServer) {
		t.Fatalf("stale network error = %v, want exit %d", err, exitServer)
	}
	if _, err := os.Stat(filepath.Join(config.CredstoreDir, "lk.service.key")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("stale credential was not wiped: %v", err)
	}
	if _, err := runSyncTest(t, server, stateDir, config, runner, 1000+9*86400, client.MachineSyncResponseV3{}, &client.HTTPError{StatusCode: 401, ServerError: "unauthorized"}); !isSyncExit(err, exitVerification) {
		t.Fatalf("401 error = %v, want exit %d", err, exitVerification)
	}
}

func isSyncExit(err error, want int) bool {
	var commandErr *cliError
	return errors.As(err, &commandErr) && commandErr.code == want
}

func alertMessages(runner *syncFakeRunner) []string {
	var messages []string
	for _, call := range runner.calls {
		if len(call.argv) == 1 && call.argv[0] == "fake-alert" {
			messages = append(messages, string(call.stdin))
		}
	}
	return messages
}

func TestSyncOfflineWarnsOncePerThresholdAndDedupsAlerts(t *testing.T) {
	fx, server, stateDir, config, runner := syncV3Setup(t)
	config.AlertCommand = []string{"fake-alert"}
	if _, err := runSyncTest(t, server, stateDir, config, runner, 1000, syncTestResponse(t, fx, "keep"), nil); err != nil {
		t.Fatal(err)
	}
	offline := errors.New("network unavailable")
	for _, now := range []int64{1000 + 3600, 1000 + 25*3600, 1000 + 26*3600, 1000 + 73*3600} {
		if _, err := runSyncTest(t, server, stateDir, config, runner, now, client.MachineSyncResponseV3{}, offline); !isSyncExit(err, exitServer) {
			t.Fatalf("offline sync = %v, want exit %d", err, exitServer)
		}
	}
	var warned24, warned72 int
	for _, message := range alertMessages(runner) {
		if strings.Contains(message, "24 hours") {
			warned24++
		}
		if strings.Contains(message, "72 hours") {
			warned72++
		}
	}
	if warned24 != 1 || warned72 != 1 {
		t.Fatalf("threshold warnings 24h=%d 72h=%d, want one each: %v", warned24, warned72, alertMessages(runner))
	}
	if _, err := os.Stat(filepath.Join(config.CredstoreDir, "lk.service.key")); err != nil {
		t.Fatalf("credential removed before the offline limit: %v", err)
	}
}

func TestSyncAuthFailureLeavesHostUntouchedAndExits4(t *testing.T) {
	for _, status := range []int{401, 403} {
		fx, server, stateDir, config, runner := syncV3Setup(t)
		if _, err := runSyncTest(t, server, stateDir, config, runner, 1000, syncTestResponse(t, fx, "keep"), nil); err != nil {
			t.Fatal(err)
		}
		before, err := os.ReadFile(filepath.Join(config.CredstoreDir, "lk.service.key"))
		if err != nil {
			t.Fatal(err)
		}
		runner.calls = nil
		// Far past max_offline_days: an auth failure must still not wipe or restart anything.
		_, err = runSyncTest(t, server, stateDir, config, runner, 1000+30*86400, client.MachineSyncResponseV3{}, &client.HTTPError{StatusCode: status})
		if !isSyncExit(err, exitVerification) {
			t.Fatalf("status %d error = %v, want exit %d", status, err, exitVerification)
		}
		after, err := os.ReadFile(filepath.Join(config.CredstoreDir, "lk.service.key"))
		if err != nil || !bytes.Equal(before, after) {
			t.Fatalf("status %d changed the host credential: %v", status, err)
		}
		if len(runner.calls) != 0 {
			t.Fatalf("status %d ran host commands: %v", status, runner.calls)
		}
	}
}

func TestSyncRefusesOwnerDevice(t *testing.T) {
	_, server, stateDir, config, runner := syncV3Setup(t)
	if err := os.Remove(filepath.Join(stateDir, client.DeviceFileName)); err != nil {
		t.Fatal(err)
	}
	keys, err := core.GenerateDeviceKeys(bytes.NewReader(bytes.Repeat([]byte{63}, 64)))
	if err != nil {
		t.Fatal(err)
	}
	owner, err := client.NewDevice("owner", "owner", "Owner", "https://api.example", keys)
	if err != nil {
		t.Fatal(err)
	}
	if err := client.NewFileKeyStore(stateDir).Save(owner); err != nil {
		t.Fatal(err)
	}
	if _, err := runSyncTest(t, server, stateDir, config, runner, 1000, client.MachineSyncResponseV3{}, nil); err == nil || !strings.Contains(err.Error(), "machine devices") {
		t.Fatalf("owner device error = %v, want machine-only usage error", err)
	}
	if len(runner.calls) != 0 {
		t.Fatal("owner device triggered host commands")
	}
}

func TestSyncHeldValueIsNotReappliedUntilItChanges(t *testing.T) {
	fx, server, stateDir, config, runner := syncV3Setup(t)
	config.AlertCommand = []string{"fake-alert"}
	if err := os.WriteFile(filepath.Join(config.SystemdRoots[0], "api.service"), []byte("[Service]\nLoadCredentialEncrypted=lk.service.key\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := runSyncTest(t, server, stateDir, config, runner, 1000, syncTestResponse(t, fx, "first"), nil); err != nil {
		t.Fatal(err)
	}
	runner.failRestartAt = runner.restarts + 1
	bad := syncTestResponse(t, fx, "bad")
	if _, err := runSyncTest(t, server, stateDir, config, runner, 2000, bad, nil); err != nil {
		t.Fatal(err)
	}
	// Same bad value again, past the alert dedup window: no encrypt, no restart, held alert.
	runner.calls = nil
	encrypts, restarts := runner.encrypts, runner.restarts
	if _, err := runSyncTest(t, server, stateDir, config, runner, 2000+7*3600, bad, nil); err != nil {
		t.Fatal(err)
	}
	if runner.encrypts != encrypts || runner.restarts != restarts {
		t.Fatalf("held value was re-applied: encrypts %d->%d restarts %d->%d", encrypts, runner.encrypts, restarts, runner.restarts)
	}
	held := false
	for _, message := range alertMessages(runner) {
		if strings.Contains(message, "on hold") {
			held = true
		}
	}
	if !held {
		t.Fatalf("no held alert: %v", alertMessages(runner))
	}
	if got, _ := os.ReadFile(filepath.Join(config.CredstoreDir, "lk.service.key")); string(got) != "encrypted:first" {
		t.Fatalf("credential = %q, want previous value", got)
	}
	// A different value installs normally.
	if _, err := runSyncTest(t, server, stateDir, config, runner, 3000+7*3600, syncTestResponse(t, fx, "good"), nil); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(filepath.Join(config.CredstoreDir, "lk.service.key")); string(got) != "encrypted:good" {
		t.Fatalf("credential = %q, want new value", got)
	}
}

func TestSyncLoadsDeviceFromSealedCredentialOnly(t *testing.T) {
	fx, server, stateDir, config, runner := syncV3Setup(t)
	data, err := os.ReadFile(filepath.Join(stateDir, client.DeviceFileName))
	if err != nil {
		t.Fatal(err)
	}
	credDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(credDir, client.DeviceCredentialName), data, 0o400); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(stateDir, client.DeviceFileName)); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CREDENTIALS_DIRECTORY", credDir)
	if _, err := runSyncTest(t, server, stateDir, config, runner, 1000, syncTestResponse(t, fx, "value"), nil); err != nil {
		t.Fatalf("sync with only a sealed device credential failed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(config.CredstoreDir, "lk.service.key")); err != nil {
		t.Fatal(err)
	}
}

func TestSyncV3UsesOnlyV3Endpoints(t *testing.T) {
	fx, server, dir, config, runner := syncV3Setup(t)
	server.sync.Items = []client.MachineItemV3{
		fxItem(t, fx, "m1", "m1", "m1", "item-1", "1", "service:key", []byte("secret"), nil),
	}
	var out, errOut bytes.Buffer
	err := runSyncWithDeps(context.Background(), config, dir, &out, &errOut, syncDependencies{
		API: server.url(), Commands: runner,
		Now: func() time.Time { return time.UnixMilli(fxNowMS + 60000) },
	})
	if err != nil {
		t.Fatalf("sync: %v; stderr: %s", err, errOut.String())
	}
	data, err := os.ReadFile(filepath.Join(config.CredstoreDir, "lk.service.key"))
	if err != nil || string(data) != "encrypted:secret" {
		t.Fatalf("credential = %q, error = %v", data, err)
	}
	server.mu.Lock()
	defer server.mu.Unlock()
	for _, call := range server.calls {
		if !strings.Contains(call, " /v3/") {
			t.Errorf("legacy request: %s", call)
		}
	}
	if len(server.calls) == 0 {
		t.Fatal("sync made no requests")
	}
}
