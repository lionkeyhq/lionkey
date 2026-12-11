package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	core "lionkey.com.tw/core"
	"lionkey.com.tw/core/client"
)

// agentCmdRecorder records every command run through setupDeps.runCmd and can
// be told to fail specific command prefixes.
type agentCmdRecorder struct {
	lines []string
	fail  map[string]bool
}

func (r *agentCmdRecorder) runCmd(ctx context.Context, name string, args ...string) ([]byte, error) {
	r.lines = append(r.lines, strings.TrimSpace(name+" "+strings.Join(args, " ")))
	key := name
	if len(args) > 0 {
		key = name + " " + args[0]
	}
	if r.fail[key] {
		return []byte("boom"), errors.New("command failed")
	}
	return []byte("ok"), nil
}

func TestInstallAgentServicePerOS(t *testing.T) {
	exe := "/usr/local/bin/lionkey"
	winExe := `C:\Program Files\lionkey\lionkey.exe`

	// darwin
	home := t.TempDir()
	rec := &agentCmdRecorder{}
	deps := setupDeps{home: home, runCmd: rec.runCmd}
	if err := installAgentService(context.Background(), deps, "darwin", exe, 501, io.Discard); err != nil {
		t.Fatalf("darwin install: %v", err)
	}
	plist := filepath.Join(home, "Library", "LaunchAgents", "tw.com.lionkey.agent.plist")
	b, err := os.ReadFile(plist)
	if err != nil {
		t.Fatalf("darwin plist: %v", err)
	}
	for _, want := range []string{
		"<string>tw.com.lionkey.agent</string>",
		"<string>" + exe + "</string>",
		"<string>agent</string>",
		"LimitLoadToSessionType",
		"Aqua",
	} {
		if !strings.Contains(string(b), want) {
			t.Errorf("darwin plist missing %q", want)
		}
	}
	wantDarwin := []string{"launchctl bootout gui/501/tw.com.lionkey.agent", "launchctl bootstrap gui/501 " + plist}
	if !reflect.DeepEqual(rec.lines, wantDarwin) {
		t.Errorf("darwin commands = %v, want %v", rec.lines, wantDarwin)
	}

	// linux user service
	home = t.TempDir()
	rec = &agentCmdRecorder{}
	deps = setupDeps{home: home, runCmd: rec.runCmd}
	if err := installAgentService(context.Background(), deps, "linux", exe, 501, io.Discard); err != nil {
		t.Fatalf("linux install: %v", err)
	}
	unit := filepath.Join(home, ".config", "systemd", "user", "lionkey-agent.service")
	b, err = os.ReadFile(unit)
	if err != nil {
		t.Fatalf("linux unit: %v", err)
	}
	for _, want := range []string{"ExecStart=/usr/local/bin/lionkey agent", "WantedBy=default.target"} {
		if !strings.Contains(string(b), want) {
			t.Errorf("linux unit missing %q", want)
		}
	}
	wantLinux := []string{"systemctl --user daemon-reload", "systemctl --user enable --now lionkey-agent.service"}
	if !reflect.DeepEqual(rec.lines, wantLinux) {
		t.Errorf("linux commands = %v, want %v", rec.lines, wantLinux)
	}

	// linux root: only build the service, do not install (it would write /etc).
	svc, err := agentServiceFor("linux", t.TempDir(), exe, 0)
	if err != nil {
		t.Fatalf("linux root build: %v", err)
	}
	if svc.Path != "/etc/systemd/system/lionkey-agent.service" {
		t.Errorf("linux root path = %q", svc.Path)
	}
	if !strings.Contains(svc.Content, "WantedBy=multi-user.target") {
		t.Error("linux root content missing WantedBy=multi-user.target")
	}

	// windows
	home = t.TempDir()
	rec = &agentCmdRecorder{}
	deps = setupDeps{home: home, runCmd: rec.runCmd}
	if err := installAgentService(context.Background(), deps, "windows", winExe, 1000, io.Discard); err != nil {
		t.Fatalf("windows install: %v", err)
	}
	if entries, _ := os.ReadDir(home); len(entries) != 0 {
		t.Errorf("windows wrote %d files under home", len(entries))
	}
	wantWin := []string{`schtasks /Create /SC ONLOGON /TN lionkey-agent /TR "` + winExe + `" agent /F`}
	if !reflect.DeepEqual(rec.lines, wantWin) {
		t.Errorf("windows commands = %v, want %v", rec.lines, wantWin)
	}
}

func TestInstallAgentServiceRefuses(t *testing.T) {
	home := t.TempDir()
	exe := "/usr/local/bin/lionkey"
	cases := []struct {
		goos string
		uid  int
		exe  string
	}{
		{"darwin", 0, exe},
		{"darwin", 501, "relative/lionkey"},
		{"linux", 501, "/tmp/a\"b"},
		{"linux", 501, "/tmp/$(x)"},
		{"plan9", 501, exe},
	}
	for _, tc := range cases {
		rec := &agentCmdRecorder{}
		deps := setupDeps{home: home, runCmd: rec.runCmd}
		if err := installAgentService(context.Background(), deps, tc.goos, tc.exe, tc.uid, io.Discard); err == nil {
			t.Errorf("%s uid=%d exe=%q: want error, got nil", tc.goos, tc.uid, tc.exe)
		}
		if len(rec.lines) != 0 {
			t.Errorf("%s uid=%d exe=%q: ran commands %v", tc.goos, tc.uid, tc.exe, rec.lines)
		}
	}
}

func TestInstallAgentServiceBootoutMayFail(t *testing.T) {
	home := t.TempDir()
	rec := &agentCmdRecorder{fail: map[string]bool{"launchctl bootout": true}}
	deps := setupDeps{home: home, runCmd: rec.runCmd}
	if err := installAgentService(context.Background(), deps, "darwin", "/usr/local/bin/lionkey", 501, io.Discard); err != nil {
		t.Fatalf("bootout failure should be tolerated: %v", err)
	}
	if len(rec.lines) != 2 || !strings.HasPrefix(rec.lines[1], "launchctl bootstrap ") {
		t.Errorf("commands = %v, want bootout then bootstrap", rec.lines)
	}

	rec = &agentCmdRecorder{fail: map[string]bool{"launchctl bootstrap": true}}
	deps = setupDeps{home: t.TempDir(), runCmd: rec.runCmd}
	if err := installAgentService(context.Background(), deps, "darwin", "/usr/local/bin/lionkey", 501, io.Discard); err == nil {
		t.Fatal("bootstrap failure must return an error")
	}
}

func TestWhoamiWordsAndHead(t *testing.T) {
	useFakeVerifier(t)
	fx := newVaultFixture(t, "m1")
	s := newFakeV3(t, fx)
	dir, dev := installMember(t, s, "m1")
	var out bytes.Buffer
	if err := whoami(dir, &out, time.UnixMilli(fxNowMS+60000)); err != nil {
		t.Fatalf("whoami: %v", err)
	}
	signPub, err := core.DecodeBase64(dev.SigningPublic)
	if err != nil {
		t.Fatal(err)
	}
	encPub, err := core.DecodeBase64(dev.EncryptionPublic)
	if err != nil {
		t.Fatal(err)
	}
	o := out.String()
	for _, want := range []string{
		"電腦 ID：m1",
		"指紋：" + machineFP(signPub),
		"辨識字：" + machineWordsText(encPub, signPub),
		"保險箱：" + fx.ts.VaultID[:16],
		"紀錄：seq 0 · ",
	} {
		if !strings.Contains(o, want) {
			t.Errorf("whoami output missing %q", want)
		}
	}
}

func TestStatusShowsHeadPendingRecoveryAndKitReminder(t *testing.T) {
	useFakeVerifier(t)
	okLabels := func(api string) ([]string, []string, error) {
		return []string{"openai:api"}, []string{"github:token"}, nil
	}

	// (a) vault without a recovery kit.
	fx := newVaultFixture(t, "m1")
	s := newFakeV3(t, fx)
	dir, dev := installMember(t, s, "m1")
	var out bytes.Buffer
	if err := statusV3(context.Background(), dir, dev, s.url(), &out, time.UnixMilli(fxNowMS+60000), okLabels); err != nil {
		t.Fatalf("status: %v", err)
	}
	o := out.String()
	for _, want := range []string{
		"紀錄：seq 0",
		"lionkey recovery-kit",
		"可以用的金鑰：openai:api",
		"需要主人核准的金鑰：github:token",
		"（這台）",
	} {
		if !strings.Contains(o, want) {
			t.Errorf("(a) status output missing %q", want)
		}
	}

	// (b) kit exists and a recovery is pending.
	fx = newVaultFixture(t, "m1")
	s = newFakeV3(t, fx)
	rk := fx.setRecovery("m1")
	m3 := newTestDevice(t, "m3", "thief", "")
	fx.recoverMachine(rk, m3, nil, fxNowMS)
	dir, dev = installMember(t, s, "m1")
	out.Reset()
	if err := statusV3(context.Background(), dir, dev, s.url(), &out, time.UnixMilli(fxNowMS+60000), okLabels); err != nil {
		t.Fatalf("status: %v", err)
	}
	o = out.String()
	for _, want := range []string{"凍結 7 天", "要永久取消，請用手機核准", "等待恢復生效"} {
		if !strings.Contains(o, want) {
			t.Errorf("(b) status output missing %q", want)
		}
	}
	if strings.Contains(o, "lionkey recovery-kit") {
		t.Error("(b) kit reminder shown although a kit exists")
	}

	// (c) offline: fall back to the local log and never call labels.
	dir, dev = installMember(t, s, "m1")
	out.Reset()
	failLabels := func(api string) ([]string, []string, error) {
		t.Fatal("labels must not be called offline")
		return nil, nil, nil
	}
	if err := statusV3(context.Background(), dir, dev, "http://127.0.0.1:1", &out, time.UnixMilli(fxNowMS+60000), failLabels); err != nil {
		t.Fatalf("offline status: %v", err)
	}
	o = out.String()
	for _, want := range []string{"無法連線", "紀錄：seq"} {
		if !strings.Contains(o, want) {
			t.Errorf("(c) status output missing %q", want)
		}
	}
}

func TestRemoveComputerLink(t *testing.T) {
	usePrompter(t, &fakePrompter{yesno: []bool{true, true, true}})
	useFakeVerifier(t)
	fx := newVaultFixture(t, "m1")
	fx.setRecovery("m1")
	m2 := fx.enroll("m1", "m2", "second")
	s := newFakeV3(t, fx)
	dir, dev := installMember(t, s, "m1")
	now := time.UnixMilli(fxNowMS + 60000)
	var out bytes.Buffer
	rm := func(who string) error {
		out.Reset()
		return removeComputer(context.Background(), dir, dev, s.url(), who, &out, now, false)
	}

	if err := rm("m2"); err != nil {
		t.Fatalf("remove by ID: %v", err)
	}
	if got := s.count("POST /v3/requests"); got != 1 {
		t.Fatalf("requests = %d, want 1", got)
	}
	var req struct {
		Kind     string `json:"kind"`
		TargetID string `json:"target_id"`
	}
	decodeJSON(t, s.body("POST /v3/requests", 0), &req)
	if req.Kind != "revoke-machine" || req.TargetID != "m2" {
		t.Errorf("request = %+v, want revoke-machine/m2", req)
	}
	o := out.String()
	for _, want := range []string{"https://app.test/#/a/appr1", "TELL THE USER:"} {
		if !strings.Contains(o, want) {
			t.Errorf("output missing %q", want)
		}
	}

	signPub2, err := core.DecodeBase64(m2.SigningPublic)
	if err != nil {
		t.Fatal(err)
	}
	encPub2, err := core.DecodeBase64(m2.EncryptionPublic)
	if err != nil {
		t.Fatal(err)
	}
	if err := rm(machineFP(signPub2)); err != nil {
		t.Fatalf("remove by fingerprint: %v", err)
	}
	words := machineWordsText(encPub2, signPub2)
	if err := rm(strings.ReplaceAll(words, " ", "-")); err != nil {
		t.Fatalf("remove by dashed words: %v", err)
	}
	if got := s.count("POST /v3/requests"); got != 3 {
		t.Fatalf("requests = %d, want 3", got)
	}

	for _, bad := range []string{"m1", "nobody"} {
		if err := rm(bad); err == nil || classifyError(err) != exitUsage {
			t.Errorf("remove %q: want usage error, got %v", bad, err)
		}
	}
	if got := s.count("POST /v3/requests"); got != 3 {
		t.Fatalf("requests after failed removals = %d, want 3", got)
	}
}

func TestResetNeedsHuman(t *testing.T) {
	if err := runReset([]string{"--yes"}, strings.NewReader(""), io.Discard); err == nil || classifyError(err) != exitUsage {
		t.Fatalf("runReset(--yes): want usage error, got %v", err)
	}

	files := []string{"device.json", "state.json", "trust.json", "ceremony.lock"}
	setup := func(t *testing.T) string {
		t.Helper()
		dir := t.TempDir()
		for _, name := range files {
			if err := os.WriteFile(filepath.Join(dir, name), []byte("x"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		return dir
	}
	allThere := func(t *testing.T, dir string) {
		t.Helper()
		for _, name := range files {
			if _, err := os.Stat(filepath.Join(dir, name)); err != nil {
				t.Errorf("%s missing: %v", name, err)
			}
		}
	}

	// No human available.
	dir := setup(t)
	if err := resetLocal(context.Background(), dir, &fakePrompter{noHuman: true}, io.Discard, client.NewFileKeyStore(dir)); err == nil {
		t.Fatal("reset without a human must fail")
	}
	allThere(t, dir)

	// Human answers no.
	dir = setup(t)
	var out bytes.Buffer
	if err := resetLocal(context.Background(), dir, &fakePrompter{yesno: []bool{false}}, &out, client.NewFileKeyStore(dir)); err != nil {
		t.Fatalf("reset answered no: %v", err)
	}
	if !strings.Contains(out.String(), "沒有清除") {
		t.Error("want 沒有清除 message")
	}
	allThere(t, dir)

	// Human answers yes.
	dir = setup(t)
	out.Reset()
	if err := resetLocal(context.Background(), dir, &fakePrompter{yesno: []bool{true}}, &out, client.NewFileKeyStore(dir)); err != nil {
		t.Fatalf("reset answered yes: %v", err)
	}
	for _, name := range files {
		if _, err := os.Stat(filepath.Join(dir, name)); !os.IsNotExist(err) {
			t.Errorf("%s still present (err=%v)", name, err)
		}
	}
	if !strings.Contains(out.String(), "lionkey setup") {
		t.Error("want lionkey setup hint after reset")
	}
}

// TestStatusRefusesARejectedLog: an entry this computer refuses is an alarm, never an "offline" fallback.
func TestStatusRefusesARejectedLog(t *testing.T) {
	useFakeVerifier(t)
	fx := newVaultFixture(t, "m1")
	s := newFakeV3(t, fx)
	dir, dev := installMember(t, s, "m1")
	b16 := core.EncodeBase64(make([]byte, 16))
	b32 := core.EncodeBase64(make([]byte, 32))
	e := core.LogEntry{Seq: fx.ts.Seq + 1, Prev: fx.ts.Head, Type: "set-recovery", Text: fx.canonical("lionkey-recovery-v1", map[string]string{
		"vault": fx.ts.VaultID, "salt": b16, "recovery-pub": b32, "recovery-sign-pub": b32, "issued": "1",
	})}
	a := fx.assert(e.Text)
	e.Approval = &a
	_, wrongKey, _ := ed25519.GenerateKey(nil)
	if err := core.SignEntry(&e, "m1", wrongKey); err != nil {
		t.Fatal(err)
	}
	s.fx.entries = append(s.fx.entries, e)
	var out bytes.Buffer
	err := statusV3(context.Background(), dir, dev, s.url(), &out, time.UnixMilli(fxNowMS+60000), func(string) ([]string, []string, error) { return nil, nil, nil })
	if err == nil || classifyError(err) != exitVerification {
		t.Fatalf("status err = %v, want a verification error", err)
	}
	if strings.Contains(out.String(), "無法連線") {
		t.Fatalf("a rejected log was shown as offline: %q", out.String())
	}
}
