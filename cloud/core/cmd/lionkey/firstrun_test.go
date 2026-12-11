package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"lionkey.com.tw/core/client"
)

// errTestAgentDown stands in for "the agent is not running" during tests.
var errTestAgentDown = errors.New("agent not running")

// firstRunTestPrompter answers Choice3 from a script and cancels everything else.
type firstRunTestPrompter struct {
	choice string
	prompt string
}

// Choice3 records the prompt and returns the scripted button.
func (p *firstRunTestPrompter) Choice3(_ context.Context, _, prompt string, _ [3]string) (string, error) {
	p.prompt = prompt
	return p.choice, nil
}

// Secret always reports that the user cancelled.
func (p *firstRunTestPrompter) Secret(context.Context, string, string) ([]byte, error) {
	return nil, errCancelled
}

// Text always reports that the user cancelled.
func (p *firstRunTestPrompter) Text(context.Context, string, string) (string, error) {
	return "", errCancelled
}

// YesNo always reports that the user cancelled.
func (p *firstRunTestPrompter) YesNo(context.Context, string, string, string, string) (bool, error) {
	return false, errCancelled
}

// Show always reports that the user cancelled.
func (p *firstRunTestPrompter) Show(context.Context, string, string, string) error {
	return errCancelled
}

// HasGUI reports true so the flow never bails for lack of a GUI.
func (p *firstRunTestPrompter) HasGUI() bool { return true }

// SecretChoice always reports that the user cancelled.
func (p *firstRunTestPrompter) SecretChoice(context.Context, string, string, []string) ([]byte, string, error) {
	return nil, "", errCancelled
}

// Choose always reports that the user cancelled.
func (p *firstRunTestPrompter) Choose(context.Context, string, string, []string, string, string) (string, error) {
	return "", errCancelled
}

// ChooseFile always reports that the user cancelled.
func (p *firstRunTestPrompter) ChooseFile(context.Context, string) (string, error) {
	return "", errCancelled
}

// ChooseSaveFile always reports that the user cancelled.
func (p *firstRunTestPrompter) ChooseSaveFile(context.Context, string, string) (string, error) {
	return "", errCancelled
}

func TestFirstRunActionTable(t *testing.T) {
	cases := []struct {
		name     string
		dev      bool
		args     []string
		gui, tty bool
		vs       client.VaultStatusV3
		want     string
	}{
		{"genesis", false, nil, true, false, client.VaultStatusV3{}, "genesis"},
		{"join", false, nil, true, false, client.VaultStatusV3{Initialized: true, Armed: true}, "join"},
		{"choose", false, nil, true, false, client.VaultStatusV3{Initialized: true}, "choose"},
		{"version arg", false, []string{"--version"}, true, true, client.VaultStatusV3{}, "usage"},
		{"status arg", false, []string{"status"}, false, false, client.VaultStatusV3{Armed: true}, "usage"},
		{"has device", true, nil, true, true, client.VaultStatusV3{}, "usage"},
		{"no human", false, nil, false, false, client.VaultStatusV3{}, "usage"},
		{"tty only", false, nil, false, true, client.VaultStatusV3{}, "genesis"},
	}
	for _, c := range cases {
		if got := firstRunAction(c.dev, c.args, c.gui, c.tty, c.vs); got != c.want {
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
	}
}

func TestFirstRunUsageSkipsNetwork(t *testing.T) {
	t.Run("has device", func(t *testing.T) {
		vaultCalled := false
		handled, err := firstRunWith(context.Background(), firstRunDeps{
			HasDevice: func() (bool, error) { return true, nil },
			GUI:       true, TTY: true,
			Vault: func(context.Context) (client.VaultStatusV3, error) {
				vaultCalled = true
				return client.VaultStatusV3{}, nil
			},
		}, &bytes.Buffer{})
		if handled || err != nil || vaultCalled {
			t.Fatalf("handled = %v, err = %v, vaultCalled = %v", handled, err, vaultCalled)
		}
	})
	t.Run("no human", func(t *testing.T) {
		vaultCalled := false
		handled, err := firstRunWith(context.Background(), firstRunDeps{
			HasDevice: func() (bool, error) { return false, nil },
			GUI:       false, TTY: false,
			Vault: func(context.Context) (client.VaultStatusV3, error) {
				vaultCalled = true
				return client.VaultStatusV3{}, nil
			},
		}, &bytes.Buffer{})
		if handled || err != nil || vaultCalled {
			t.Fatalf("handled = %v, err = %v, vaultCalled = %v", handled, err, vaultCalled)
		}
	})
}

func TestFirstRunGenesisOpensDashboard(t *testing.T) {
	setupCalls, askCalls := 0, 0
	lastOp := ""
	d := firstRunDeps{
		HasDevice: func() (bool, error) { return false, nil },
		GUI:       true,
		Vault:     func(context.Context) (client.VaultStatusV3, error) { return client.VaultStatusV3{}, nil },
		Setup:     func(context.Context, io.Writer) error { setupCalls++; return nil },
		Ask: func(_ context.Context, op string, _ any) (map[string]any, error) {
			lastOp = op
			askCalls++
			if askCalls <= 2 {
				return nil, fmt.Errorf("ask: %w", errTestAgentDown)
			}
			return map[string]any{"ok": true, "token": "one-time-secret-token"}, nil
		},
		Poll: time.Millisecond,
	}
	var out bytes.Buffer
	handled, err := firstRunWith(context.Background(), d, &out)
	if !handled || err != nil || setupCalls != 1 || askCalls != 3 || lastOp != "open-dashboard" {
		t.Fatalf("handled = %v, err = %v, setup = %d, ask = %d", handled, err, setupCalls, askCalls)
	}
	s := out.String()
	if strings.Contains(s, "one-time-secret-token") {
		t.Fatal("dashboard token appeared in first-run output")
	}
	i, j := strings.Index(s, T_E8_FIRSTRUN), strings.Index(s, T_E8_DASH_OPENED)
	if i < 0 || j < 0 || j < i {
		t.Fatalf("out = %q", s)
	}
}

func TestFirstRunDashboardFallback(t *testing.T) {
	askCalls := 0
	d := firstRunDeps{
		HasDevice: func() (bool, error) { return false, nil },
		GUI:       true,
		Vault:     func(context.Context) (client.VaultStatusV3, error) { return client.VaultStatusV3{}, nil },
		Setup:     func(context.Context, io.Writer) error { return nil },
		Ask:       func(context.Context, string, any) (map[string]any, error) { askCalls++; return nil, errTestAgentDown },
		Poll:      time.Millisecond,
	}
	var out bytes.Buffer
	handled, err := firstRunWith(context.Background(), d, &out)
	if !handled || err != nil || askCalls != 5 {
		t.Fatalf("handled = %v, err = %v, ask = %d", handled, err, askCalls)
	}
	if !strings.Contains(out.String(), T_E8_FIRSTRUN_LATER) {
		t.Fatalf("out = %q", out.String())
	}
}

func TestFirstRunSetupErrorNoDashboard(t *testing.T) {
	sentinel := errors.New("setup failed")
	askCalls := 0
	d := firstRunDeps{
		HasDevice: func() (bool, error) { return false, nil },
		GUI:       true,
		Vault:     func(context.Context) (client.VaultStatusV3, error) { return client.VaultStatusV3{}, nil },
		Setup:     func(context.Context, io.Writer) error { return sentinel },
		Ask:       func(context.Context, string, any) (map[string]any, error) { askCalls++; return nil, nil },
		Poll:      time.Millisecond,
	}
	handled, err := firstRunWith(context.Background(), d, &bytes.Buffer{})
	if !handled || !errors.Is(err, sentinel) || askCalls != 0 {
		t.Fatalf("handled = %v, err = %v, ask = %d", handled, err, askCalls)
	}
}

func TestFirstRunChooseJoinWaitsForArm(t *testing.T) {
	vaultCalls, setupCalls := 0, 0
	pr := &firstRunTestPrompter{choice: "加入（我還有舊電腦）"}
	d := firstRunDeps{
		HasDevice: func() (bool, error) { return false, nil },
		GUI:       true,
		Vault: func(context.Context) (client.VaultStatusV3, error) {
			vaultCalls++
			if vaultCalls >= 3 {
				return client.VaultStatusV3{Initialized: true, Armed: true}, nil
			}
			return client.VaultStatusV3{Initialized: true}, nil
		},
		Setup:    func(context.Context, io.Writer) error { setupCalls++; return nil },
		Recover:  func(context.Context, io.Writer) error { t.Fatal("recover called"); return nil },
		Prompter: pr,
		Ask:      func(context.Context, string, any) (map[string]any, error) { return nil, errTestAgentDown },
		Poll:     time.Millisecond,
		Timeout:  time.Minute,
	}
	var out bytes.Buffer
	handled, err := firstRunWith(context.Background(), d, &out)
	if !handled || err != nil || setupCalls != 1 || vaultCalls < 3 {
		t.Fatalf("handled = %v, err = %v, setup = %d, vault = %d", handled, err, setupCalls, vaultCalls)
	}
	if !strings.Contains(out.String(), T_E8_N_WAIT) {
		t.Fatalf("out = %q", out.String())
	}
	if pr.prompt != T_E8_FIRSTRUN_JOIN_OR_RECOVER {
		t.Fatalf("prompt = %q", pr.prompt)
	}
}

func TestFirstRunChooseRecoverAndCancel(t *testing.T) {
	mk := func(pr humanPrompter, recCalled *bool) firstRunDeps {
		return firstRunDeps{
			HasDevice: func() (bool, error) { return false, nil },
			GUI:       true,
			Vault: func(context.Context) (client.VaultStatusV3, error) {
				return client.VaultStatusV3{Initialized: true}, nil
			},
			Setup:    func(context.Context, io.Writer) error { t.Fatal("setup called"); return nil },
			Recover:  func(context.Context, io.Writer) error { *recCalled = true; return nil },
			Prompter: pr,
			Ask:      func(context.Context, string, any) (map[string]any, error) { t.Fatal("ask called"); return nil, nil },
		}
	}
	t.Run("recover", func(t *testing.T) {
		recCalled := false
		handled, err := firstRunWith(context.Background(), mk(&firstRunTestPrompter{choice: "用恢復卡或恢復碼救回"}, &recCalled), &bytes.Buffer{})
		if !handled || err != nil || !recCalled {
			t.Fatalf("handled = %v, err = %v, recover = %v", handled, err, recCalled)
		}
	})
	t.Run("cancel", func(t *testing.T) {
		recCalled := false
		_, err := firstRunWith(context.Background(), mk(&firstRunTestPrompter{choice: "取消"}, &recCalled), &bytes.Buffer{})
		if !errors.Is(err, errCancelled) || recCalled {
			t.Fatalf("err = %v, recover = %v", err, recCalled)
		}
	})
	t.Run("no prompter", func(t *testing.T) {
		recCalled := false
		_, err := firstRunWith(context.Background(), mk(nil, &recCalled), &bytes.Buffer{})
		if !errors.Is(err, errNoHuman) {
			t.Fatalf("err = %v", err)
		}
	})
}

func TestFirstRunChooseTimeout(t *testing.T) {
	setupCalls := 0
	d := firstRunDeps{
		HasDevice: func() (bool, error) { return false, nil },
		GUI:       true,
		Vault: func(context.Context) (client.VaultStatusV3, error) {
			return client.VaultStatusV3{Initialized: true}, nil
		},
		Setup:    func(context.Context, io.Writer) error { setupCalls++; return nil },
		Prompter: &firstRunTestPrompter{choice: "加入（我還有舊電腦）"},
		Poll:     time.Millisecond,
		Timeout:  20 * time.Millisecond,
	}
	var out bytes.Buffer
	handled, err := firstRunWith(context.Background(), d, &out)
	if !handled || err == nil || setupCalls != 0 {
		t.Fatalf("handled = %v, err = %v, setup = %d", handled, err, setupCalls)
	}
	if !strings.Contains(out.String(), T_E8_FIRSTRUN_TIMEOUT) {
		t.Fatalf("out = %q", out.String())
	}
}

func TestInstallServicesDarwinUsesStableCopy(t *testing.T) {
	exeDir := t.TempDir()
	exe, sum := writeFileBytes(t, exeDir, "exe", []byte("darwin binary"))
	t.Run("stable copy", func(t *testing.T) {
		home := t.TempDir()
		rec := &argvRecorder{}
		var out bytes.Buffer
		err := installServicesFor(context.Background(), setupDeps{home: home, runCmd: rec.run}, "darwin", exe, 501,
			func(k string) string {
				if k == "LIONKEY_SHIM_VERIFIED" {
					return sum
				}
				return ""
			}, &out)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(out.String(), T_E8_BG_NOTICE) {
			t.Fatalf("out = %q", out.String())
		}
		link := filepath.Join(stableBinDir(home), "lionkey")
		if got, err := os.Readlink(link); err != nil || got != "lionkey-"+version {
			t.Fatalf("readlink = %q, %v", got, err)
		}
		for _, n := range []string{"tw.com.lionkey.agent.plist", "tw.com.lionkey.menubar.plist"} {
			b, err := os.ReadFile(filepath.Join(home, "Library", "LaunchAgents", n))
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(string(b), link) || strings.Contains(string(b), exe) {
				t.Fatalf("%s does not point at the stable copy", n)
			}
		}
	})
	t.Run("no env", func(t *testing.T) {
		home := t.TempDir()
		rec := &argvRecorder{}
		if err := installServicesFor(context.Background(), setupDeps{home: home, runCmd: rec.run}, "darwin", exe, 501,
			func(string) string { return "" }, &bytes.Buffer{}); err != nil {
			t.Fatal(err)
		}
		if _, err := os.Stat(stableBinDir(home)); err == nil {
			t.Fatal("stable dir created without env var")
		}
		for _, n := range []string{"tw.com.lionkey.agent.plist", "tw.com.lionkey.menubar.plist"} {
			b, err := os.ReadFile(filepath.Join(home, "Library", "LaunchAgents", n))
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(string(b), exe) {
				t.Fatalf("%s does not point at the original exe", n)
			}
		}
	})
	t.Run("bad sum", func(t *testing.T) {
		home := t.TempDir()
		_, wrong := writeFileBytes(t, exeDir, "other", []byte("other binary"))
		rec := &argvRecorder{}
		err := installServicesFor(context.Background(), setupDeps{home: home, runCmd: rec.run}, "darwin", exe, 501,
			func(string) string { return wrong }, &bytes.Buffer{})
		if !errors.Is(err, errStableHash) {
			t.Fatalf("err = %v", err)
		}
		if _, err := os.Stat(filepath.Join(home, "Library", "LaunchAgents", "tw.com.lionkey.agent.plist")); err == nil {
			t.Fatal("agent plist written")
		}
	})
	t.Run("linux", func(t *testing.T) {
		home := t.TempDir()
		rec := &argvRecorder{}
		if err := installServicesFor(context.Background(), setupDeps{home: home, runCmd: rec.run}, "linux", exe, 1000,
			func(string) string { return sum }, &bytes.Buffer{}); err != nil {
			t.Fatal(err)
		}
		if _, err := os.Stat(stableBinDir(home)); err == nil {
			t.Fatal("stable dir created on linux")
		}
		if _, err := os.Stat(filepath.Join(home, "Library", "LaunchAgents", "tw.com.lionkey.menubar.plist")); err == nil {
			t.Fatal("menubar plist written on linux")
		}
		unitDir := filepath.Join(home, ".config", "systemd", "user")
		ents, err := os.ReadDir(unitDir)
		if err != nil || len(ents) == 0 {
			t.Fatalf("no agent unit under %s: %v", unitDir, err)
		}
		found := false
		for _, e := range ents {
			b, err := os.ReadFile(filepath.Join(unitDir, e.Name()))
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(b), "lionkey") {
				found = true
			}
		}
		if !found {
			t.Fatal("agent unit does not mention lionkey")
		}
	})
}

func TestFirstRunSetupOpensDashboardAndDoesNotRepeat(t *testing.T) {
	dash := newDashServer(dashDeps{Static: dashUIFS()})
	t.Cleanup(func() { _ = dash.Stop() })
	var opened string
	agent := newAgentIPC(agentIPCDeps{
		GOOS: "darwin", Dash: dash,
		OpenURL: func(_ context.Context, url string) error { opened = url; return nil },
	})
	setupCalls := 0
	hasDevice := false
	var out bytes.Buffer
	var ipcReply string
	d := firstRunDeps{
		HasDevice: func() (bool, error) { return hasDevice, nil },
		GUI:       true,
		Vault:     func(context.Context) (client.VaultStatusV3, error) { return client.VaultStatusV3{}, nil },
		Setup:     func(context.Context, io.Writer) error { setupCalls++; hasDevice = true; return nil },
		Ask: func(ctx context.Context, op string, _ any) (map[string]any, error) {
			if !hasDevice {
				t.Error("dashboard requested before setup")
			}
			result, err := agent.handle(ctx, op, nil)
			if err != nil {
				return nil, err
			}
			ipcReply = fmt.Sprint(result)
			return result.(map[string]any), nil
		},
		Poll: time.Millisecond,
	}
	handled, err := firstRunWith(context.Background(), d, &out)
	if !handled || err != nil || setupCalls != 1 {
		t.Fatalf("handled = %v, err = %v, setup calls = %d", handled, err, setupCalls)
	}
	u, err := url.Parse(opened)
	if err != nil || u.Hostname() != "127.0.0.1" || u.Path != "/login" || u.Query().Get("t") == "" {
		t.Fatalf("dashboard URL = %q, err = %v", opened, err)
	}
	token := u.Query().Get("t")
	if strings.Contains(out.String(), token) || strings.Contains(ipcReply, token) {
		t.Fatal("one-time token leaked to output or IPC reply")
	}
	opened = ""
	handled, err = firstRunWith(context.Background(), d, &out)
	if handled || err != nil || setupCalls != 1 || opened != "" {
		t.Fatalf("second invocation: handled = %v, err = %v, setup calls = %d, opened = %q", handled, err, setupCalls, opened)
	}
}
