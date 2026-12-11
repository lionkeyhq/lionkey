package main

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

type fakeRunner struct {
	calls      [][]string
	getSucceed bool
}

func (f *fakeRunner) run(_ context.Context, name string, args ...string) ([]byte, error) {
	f.calls = append(f.calls, append([]string{name}, args...))
	if len(args) >= 2 && args[0] == "mcp" && args[1] == "get" && !f.getSucceed {
		return []byte("not found"), errors.New("exit 1")
	}
	return nil, nil
}

func testSetupDeps(home string, installedBinaries ...string) (setupDeps, *fakeRunner) {
	runner := &fakeRunner{}
	return setupDeps{
		home: home,
		lookPath: func(name string) (string, error) {
			for _, b := range installedBinaries {
				if b == name {
					return "/fake/bin/" + name, nil
				}
			}
			return "", exec.ErrNotFound
		},
		runCmd:       runner.run,
		pollInterval: 5 * time.Millisecond,
		timeout:      5 * time.Second,
	}, runner
}

func TestAddCursorServerRefusesBrokenJSON(t *testing.T) {
	path := filepath.Join(t.TempDir(), "mcp.json")
	if err := os.WriteFile(path, []byte(`{"mcpServers": [1`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := cursorRegistered(path); err == nil {
		t.Fatal("broken json accepted")
	}
	if err := addCursorServer(path); err == nil {
		t.Fatal("broken json edited")
	}
	if data, _ := os.ReadFile(path); string(data) != `{"mcpServers": [1` {
		t.Fatal("broken file modified")
	}
	if _, err := os.Stat(path + ".bak"); err == nil {
		t.Fatal("backup made for a refused edit")
	}
}

func TestAddCodexServerCreatesMissingFileWithoutBackup(t *testing.T) {
	path := filepath.Join(t.TempDir(), ".codex", "config.toml")
	if err := addCodexServer(path); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(path)
	if string(data) != codexHeader+"\ncommand = \"lionkey\"\nargs = [\"mcp\"]\n" || !codexRegistered(path) {
		t.Fatalf("%q", data)
	}
	if _, err := os.Stat(path + ".bak"); err == nil {
		t.Fatal("unexpected backup")
	}
}
