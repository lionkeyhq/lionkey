package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"lionkey.com.tw/core/client"
)

// writeFileBytes writes b to a fresh file in dir and returns its path and hex SHA-256.
func writeFileBytes(t *testing.T, dir, name string, b []byte) (string, string) {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, b, 0o755); err != nil {
		t.Fatal(err)
	}
	s := sha256.Sum256(b)
	return p, hex.EncodeToString(s[:])
}

// argvRecorder records every argv a runner is asked to execute.
type argvRecorder struct {
	calls [][]string
	fn    func(name string, args []string) ([]byte, error)
}

// run records a call and delegates to fn if present.
func (r *argvRecorder) run(_ context.Context, name string, args ...string) ([]byte, error) {
	call := make([]string, 0, len(args)+1)
	call = append(call, name)
	call = append(call, args...)
	r.calls = append(r.calls, call)
	if r.fn == nil {
		return nil, nil
	}
	return r.fn(name, args)
}

// updateTestPrompter answers YesNo from a script and cancels everything else.
type updateTestPrompter struct {
	yes    bool
	prompt string
	asked  bool
}

func (p *updateTestPrompter) Secret(context.Context, string, string) ([]byte, error) {
	return nil, errCancelled
}
func (p *updateTestPrompter) Text(context.Context, string, string) (string, error) {
	return "", errCancelled
}
func (p *updateTestPrompter) YesNo(_ context.Context, _, prompt, _, _ string) (bool, error) {
	p.asked = true
	p.prompt = prompt
	return p.yes, nil
}
func (p *updateTestPrompter) Show(context.Context, string, string, string) error { return errCancelled }
func (p *updateTestPrompter) HasGUI() bool                                       { return true }
func (p *updateTestPrompter) SecretChoice(context.Context, string, string, []string) ([]byte, string, error) {
	return nil, "", errCancelled
}
func (p *updateTestPrompter) Choose(context.Context, string, string, []string, string, string) (string, error) {
	return "", errCancelled
}
func (p *updateTestPrompter) ChooseFile(context.Context, string) (string, error) {
	return "", errCancelled
}
func (p *updateTestPrompter) ChooseSaveFile(context.Context, string, string) (string, error) {
	return "", errCancelled
}
func (p *updateTestPrompter) Choice3(_ context.Context, _, _ string, b [3]string) (string, error) {
	return b[0], nil
}

// noEntry fails if any entry of dir has the given prefix.
func noEntry(t *testing.T, dir, prefix string) {
	t.Helper()
	ents, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range ents {
		if strings.HasPrefix(e.Name(), prefix) {
			t.Fatalf("unexpected entry %q in %s", e.Name(), dir)
		}
	}
}

func TestStableCopyInstallsAndLinks(t *testing.T) {
	home := t.TempDir()
	exe, sum := writeFileBytes(t, home, "exe", []byte("fake binary v1.2.3"))
	link, err := installStableCopy(exe, home, "1.2.3", sum)
	if err != nil {
		t.Fatal(err)
	}
	if link != filepath.Join(stableBinDir(home), "lionkey") {
		t.Fatalf("link = %q", link)
	}
	if got, err := os.Readlink(link); err != nil || got != "lionkey-1.2.3" {
		t.Fatalf("readlink = %q, %v", got, err)
	}
	got, err := os.ReadFile(link)
	if err != nil || !bytes.Equal(got, []byte("fake binary v1.2.3")) {
		t.Fatalf("content mismatch: %q, %v", got, err)
	}
	if fi, err := os.Stat(link); err != nil || fi.Mode().Perm() != 0o700 {
		t.Fatalf("file perm = %v, %v", fi, err)
	}
	if fi, err := os.Stat(stableBinDir(home)); err != nil || fi.Mode().Perm() != 0o700 {
		t.Fatalf("dir perm = %v, %v", fi, err)
	}
	noEntry(t, stableBinDir(home), ".lionkey-")
}

func TestStableCopyRefusesHashMismatch(t *testing.T) {
	home := t.TempDir()
	exe, sum := writeFileBytes(t, home, "exe", []byte("real binary"))
	t.Run("wrong sum", func(t *testing.T) {
		_, wrong := writeFileBytes(t, home, "other", []byte("other binary"))
		if _, err := installStableCopy(exe, home, "1.2.3", wrong); !errors.Is(err, errStableHash) {
			t.Fatalf("err = %v", err)
		}
		if _, err := os.Stat(filepath.Join(stableBinDir(home), "lionkey-1.2.3")); err == nil {
			t.Fatal("version file written")
		}
		if _, err := os.Lstat(filepath.Join(stableBinDir(home), "lionkey")); err == nil {
			t.Fatal("link written")
		}
	})
	for name, bad := range map[string]string{
		"empty":     "",
		"uppercase": strings.ToUpper(sum),
		"short":     sum[:63],
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := installStableCopy(exe, home, "1.2.3", bad); !errors.Is(err, errStableHash) {
				t.Fatalf("err = %v", err)
			}
			if _, err := os.Stat(filepath.Join(stableBinDir(home), "lionkey-1.2.3")); err == nil {
				t.Fatal("version file written")
			}
		})
	}
	for _, bad := range []string{"1.2", "01.2.3", "1.2.3; rm"} {
		t.Run("version "+bad, func(t *testing.T) {
			h := t.TempDir()
			if _, err := installStableCopy(exe, h, bad, sum); err == nil {
				t.Fatal("bad version accepted")
			}
			if _, err := os.Stat(stableBinDir(h)); err == nil {
				t.Fatal("something written")
			}
		})
	}
}

func TestStableCopyPrunesToOnePrevious(t *testing.T) {
	home := t.TempDir()
	for i, v := range []string{"1.0.0", "1.1.0", "1.2.0"} {
		exe, sum := writeFileBytes(t, home, "exe-"+v, []byte(fmt.Sprintf("binary %s #%d", v, i)))
		if _, err := installStableCopy(exe, home, v, sum); err != nil {
			t.Fatal(err)
		}
	}
	ents, err := os.ReadDir(stableBinDir(home))
	if err != nil {
		t.Fatal(err)
	}
	names := map[string]bool{}
	for _, e := range ents {
		names[e.Name()] = true
	}
	want := map[string]bool{"lionkey": true, "lionkey-1.1.0": true, "lionkey-1.2.0": true}
	if !reflect.DeepEqual(names, want) {
		t.Fatalf("entries = %v", names)
	}
	if got, err := os.Readlink(filepath.Join(stableBinDir(home), "lionkey")); err != nil || got != "lionkey-1.2.0" {
		t.Fatalf("readlink = %q, %v", got, err)
	}
}

func TestStableCopySwapIsRename(t *testing.T) {
	home := t.TempDir()
	link := ""
	for i, v := range []string{"1.0.0", "1.1.0"} {
		exe, sum := writeFileBytes(t, home, "exe-"+v, []byte(fmt.Sprintf("binary %s #%d", v, i)))
		link, err := installStableCopy(exe, home, v, sum)
		if err != nil {
			t.Fatal(err)
		}
		fi, err := os.Lstat(link)
		if err != nil || fi.Mode()&os.ModeSymlink == 0 {
			t.Fatalf("%s: not a symlink: %v, %v", v, fi, err)
		}
		if got, err := os.Readlink(link); err != nil || got != "lionkey-"+v {
			t.Fatalf("%s: readlink = %q, %v", v, got, err)
		}
	}
	_ = link
}

func TestInternalInstall(t *testing.T) {
	exeDir := t.TempDir()
	exe, sum := writeFileBytes(t, exeDir, "exe", []byte("darwin binary"))
	t.Run("linux", func(t *testing.T) {
		home := t.TempDir()
		rec := &argvRecorder{}
		if err := internalInstallWith(context.Background(), internalInstallDeps{GOOS: "linux", Home: home, Exe: exe, ShimSHA: sum, Version: "2.0.0", UID: 501, Setup: setupDeps{home: home, runCmd: rec.run}}, &bytes.Buffer{}); err != nil {
			t.Fatal(err)
		}
		ents, err := os.ReadDir(home)
		if err != nil || len(ents) != 0 {
			t.Fatalf("home not empty: %v, %v", ents, err)
		}
	})
	t.Run("darwin empty shim", func(t *testing.T) {
		home := t.TempDir()
		if err := internalInstallWith(context.Background(), internalInstallDeps{GOOS: "darwin", Home: home, Exe: exe, ShimSHA: "", Version: "2.0.0", UID: 501}, &bytes.Buffer{}); err == nil {
			t.Fatal("empty shim accepted")
		}
		if _, err := os.Lstat(filepath.Join(stableBinDir(home), "lionkey")); err == nil {
			t.Fatal("link written")
		}
	})
	t.Run("darwin ok", func(t *testing.T) {
		home := t.TempDir()
		rec := &argvRecorder{}
		var out bytes.Buffer
		err := internalInstallWith(context.Background(), internalInstallDeps{GOOS: "darwin", Home: home, Exe: exe, ShimSHA: sum, Version: "2.0.0", UID: 501, Setup: setupDeps{home: home, runCmd: rec.run}}, &out)
		if err != nil {
			t.Fatal(err)
		}
		for _, key := range releaseKeys {
			if !strings.Contains(out.String(), key.KeyID) || !strings.Contains(out.String(), releaseKeyFingerprint(key.PublicKey)) || !strings.Contains(out.String(), "SHA256:") || !strings.Contains(out.String(), "https://lionkey.com.tw/security") {
				t.Fatalf("missing release key information: %s", out.String())
			}
		}
		link := filepath.Join(stableBinDir(home), "lionkey")
		if got, err := os.Readlink(link); err != nil || got != "lionkey-2.0.0" {
			t.Fatalf("readlink = %q, %v", got, err)
		}
		saw := func(want string) bool {
			for _, c := range rec.calls {
				for _, a := range c {
					if strings.Contains(a, want) {
						return true
					}
				}
			}
			return false
		}
		if !saw("tw.com.lionkey.agent.plist") || !saw("tw.com.lionkey.menubar.plist") {
			t.Fatalf("launchctl calls = %v", rec.calls)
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
	t.Run("darwin bad sum", func(t *testing.T) {
		home := t.TempDir()
		_, wrong := writeFileBytes(t, exeDir, "other", []byte("other binary"))
		rec := &argvRecorder{}
		err := internalInstallWith(context.Background(), internalInstallDeps{GOOS: "darwin", Home: home, Exe: exe, ShimSHA: wrong, Version: "2.0.0", UID: 501, Setup: setupDeps{home: home, runCmd: rec.run}}, &bytes.Buffer{})
		if !errors.Is(err, errStableHash) {
			t.Fatalf("err = %v", err)
		}
		if len(rec.calls) != 0 {
			t.Fatalf("calls = %v", rec.calls)
		}
	})
}

func TestStableCopyWrongHashPreservesCurrentVersion(t *testing.T) {
	home := t.TempDir()
	exe, sum := writeFileBytes(t, home, "original", []byte("original binary"))
	link, err := installStableCopy(exe, home, "1.2.3", sum)
	if err != nil {
		t.Fatal(err)
	}
	replacement, _ := writeFileBytes(t, home, "replacement", []byte("tampered binary"))
	if _, err := installStableCopy(replacement, home, "1.2.3", sum); !errors.Is(err, errStableHash) {
		t.Fatalf("expected hash rejection, got %v", err)
	}
	got, err := os.ReadFile(link)
	if err != nil || string(got) != "original binary" {
		t.Fatalf("installed binary changed: %q, %v", got, err)
	}
}

func TestStableCopyRejectsSourceBeforeCopy(t *testing.T) {
	home := t.TempDir()
	old := []byte("original installed binary")
	exe, sum := writeFileBytes(t, home, "old", old)
	link, err := installStableCopy(exe, home, "1.0.0", sum)
	if err != nil {
		t.Fatal(err)
	}
	replacement, _ := writeFileBytes(t, home, "replacement", []byte("different binary"))
	copyCalled := false
	originalCopy := stableCopyFile
	stableCopyFile = func(dst io.Writer, src io.Reader) (int64, error) {
		copyCalled = true
		return io.Copy(dst, src)
	}
	t.Cleanup(func() { stableCopyFile = originalCopy })
	_, err = installStableCopy(replacement, home, "2.0.0", sum)
	if !errors.Is(err, errStableHash) {
		t.Errorf("err = %v, want errStableHash", err)
	}
	if copyCalled {
		t.Error("copy started before rejecting source hash")
	}
	got, err := os.ReadFile(link)
	if err != nil || !bytes.Equal(got, old) {
		t.Errorf("installed binary = %q, err = %v", got, err)
	}
	entries, err := os.ReadDir(stableBinDir(home))
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 2 || entries[0].Name() != "lionkey" || entries[1].Name() != "lionkey-1.0.0" {
		t.Errorf("stable directory entries = %v", entries)
	}
}

func TestStableCopyRejectsCorruptedTemporaryCopy(t *testing.T) {
	home := t.TempDir()
	old := []byte("original installed binary")
	exe, sum := writeFileBytes(t, home, "old", old)
	link, err := installStableCopy(exe, home, "1.0.0", sum)
	if err != nil {
		t.Fatal(err)
	}
	replacement, replacementSum := writeFileBytes(t, home, "replacement", []byte("verified new binary"))
	originalCopy := stableCopyFile
	stableCopyFile = func(dst io.Writer, src io.Reader) (int64, error) {
		n, err := io.Copy(dst, src)
		if err != nil {
			return n, err
		}
		_, err = dst.(*os.File).WriteAt([]byte("corrupt"), 0)
		return n, err
	}
	t.Cleanup(func() { stableCopyFile = originalCopy })
	_, err = installStableCopy(replacement, home, "1.0.0", replacementSum)
	if !errors.Is(err, errStableHash) {
		t.Errorf("err = %v, want errStableHash", err)
	}
	got, err := os.ReadFile(link)
	if err != nil || !bytes.Equal(got, old) {
		t.Errorf("installed binary = %q, err = %v", got, err)
	}
	noEntry(t, stableBinDir(home), ".lionkey-")
}

// The status path must report the available version and cache the registry response.
func TestAgentStatusReportsNewVersion(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "home")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := client.NewFileStateStore(dir).Save(client.NewEnrollmentState("", false)); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "available-update.json"), []byte(`{"version":"999.0.0","urgent":true}`), 0600); err != nil {
		t.Fatal(err)
	}
	status := agentStatusFunc(dir, nil)
	got, err := status(context.Background())
	if err != nil || got["update"] != "999.0.0" || got["update_urgent"] != true {
		t.Fatalf("status = %v, err = %v", got, err)
	}
	st, err := client.NewFileStateStore(dir).Load()
	if err != nil {
		t.Fatal(err)
	}
	st.PendingRecovery = "m3，明天生效"
	if err := client.NewFileStateStore(dir).Save(st); err != nil {
		t.Fatal(err)
	}
	if got, err := status(context.Background()); err != nil || got["recovery"] != "m3，明天生效" {
		t.Fatalf("status recovery = %v, err = %v", got["recovery"], err)
	}
}

func TestStableCopyUsesVerifiedBytesWhenSourceReplaced(t *testing.T) {
	home := t.TempDir()
	original := []byte("verified original")
	exe, sum := writeFileBytes(t, home, "source", original)
	oldCopy := stableCopyFile
	stableCopyFile = func(dst io.Writer, src io.Reader) (int64, error) {
		if err := os.Remove(exe); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(exe, []byte("attacker binary"), 0700); err != nil {
			t.Fatal(err)
		}
		return io.Copy(dst, src)
	}
	t.Cleanup(func() { stableCopyFile = oldCopy })
	link, err := installStableCopy(exe, home, "2.0.0", sum)
	if err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(link)
	if err != nil || !bytes.Equal(got, original) {
		t.Fatalf("installed %q: %v", got, err)
	}
}
