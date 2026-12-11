package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	core "lionkey.com.tw/core"
	"lionkey.com.tw/core/client"
)

func undoFixture(t *testing.T) (string, string, string) {
	t.Helper()
	dir := t.TempDir()
	keys, err := core.GenerateDeviceKeys(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	dev, err := client.NewDevice("m1", "machine", "m1", "https://example.com", keys)
	if err != nil {
		t.Fatal(err)
	}
	oldDir, oldDevice, oldApproval := undoStateDir, undoDevice, scanApprovalState
	undoStateDir = func() (string, error) { return dir, nil }
	undoDevice = func(string) (client.Device, error) { return dev, nil }
	scanApprovalState = func(context.Context, string, string) (bool, error) { return false, nil }
	t.Cleanup(func() { undoStateDir, undoDevice, scanApprovalState = oldDir, oldDevice, oldApproval })
	env, pkg := filepath.Join(dir, ".env"), filepath.Join(dir, "package.json")
	if err := os.WriteFile(env, []byte("KEY=sk-Zq9xW3vT7kLm2pR8nY4bH6dJ\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(pkg, []byte("{\"name\":\"x\"}\n"), 0640); err != nil {
		t.Fatal(err)
	}
	return dir, env, pkg
}

func TestScanUndoRestoreAndEncryptedRecord(t *testing.T) {
	dir, env, pkg := undoFixture(t)
	id, err := writeUndoRecord(context.Background(), []undoChange{{Path: env, Lines: []undoLine{{Line: 1, Label: "x:y"}}}, {Path: pkg}})
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(dir, "scan-undo", id))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(data, []byte("sk-Zq9xW3vT7kLm2pR8nY4bH6dJ")) {
		t.Fatal("plaintext leaked")
	}
	for _, p := range []string{env, pkg} {
		if err := os.WriteFile(p, []byte("changed"), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, 0600); err != nil {
			t.Fatal(err)
		}
	}
	rec, err := loadUndoRecord(id)
	if err != nil {
		t.Fatal(err)
	}
	if err := applyUndo(rec); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		p, content string
		mode       os.FileMode
	}{{env, "KEY=sk-Zq9xW3vT7kLm2pR8nY4bH6dJ\n", 0600}, {pkg, "{\"name\":\"x\"}\n", 0640}} {
		b, e := os.ReadFile(tc.p)
		if e != nil || string(b) != tc.content {
			t.Fatalf("restore %s: %v", tc.p, e)
		}
		st, e := os.Stat(tc.p)
		if e != nil || st.Mode().Perm() != tc.mode {
			t.Fatalf("mode %s", tc.p)
		}
	}
	assertNoUndoTemps(t, dir)
}

func TestScanUndoRejectsHashMismatch(t *testing.T) {
	_, env, pkg := undoFixture(t)
	id, err := writeUndoRecord(context.Background(), []undoChange{{Path: env}, {Path: pkg}})
	if err != nil {
		t.Fatal(err)
	}
	rec, err := loadUndoRecord(id)
	if err != nil {
		t.Fatal(err)
	}
	rec.Files[1].SHA256 = strings.Repeat("0", 64)
	for _, p := range []string{env, pkg} {
		if err := os.WriteFile(p, []byte("changed"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := applyUndo(rec); err == nil {
		t.Fatal("expected hash error")
	}
	for _, p := range []string{env, pkg} {
		b, e := os.ReadFile(p)
		if e != nil || string(b) != "changed" {
			t.Fatal("file changed")
		}
	}
}

func TestScanUndoListDoesNotLeak(t *testing.T) {
	_, env, _ := undoFixture(t)
	_, err := writeUndoRecord(context.Background(), []undoChange{{Path: env, Lines: []undoLine{{Line: 1, Label: "x:y"}}}})
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := runScan([]string{"--undo", "--list"}, nil, &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), env) || strings.Contains(out.String(), "sk-Zq9xW3vT7kLm2pR8nY4bH6dJ") || strings.Contains(out.String(), "x:y") {
		t.Fatal("bad list output")
	}
}

func TestScanUndoCLISelectAndDelete(t *testing.T) {
	dir, env, _ := undoFixture(t)
	id, err := writeUndoRecord(context.Background(), []undoChange{{Path: env}})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(env, []byte("changed"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := runScan([]string{"--undo", id}, nil, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(env)
	if err != nil || !strings.Contains(string(b), "sk-Zq9xW3vT7kLm2pR8nY4bH6dJ") {
		t.Fatal("restore failed")
	}
	if _, err := os.Stat(filepath.Join(dir, "scan-undo", id)); !os.IsNotExist(err) {
		t.Fatal("record remains")
	}
}

// --remove is now a compatibility alias; unsupported keys stay untouched.
func TestScanRemoveCompatibilityKeepsUnsupportedKey(t *testing.T) {
	_, env, _ := undoFixture(t)
	oldAdd, oldRead, oldLoad := scanAddItem, scanReadItem, scanLoadTaken
	defer func() { scanAddItem, scanReadItem, scanLoadTaken = oldAdd, oldRead, oldLoad }()
	scanLoadTaken = func(context.Context, string) (map[string]bool, func(string) bool) {
		return map[string]bool{}, func(string) bool { return false }
	}
	scanAddItem = func(context.Context, string, []byte, bool) error { return nil }
	scanReadItem = func(context.Context, string) ([]byte, error) { return []byte("sk-Zq9xW3vT7kLm2pR8nY4bH6dJ"), nil }
	before, err := os.ReadFile(env)
	if err != nil {
		t.Fatal(err)
	}
	if err := runScan([]string{"--dir", filepath.Dir(env), "--remove"}, nil, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	after, err := os.ReadFile(env)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatal("file changed")
	}
}

func TestScanUndoPartialRenameCleansTemps(t *testing.T) {
	dir, env, pkg := undoFixture(t)
	id, err := writeUndoRecord(context.Background(), []undoChange{{Path: env}, {Path: pkg}})
	if err != nil {
		t.Fatal(err)
	}
	rec, err := loadUndoRecord(id)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{env, pkg} {
		if err := os.WriteFile(p, []byte("changed"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	oldRename := undoRename
	undoRename = func(old, new string) error {
		if new == pkg {
			return errors.New("rename failure")
		}
		return os.Rename(old, new)
	}
	t.Cleanup(func() { undoRename = oldRename })
	err = applyUndo(rec)
	if err == nil || !strings.Contains(err.Error(), env) || !strings.Contains(err.Error(), pkg) {
		t.Fatalf("partial report: %v", err)
	}
	b, _ := os.ReadFile(env)
	if !bytes.Equal(b, rec.Files[0].Content) {
		t.Fatal("first file not restored")
	}
	b, _ = os.ReadFile(pkg)
	if string(b) != "changed" {
		t.Fatal("second file changed")
	}
	assertNoUndoTemps(t, dir)
	if _, err := os.Stat(filepath.Join(dir, "scan-undo", id)); err != nil {
		t.Fatal(err)
	}
}

func assertNoUndoTemps(t *testing.T, dir string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".lionkey-undo-") {
			t.Fatalf("temporary file remains: %s", e.Name())
		}
	}
}

func TestScanUndoAfterSumAndForce(t *testing.T) {
	dir, env, pkg := undoFixture(t)
	id, err := writeUndoRecord(context.Background(), []undoChange{{Path: env}, {Path: pkg}})
	if err != nil {
		t.Fatal(err)
	}
	rec, err := loadUndoRecord(id)
	if err != nil {
		t.Fatal(err)
	}
	expected := sha256.Sum256([]byte("expected"))
	rec.Files[1].AfterSum = hex.EncodeToString(expected[:])
	for _, p := range []string{env, pkg} {
		if err := os.WriteFile(p, []byte("changed"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := applyUndo(rec, false); err == nil || !strings.Contains(err.Error(), "沒有還原") {
		t.Fatalf("expected conflict: %v", err)
	}
	for _, p := range []string{env, pkg} {
		b, _ := os.ReadFile(p)
		if string(b) != "changed" {
			t.Fatal("conflict changed file")
		}
	}
	if err := applyUndo(rec, true); err != nil {
		t.Fatal(err)
	}
	for _, f := range rec.Files {
		b, _ := os.ReadFile(f.Path)
		if !bytes.Equal(b, f.Content) {
			t.Fatal("force did not restore")
		}
	}
	assertNoUndoTemps(t, dir)
}

func TestScanUndoDeleteRecordRemovesFromList(t *testing.T) {
	_, env, _ := undoFixture(t)
	id, err := writeUndoRecord(context.Background(), []undoChange{{Path: env}})
	if err != nil {
		t.Fatal(err)
	}
	if err := deleteUndoRecord(id); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := runScan([]string{"--undo", "--list"}, nil, &out); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out.String(), id) {
		t.Fatal("deleted record listed")
	}
}
