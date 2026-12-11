package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type failingConfirmPrompter struct{ *fakePrompter }

func (p *failingConfirmPrompter) Show(context.Context, string, string, string) error {
	return errors.New("dialog failed")
}

func TestSavedConfirmRedisplayAndExpiry(t *testing.T) {
	dir := t.TempDir()
	now := time.Now()
	if err := saveConfirmCode(dir, "123 456", now); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(filepath.Join(dir, "confirm-code.json"))
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("permissions: %v %v", info, err)
	}
	p := &fakePrompter{gui: true}
	if err := showSavedConfirm(context.Background(), dir, p, &bytes.Buffer{}, now); err != nil {
		t.Fatal(err)
	}
	if len(p.shows) != 1 || !strings.Contains(p.shows[0], "123 456") {
		t.Fatalf("shows: %v", p.shows)
	}
	var out bytes.Buffer
	if err := showSavedConfirm(context.Background(), dir, &failingConfirmPrompter{p}, &out, now); err == nil || !strings.Contains(out.String(), "123 456") {
		t.Fatalf("fallback: %q %v", out.String(), err)
	}
	if err := showSavedConfirm(context.Background(), dir, p, &out, now.Add(10*time.Minute)); err == nil {
		t.Fatal("expired code accepted")
	}
	if _, err := os.Stat(filepath.Join(dir, "confirm-code.json")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expired file: %v", err)
	}
}

func TestJoinLockRejectsConcurrentProcess(t *testing.T) {
	dir := t.TempDir()
	release, ok, err := acquireNamedLock(dir, "join.lock")
	if err != nil || !ok {
		t.Fatalf("first lock: %v", err)
	}
	defer release()
	_, ok, err = acquireNamedLock(dir, "join.lock")
	if err != nil || ok {
		t.Fatalf("second lock: %v %v", ok, err)
	}
}

func TestJoinLockCanBeReacquired(t *testing.T) {
	dir := t.TempDir()
	release, ok, err := acquireNamedLock(dir, "join.lock")
	if err != nil || !ok {
		t.Fatalf("first lock: %v %v", ok, err)
	}
	_, ok, err = acquireNamedLock(dir, "join.lock")
	if err != nil || ok {
		t.Fatalf("concurrent lock: %v %v", ok, err)
	}
	release()
	release, ok, err = acquireNamedLock(dir, "join.lock")
	if err != nil || !ok {
		t.Fatalf("reacquire: %v %v", ok, err)
	}
	release()
}

func TestJoinLockReleasedOnProcessExit(t *testing.T) {
	if dir := os.Getenv("LIONKEY_LOCK_TEST_DIR"); dir != "" {
		_, ok, err := acquireNamedLock(dir, "join.lock")
		if err != nil || !ok {
			os.Exit(2)
		}
		os.Exit(0)
	}
	dir := t.TempDir()
	cmd := exec.Command(os.Args[0], "-test.run=^TestJoinLockReleasedOnProcessExit$")
	cmd.Env = append(os.Environ(), "LIONKEY_LOCK_TEST_DIR="+dir)
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("child: %v %s", err, output)
	}
	release, ok, err := acquireNamedLock(dir, "join.lock")
	if err != nil || !ok {
		t.Fatalf("lock after exit: %v %v", ok, err)
	}
	release()
}
