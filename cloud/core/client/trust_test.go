package client

import (
	"bytes"
	"context"
	"errors"
	"os"
	"slices"
	"testing"

	core "lionkey.com.tw/core"
)

func tamperSig(t *testing.T, e core.LogEntry) core.LogEntry {
	t.Helper()
	e.Sig = core.EncodeBase64(bytes.Repeat([]byte{9}, 64))
	return e
}

func TestTrustStoreAppendOnly(t *testing.T) {
	l := newTrustLog(t)
	l.revokeGrant()
	l.revokeGrant()
	if len(l.entries) != 3 {
		t.Fatalf("setup: want 3 entries, got %d", len(l.entries))
	}
	dir := trustDir(t)
	store := &TrustStore{Dir: dir}

	if _, err := store.Load(); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("Load before save: want os.ErrNotExist, got %v", err)
	}

	if err := store.Save(l.entries[:2]); err != nil {
		t.Fatalf("Save 2 entries: %v", err)
	}
	loaded, err := store.Load()
	if err != nil {
		t.Fatalf("Load after save: %v", err)
	}
	if len(loaded) != 2 {
		t.Fatalf("Load: want 2 entries, got %d", len(loaded))
	}
	for i := range loaded {
		if core.EntryHash(loaded[i]) != core.EntryHash(l.entries[i]) {
			t.Fatalf("entry %d: hash mismatch after Load", i)
		}
	}

	fi, err := os.Stat(dir + "/" + TrustFileName)
	if err != nil {
		t.Fatalf("stat trust.json: %v", err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("trust.json mode = %o, want 0600", fi.Mode().Perm())
	}

	if err := store.Save(l.entries); err != nil {
		t.Fatalf("Save 3 entries: %v", err)
	}

	if err := store.Save(l.entries[:2]); !errors.Is(err, ErrInvalidState) {
		t.Fatalf("Save shorter list: want ErrInvalidState, got %v", err)
	}

	tampered := slices.Clone(l.entries)
	tampered[1] = tamperSig(t, tampered[1])
	err = store.Save(tampered)
	var fe *ForkError
	if !errors.As(err, &fe) {
		t.Fatalf("Save tampered entry 1: want *ForkError, got %v", err)
	}
	if fe.Seq != 1 {
		t.Fatalf("ForkError.Seq = %d, want 1", fe.Seq)
	}

	loaded, err = store.Load()
	if err != nil {
		t.Fatalf("Load after refused saves: %v", err)
	}
	if len(loaded) != 3 {
		t.Fatalf("Load after refused saves: want 3 entries, got %d", len(loaded))
	}
	for i := range loaded {
		if core.EntryHash(loaded[i]) != core.EntryHash(l.entries[i]) {
			t.Fatalf("entry %d changed after refused saves", i)
		}
	}
}

func TestLoadTrustMissingAndReplay(t *testing.T) {
	dir := trustDir(t)
	_, _, err := LoadTrust(dir, CoreVerifier{}, trustNow)
	if !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("LoadTrust on empty dir: want os.ErrNotExist, got %v", err)
	}

	l := newTrustLog(t)
	l.revokeGrant()
	if err := (&TrustStore{Dir: dir}).Save(l.entries); err != nil {
		t.Fatalf("Save: %v", err)
	}
	ts, entries, err := LoadTrust(dir, CoreVerifier{}, trustNow)
	if err != nil {
		t.Fatalf("LoadTrust after save: %v", err)
	}
	if ts.Seq != 1 {
		t.Fatalf("state Seq = %d, want 1", ts.Seq)
	}
	if ts.Head != l.state.Head {
		t.Fatalf("state Head mismatch: got %q, want %q", ts.Head, l.state.Head)
	}
	if len(entries) != 2 {
		t.Fatalf("LoadTrust entries: want 2, got %d", len(entries))
	}
}

func TestSyncTrustAppliesNew(t *testing.T) {
	l := newTrustLog(t)
	l.revokeGrant()
	l.revokeGrant()
	l.revokeGrant()
	l.revokeGrant()
	dir := trustDir(t)

	served := slices.Clone(l.entries)
	srv := newFakeLogServer(t, &served, 2)
	c := srv.client(t)
	ts, err := SyncTrust(context.Background(), c, dir, CoreVerifier{}, trustNow)
	if err != nil {
		t.Fatalf("SyncTrust (full): %v", err)
	}
	if ts.Seq != 4 {
		t.Fatalf("Seq after full sync = %d, want 4", ts.Seq)
	}
	if ts.Head != l.state.Head {
		t.Fatalf("Head mismatch: got %q, want %q", ts.Head, l.state.Head)
	}
	_, entries, err := LoadTrust(dir, CoreVerifier{}, trustNow)
	if err != nil {
		t.Fatalf("LoadTrust after sync: %v", err)
	}
	if len(entries) != 5 {
		t.Fatalf("LoadTrust entries after full sync: want 5, got %d", len(entries))
	}

	l.revokeGrant()
	l.revokeGrant()
	served = slices.Clone(l.entries)
	srv.afters = nil
	ts, err = SyncTrust(context.Background(), c, dir, CoreVerifier{}, trustNow)
	if err != nil {
		t.Fatalf("SyncTrust (incremental): %v", err)
	}
	if ts.Seq != 6 {
		t.Fatalf("Seq after incremental sync = %d, want 6", ts.Seq)
	}
	if len(srv.afters) == 0 {
		t.Fatalf("no requests recorded")
	}
	if srv.afters[0] != 3 {
		t.Fatalf("first after = %d, want 3", srv.afters[0])
	}
}

func TestSyncTrustDetectsFork(t *testing.T) {
	l := newTrustLog(t)
	l.revokeGrant()
	l.revokeGrant()
	dir := trustDir(t)

	served := slices.Clone(l.entries)
	srv := newFakeLogServer(t, &served, 10)
	c := srv.client(t)
	if _, err := SyncTrust(context.Background(), c, dir, CoreVerifier{}, trustNow); err != nil {
		t.Fatalf("initial sync: %v", err)
	}

	// (a) tampered entry at a known seq.
	forked := slices.Clone(l.entries)
	forked[2] = tamperSig(t, forked[2])
	served = forked
	_, err := SyncTrust(context.Background(), c, dir, CoreVerifier{}, trustNow)
	var fe *ForkError
	if !errors.As(err, &fe) {
		t.Fatalf("tampered entry 2: want *ForkError, got %v", err)
	}
	if fe.Seq != 2 {
		t.Fatalf("ForkError.Seq = %d, want 2", fe.Seq)
	}
	_, entries, err := LoadTrust(dir, CoreVerifier{}, trustNow)
	if err != nil {
		t.Fatalf("LoadTrust after fork: %v", err)
	}
	if len(entries) != 3 {
		t.Fatalf("entries after fork: want 3, got %d", len(entries))
	}
	for i := range entries {
		if core.EntryHash(entries[i]) != core.EntryHash(l.entries[i]) {
			t.Fatalf("entry %d changed after fork", i)
		}
	}

	// (b) server truncated behind the local head.
	served = slices.Clone(l.entries[:2])
	_, err = SyncTrust(context.Background(), c, dir, CoreVerifier{}, trustNow)
	if !errors.As(err, &fe) {
		t.Fatalf("short server: want *ForkError, got %v", err)
	}
	if fe.Seq != 2 {
		t.Fatalf("short server ForkError.Seq = %d, want 2", fe.Seq)
	}
}

func TestSyncTrustStopsOnInvalidEntry(t *testing.T) {
	l := newTrustLog(t)
	l.revokeGrant()
	l.revokeGrant()
	l.revokeGrant()
	served := slices.Clone(l.entries)
	served[3] = tamperSig(t, served[3])
	srv := newFakeLogServer(t, &served, 10)
	dir := trustDir(t)

	ts, err := SyncTrust(context.Background(), srv.client(t), dir, CoreVerifier{}, trustNow)
	var le *core.LogError
	if !errors.As(err, &le) {
		t.Fatalf("SyncTrust: want *core.LogError, got %v", err)
	}
	if le.Seq != 3 {
		t.Fatalf("LogError.Seq = %d, want 3", le.Seq)
	}
	if ts.Seq != 2 {
		t.Fatalf("state Seq = %d, want 2", ts.Seq)
	}
	_, entries, err := LoadTrust(dir, CoreVerifier{}, trustNow)
	if err != nil {
		t.Fatalf("LoadTrust: %v", err)
	}
	if len(entries) != 3 {
		t.Fatalf("LoadTrust entries: want 3 valid saved, got %d", len(entries))
	}
	for i := range entries {
		if core.EntryHash(entries[i]) != core.EntryHash(l.entries[i]) {
			t.Fatalf("entry %d mismatch with original", i)
		}
	}
}

func TestHeadLabel(t *testing.T) {
	if got := HeadLabel(core.NewTrustState()); got != "seq - · -" {
		t.Fatalf("HeadLabel(uninitialized) = %q, want %q", got, "seq - · -")
	}
	l := newTrustLog(t)
	l.revokeGrant()
	want := "seq 1 · " + l.state.Head[:16]
	if got := HeadLabel(l.state); got != want {
		t.Fatalf("HeadLabel(l.state) = %q, want %q", got, want)
	}
}
