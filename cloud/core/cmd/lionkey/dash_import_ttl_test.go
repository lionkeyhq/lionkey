package main

import (
	"strings"
	"testing"
	"time"
)

func TestDashImportActiveExpiry(t *testing.T) {
	path := dashWriteEnv(t, "TOKEN=secret-value\n")
	p := &dashTestPrompter{files: []string{path}}
	s, ck, a, _ := dashAPISetup(t, p)
	var deadline time.Duration
	var expire func()
	a.d.AfterFunc = func(d time.Duration, f func()) {
		deadline = d
		expire = f
	}
	id := dashAPIPost(t, s, ck, "/api/items/import/pick", `{}`)
	imp := strings.TrimPrefix(dashWaitOp(t, s, ck, id, "done"), "import:")
	a.mu.Lock()
	entry := a.imports[imp]
	if entry == nil || len(entry.entries) != 1 {
		a.mu.Unlock()
		t.Fatal("import missing its value")
	}
	value := entry.entries[0].Value
	a.mu.Unlock()
	if expire == nil || deadline != dashImportTTL {
		t.Fatalf("expiry scheduled after %v, want %v", deadline, dashImportTTL)
	}
	advance := func(d time.Duration) {
		deadline -= d
		if deadline <= 0 && expire != nil {
			f := expire
			expire = nil
			f()
		}
	}
	advance(dashImportTTL - time.Nanosecond)
	a.mu.Lock()
	still := a.imports[imp] != nil
	a.mu.Unlock()
	if !still || string(value) != "secret-value" {
		t.Fatal("import expired before its TTL")
	}
	advance(2 * time.Nanosecond)
	a.mu.Lock()
	still = a.imports[imp] != nil
	zeroed := true
	for _, b := range value {
		zeroed = zeroed && b == 0
	}
	a.mu.Unlock()
	if still || !zeroed {
		t.Fatalf("after expiry: import present=%v, value zeroed=%v", still, zeroed)
	}
}
