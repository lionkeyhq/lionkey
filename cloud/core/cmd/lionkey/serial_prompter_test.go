package main

import (
	"context"
	"sync"
	"testing"
	"time"
)

func TestSerialPrompterAcrossAgentAndDashboard(t *testing.T) {
	p := &dashTestPrompter{sleep: 20 * time.Millisecond, secret: "value", yes: []bool{true}}
	s := &serialPrompter{p: p}
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); _, _ = s.Secret(context.Background(), "agent", "secret") }()
	go func() { defer wg.Done(); _, _ = s.YesNo(context.Background(), "dashboard", "confirm", "yes", "no") }()
	wg.Wait()
	if p.maxActive != 1 || p.askedCount() != 2 {
		t.Fatalf("max active dialogs = %d; calls = %d", p.maxActive, p.askedCount())
	}
}
