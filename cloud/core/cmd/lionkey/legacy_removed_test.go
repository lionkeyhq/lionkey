package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	core "lionkey.com.tw/core"
	"lionkey.com.tw/core/client"
)

func TestLegacySetupTrustAndEnroll(t *testing.T) {
	t.Setenv("LIONKEY_HOME", filepath.Join(t.TempDir(), "state"))
	deps, _ := testSetupDeps(t.TempDir())
	err := runSetupWith(context.Background(), []string{"--trust", strings.Repeat("a", 64)}, strings.NewReader(""), &bytes.Buffer{}, deps)
	if err == nil || err.Error() != legacyConfigMessage {
		t.Fatalf("setup: %v", err)
	}
	var out bytes.Buffer
	if code := Run([]string{"enroll"}, strings.NewReader(""), &out, &out); code == 0 || !strings.Contains(out.String(), legacyConfigMessage) {
		t.Fatalf("enroll: %d %s", code, out.String())
	}
}

func TestSetupVaultNotFound(t *testing.T) {
	t.Setenv("LIONKEY_HOME", filepath.Join(t.TempDir(), "state"))
	server := httptest.NewServer(http.NotFoundHandler())
	defer server.Close()
	deps, _ := testSetupDeps(t.TempDir())
	err := runSetupWith(context.Background(), []string{"--api", server.URL}, strings.NewReader(""), &bytes.Buffer{}, deps)
	if err == nil || err.Error() != "找不到保險箱，請確認 --api 網址" {
		t.Fatalf("setup: %v", err)
	}
}

func TestLegacySetupStatusMCPAndValues(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	t.Setenv("LIONKEY_HOME", dir)
	keys, err := core.GenerateDeviceKeys(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	device, err := client.NewDevice("legacy-device", "machine", "Host", "https://api.lionkey.com.tw", keys)
	if err != nil {
		t.Fatal(err)
	}
	if err := saveDevice(dir, device); err != nil {
		t.Fatal(err)
	}
	deps, _ := testSetupDeps(t.TempDir())
	if err := runSetupWith(context.Background(), nil, strings.NewReader(""), &bytes.Buffer{}, deps); err == nil || err.Error() != legacyConfigMessage {
		t.Fatalf("setup: %v", err)
	}
	if _, err := loadRunValues([]envMapping{{label: "key", env: "KEY"}}, ""); err == nil || err.Error() != legacyConfigMessage {
		t.Fatalf("values: %v", err)
	}
	var out bytes.Buffer
	if err := runStatus(nil, &out); err == nil || err.Error() != legacyConfigMessage {
		t.Fatalf("status: %v", err)
	}
	if err := runMCP(nil, strings.NewReader(""), &out, &out); err == nil || err.Error() != legacyConfigMessage {
		t.Fatalf("mcp: %v", err)
	}
}
