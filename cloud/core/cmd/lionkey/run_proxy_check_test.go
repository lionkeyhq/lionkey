package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestProxyEnvProvidersUsesCredentialValues(t *testing.T) {
	providers := proxyEnvProviders()
	for name, provider := range map[string]string{"OPENAI_API_KEY": "openai", "ANTHROPIC_API_KEY": "anthropic", "CLOUDFLARE_API_TOKEN": "cloudflare", "SUPABASE_ACCESS_TOKEN": "supabase"} {
		if providers[name] != provider {
			t.Fatalf("provider for %s = %q", name, providers[name])
		}
	}
	if _, ok := providers["OPENAI_BASE_URL"]; ok {
		t.Fatal("base URL treated as a credential")
	}
}

func TestRunProxyCheckValidatesBindingsWithoutStartingCommand(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, ".env"), []byte("OPENAI_API_KEY=lionkey:openai:api\n"), 0600); err != nil {
		t.Fatal(err)
	}
	oldDir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	defer os.Chdir(oldDir)
	oldLoad := proxyLoadValues
	proxyLoadValues = func(_ string, labels []string) (map[string][]byte, error) {
		return map[string][]byte{"openai:api": []byte("secret-value")}, nil
	}
	defer func() { proxyLoadValues = oldLoad }()
	var out bytes.Buffer
	if err := runCommand([]string{"--check", "--proxy", "--key", "openai=openai:api"}, nil, &out, &out); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out.String(), "secret-value") {
		t.Fatal("check exposed a secret")
	}
	if err := runCommand([]string{"--check"}, nil, &out, &out); err == nil {
		t.Fatal("missing binding accepted")
	}
	if err := runCommand([]string{"--check", "--proxy", "--key", "unknown=openai:api"}, nil, &out, &out); err == nil {
		t.Fatal("unknown provider accepted")
	}
}
