package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestVerifyArtifactsRejectsHashMismatch(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "linux-x64", "bin", "lionkey")
	if err := os.MkdirAll(filepath.Dir(p), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte("binary"), 0600); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte("binary"))
	manifest := map[string]interface{}{"artifacts": map[string]interface{}{"linux-x64": map[string]interface{}{"binary_relpath": "bin/lionkey", "sha256": hex.EncodeToString(sum[:]), "size": 6}}}
	raw, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	mp := filepath.Join(dir, "manifest.json")
	if err = os.WriteFile(mp, raw, 0600); err != nil {
		t.Fatal(err)
	}
	if err = verifyArtifacts(mp, dir); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(p, []byte("tamper"), 0600); err != nil {
		t.Fatal(err)
	}
	if verifyArtifacts(mp, dir) == nil {
		t.Fatal("hash mismatch accepted")
	}
}
