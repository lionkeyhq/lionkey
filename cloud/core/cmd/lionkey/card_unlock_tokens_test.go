package main

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"lionkey.com.tw/core/client"
)

func TestCardUnlockTokenStorePermissionsAndExpiry(t *testing.T) {
	dir := t.TempDir()
	now := time.Now()
	_, err := updateCardUnlockTokens(dir, []client.CardUnlockTokenV3{{ApprovalID: "a", UnlockToken: "secret"}}, "", now)
	if err != nil {
		t.Fatal(err)
	}
	st, err := os.Stat(filepath.Join(dir, "card-unlock-tokens.json"))
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != 0600 {
		t.Fatalf("mode = %o", st.Mode().Perm())
	}
	token, err := updateCardUnlockTokens(dir, nil, "a", now.Add(24*time.Hour))
	if err != nil || token != "" {
		t.Fatal("expired token was not removed")
	}
}

func TestCardUnlockTokenStoreDeduplicatesApproval(t *testing.T) {
	dir := t.TempDir()
	now := time.Now()
	row := client.CardUnlockTokenV3{ApprovalID: "a", UnlockToken: "secret"}
	if _, err := updateCardUnlockTokens(dir, []client.CardUnlockTokenV3{row, row}, "", now); err != nil {
		t.Fatal(err)
	}
	if _, err := updateCardUnlockTokens(dir, []client.CardUnlockTokenV3{row}, "", now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	token, err := updateCardUnlockTokens(dir, nil, "a", now.Add(time.Hour))
	if err != nil || token != "secret" {
		t.Fatalf("token = %q, err = %v", token, err)
	}
	token, err = updateCardUnlockTokens(dir, nil, "a", now.Add(time.Hour))
	if err != nil || token != "" {
		t.Fatalf("duplicate token = %q, err = %v", token, err)
	}
}
