package main

import (
	"context"
	"os"
	"runtime"
	"strings"
	"testing"
	"time"

	core "lionkey.com.tw/core"
	"lionkey.com.tw/core/client"
)

func localTestText(t *testing.T, kind, target, items string) string {
	t.Helper()
	values := map[string]string{"kind": kind, "vault": strings.Repeat("a", 64), "rp": "example.com", "requested_by": "machine1", "target": target, "target-fp": "0123456789abcdef", "target-words": "clean-lair-same-sedan", "issued": "1", "nonce": "AAAAAAAAAAAAAAAAAAAAAA"}
	if kind == "grant" {
		values["items"] = items
		values["lasts"] = "until-revoked"
	}
	text, err := core.BuildCanonical(core.ApprovalHeaderV2, values)
	if err != nil {
		t.Fatal(err)
	}
	return text
}

func TestLocalApprovalRequestMatching(t *testing.T) {
	dir := t.TempDir()
	now := time.Now()
	text := localTestText(t, "grant", "machine1", "a=alpha,b=beta")
	if checkLocalApproval(dir, "id", text, now) {
		t.Fatal("missing request accepted")
	}
	req := localApproval{LocalApprovalRequest: core.LocalApprovalRequest{Kind: "grant", TargetID: "machine1", Labels: []string{"beta", "alpha"}}, ApprovalID: "id", TargetName: "laptop", Created: now, Confirmed: true}
	if err := saveLocalApproval(dir, req, now); err != nil {
		t.Fatal(err)
	}
	if !checkLocalApproval(dir, "id", text, now) {
		t.Fatal("matching request rejected")
	}
	for _, changed := range []string{localTestText(t, "grant", "machine2", "a=alpha,b=beta"), localTestText(t, "grant", "machine1", "a=alpha,b=other"), localTestText(t, "revoke-machine", "machine1", "")} {
		if checkLocalApproval(dir, "id", changed, now) {
			t.Fatal("changed request accepted")
		}
	}
}

func TestLocalApprovalPermissionsAndExpiry(t *testing.T) {
	dir := t.TempDir()
	now := time.Now()
	req := localApproval{LocalApprovalRequest: core.LocalApprovalRequest{Kind: "revoke-machine", TargetID: "machine1"}, ApprovalID: "id", Created: now, Confirmed: true}
	if err := saveLocalApproval(dir, req, now); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(localApprovalPath(dir, "id"))
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0600 {
		t.Fatalf("permissions: %o", info.Mode().Perm())
	}
	// Expiry follows the record's Created time (lionkey's clock), not the file time.
	if err := pruneLocalApprovals(dir, now.Add(localApprovalLifetime-time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(localApprovalPath(dir, "id")); err != nil {
		t.Fatalf("record pruned early: %v", err)
	}
	if err := pruneLocalApprovals(dir, now.Add(localApprovalLifetime)); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(localApprovalPath(dir, "id")); !os.IsNotExist(err) {
		t.Fatalf("expired record exists: %v", err)
	}
}

func TestPresentLocalApproval(t *testing.T) {
	dir := t.TempDir()
	now := time.Now()
	p := &fakePrompter{gui: true, yesno: []bool{true}}
	req := localApproval{LocalApprovalRequest: core.LocalApprovalRequest{Kind: "grant", TargetID: "machine1", Labels: []string{"alpha", "beta"}}, ApprovalID: "id", TargetName: "laptop"}
	if err := presentLocalApproval(context.Background(), dir, p, req, now); err != nil {
		t.Fatal(err)
	}
	if len(p.asked) != 1 {
		t.Fatal("missing dialog")
	}
	for _, word := range []string{"laptop", "machine1", "alpha", "beta", "手機畫面要跟這裡一樣"} {
		if !strings.Contains(p.asked[0], word) {
			t.Fatalf("dialog missing %q", word)
		}
	}
	if !checkLocalApproval(dir, "id", localTestText(t, "grant", "machine1", "a=alpha,b=beta"), now) {
		t.Fatal("confirmed request not saved")
	}
}

func TestLocalRequesterRequiresRecord(t *testing.T) {
	dir := t.TempDir()
	now := time.Now()
	text := localTestText(t, "grant", "machine1", "a=alpha")
	row := client.DutyApprovalV3{ID: "id", Kind: "grant", Text: text}
	fields := map[string]string{"requested_by": "machine1"}
	if localRequesterMatches(dir, "machine1", row, fields, now) {
		t.Fatal("missing local request accepted")
	}
	req := localApproval{LocalApprovalRequest: core.LocalApprovalRequest{Kind: "grant", TargetID: "machine1", Labels: []string{"alpha"}}, ApprovalID: "id", Created: now, Confirmed: true}
	if err := saveLocalApproval(dir, req, now); err != nil {
		t.Fatal(err)
	}
	if !localRequesterMatches(dir, "machine1", row, fields, now) {
		t.Fatal("matching local request rejected")
	}
	row.Text = localTestText(t, "grant", "machine1", "a=other")
	if localRequesterMatches(dir, "machine1", row, fields, now) {
		t.Fatal("changed label accepted")
	}
	fields["requested_by"] = "machine2"
	if !localRequesterMatches(dir, "machine1", row, fields, now) {
		t.Fatal("remote requester incorrectly required local record")
	}
}

func TestPresentLocalApprovalRevokeAndCancel(t *testing.T) {
	dir := t.TempDir()
	now := time.Now()
	p := &fakePrompter{gui: true, yesno: []bool{false}}
	req := localApproval{LocalApprovalRequest: core.LocalApprovalRequest{Kind: "revoke-machine", TargetID: "machine2"}, ApprovalID: "id", TargetName: "second"}
	if err := presentLocalApproval(context.Background(), dir, p, req, now); err == nil || !strings.Contains(err.Error(), "不要在手機核准") {
		t.Fatal("cancellation must warn")
	}
	for _, part := range []string{"second", "machine2", "移除"} {
		if !strings.Contains(p.asked[0], part) {
			t.Fatalf("missing %q", part)
		}
	}
	if _, err := os.Stat(localApprovalPath(dir, "id")); !os.IsNotExist(err) {
		t.Fatal("cancelled request remains")
	}
}

// Without a native window nothing is asked on the terminal (an AI on stdin could answer it);
// the request is still recorded so the executor can match it.
func TestPresentLocalApprovalWithoutGUIDoesNotPrompt(t *testing.T) {
	dir := t.TempDir()
	now := time.Now()
	p := &fakePrompter{gui: false}
	req := localApproval{LocalApprovalRequest: core.LocalApprovalRequest{Kind: "grant", TargetID: "machine1", Labels: []string{"alpha"}}, ApprovalID: "id2", TargetName: "server"}
	if err := presentLocalApproval(context.Background(), dir, p, req, now); err != nil {
		t.Fatal(err)
	}
	if len(p.yesno) != 0 {
		t.Fatal("unexpected prompt state")
	}
	if _, err := os.Stat(localApprovalPath(dir, "id2")); err != nil {
		t.Fatalf("request not recorded: %v", err)
	}
}

func TestPresentLocalApprovalReusesConfirmedRecord(t *testing.T) {
	dir := t.TempDir()
	now := time.Now()
	req := localApproval{LocalApprovalRequest: core.LocalApprovalRequest{Kind: "grant", TargetID: "machine1", Labels: []string{"alpha"}}, ApprovalID: "id", Created: now, Confirmed: true}
	if err := saveLocalApproval(dir, req, now); err != nil {
		t.Fatal(err)
	}
	p := &fakePrompter{gui: true, yesno: []bool{false}}
	if err := presentLocalApproval(context.Background(), dir, p, req, now); err != nil {
		t.Fatal(err)
	}
	if len(p.asked) != 0 || !checkLocalApproval(dir, "id", localTestText(t, "grant", "machine1", "a=alpha"), now) {
		t.Fatal("confirmed request was not preserved")
	}
}
