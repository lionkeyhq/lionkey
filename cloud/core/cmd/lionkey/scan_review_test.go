package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"strings"
	"testing"
	"time"

	"lionkey.com.tw/core/client"
)

func TestScanRequestApprovalSavesLocalGrant(t *testing.T) {
	_, s, dir, dev, _ := agentSetup(t)
	t.Setenv("DISPLAY", "")
	t.Setenv("WAYLAND_DISPLAY", "")
	id, err := defaultScanRequestApproval(context.Background(), "openai:api", "", io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if id != s.reqResp.ApprovalID {
		t.Fatalf("approval ID = %q", id)
	}
	b, err := os.ReadFile(localApprovalPath(dir, id))
	if err != nil {
		t.Fatal(err)
	}
	var req localApproval
	if err := json.Unmarshal(b, &req); err != nil {
		t.Fatal(err)
	}
	if req.ApprovalID != id || req.Kind != "grant" || req.TargetID != dev.DeviceID || len(req.Labels) != 1 || req.Labels[0] != "openai:api" || !req.Confirmed {
		t.Fatalf("local approval = %+v", req)
	}
}

func TestScanWaitSeesExecutedSelfGrantOnNextPoll(t *testing.T) {
	fx, s, dir, dev, now := agentSetup(t)
	t.Setenv("LIONKEY_HOME", dir) // scan saves the local approval record under stateDir()
	setNow(t, now-500)            // the record is created on the fixture clock, before the agent runs
	t.Setenv("DISPLAY", "")
	t.Setenv("WAYLAND_DISPLAY", "")
	oldTick, oldSync := scanApprovalTick, scanSyncApproval
	defer func() { scanApprovalTick, scanSyncApproval = oldTick, oldSync }()
	scanSyncApproval = func(context.Context, string) error { return nil }
	ticks := 0
	scanApprovalTick = func(context.Context) bool {
		ticks++
		if ticks == 2 {
			text := fx.grantText(dev.DeviceID, [][2]string{{"i1", "openai:api"}}, now-1000)
			text = strings.Replace(text, "requested_by: web:12345678\n", "requested_by: "+dev.DeviceID+"\n", 1)
			s.duties.Approvals = []client.DutyApprovalV3{dutyFor(fx, s.reqResp.ApprovalID, "grant", text)}
			if err := agentPass(context.Background(), dir, dev, "", io.Discard, time.UnixMilli(now), nil); err != nil {
				t.Fatal(err)
			}
			wantReport(t, s, "done", "")
		}
		return ticks <= 2
	}
	ready, err := scanWaitForApprovals(context.Background(), []string{"openai:api"}, "", io.Discard, true)
	if err != nil || !ready || ticks != 2 {
		t.Fatalf("ready=%v ticks=%d err=%v", ready, ticks, err)
	}
	matched, err := defaultScanApprovalMatch(context.Background(), "openai:api", "", "other-id")
	if err != nil || matched {
		t.Fatalf("unrelated approval matched=%v err=%v", matched, err)
	}
}

func TestScanLockExcludesAnotherScan(t *testing.T) {
	dir := t.TempDir()
	unlock, ok, err := acquireNamedLock(dir, "scan.lock")
	if err != nil || !ok {
		t.Fatalf("first lock: %v", err)
	}
	defer unlock()
	_, ok, err = acquireNamedLock(dir, "scan.lock")
	if err != nil || ok {
		t.Fatalf("second lock: ok=%v err=%v", ok, err)
	}
}

func TestScanApprovalCancellationAndMissing(t *testing.T) {
	oldReq, oldTick, oldSync, oldState := scanRequestApproval, scanApprovalTick, scanSyncApproval, scanApprovalState
	defer func() {
		scanRequestApproval, scanApprovalTick, scanSyncApproval, scanApprovalState = oldReq, oldTick, oldSync, oldState
	}()
	scanRequestApproval = func(context.Context, string, string, io.Writer) (string, error) { return "approval", nil }
	scanSyncApproval = func(context.Context, string) error { return nil }
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	scanApprovalTick = func(context.Context) bool { return false }
	if _, err := scanWaitForApprovals(ctx, []string{"label"}, "", io.Discard, true); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancel: %v", err)
	}
	scanApprovalTick = func(context.Context) bool { return true }
	scanApprovalState = func(context.Context, string, string) (bool, error) { return false, errScanItemMissing }
	if _, err := scanWaitForApprovals(context.Background(), []string{"label"}, "", io.Discard, true); err == nil || !strings.Contains(err.Error(), "手機上拒絕或刪除了") {
		t.Fatalf("missing: %v", err)
	}
}

func scanRandomSecret(t *testing.T) string {
	t.Helper()
	b := make([]byte, 24)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(b)
}

func TestScanMixedProvidersWaitsBeforeChangingFiles(t *testing.T) {
	dir, env, pkg := undoFixture(t)
	installScanTestLionkey(t)
	secret, db := scanRandomSecret(t), scanRandomSecret(t)
	original := "OPENAI_API_KEY=sk-" + secret + "\nDATABASE_URL=postgres://user:" + db + "@localhost/app\n"
	writeTestFile(t, env, original, 0600)
	writeTestFile(t, pkg, "{\"scripts\":{\"dev\":\"next dev\"}}\n", 0600)
	oldAdd, oldRead, oldLoad := scanAddItem, scanReadItem, scanLoadTaken
	oldState, oldRequest := scanApprovalState, scanRequestApproval
	defer func() {
		scanAddItem, scanReadItem, scanLoadTaken = oldAdd, oldRead, oldLoad
		scanApprovalState, scanRequestApproval = oldState, oldRequest
	}()
	scanLoadTaken = func(context.Context, string) (map[string]bool, func(string) bool) {
		return map[string]bool{}, func(string) bool { return false }
	}
	scanAddItem = func(context.Context, string, []byte, bool) error { return nil }
	scanReadItem = func(context.Context, string) ([]byte, error) { return nil, errors.New("pending") }
	scanApprovalState = func(context.Context, string, string) (bool, error) { return true, nil }
	requests := 0
	scanRequestApproval = func(context.Context, string, string, io.Writer) (string, error) { requests++; return "approval", nil }
	var out strings.Builder
	if err := runScan([]string{"--dir", dir, "--remove", "--no-wait"}, nil, &out); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(env)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != original || requests != 2 {
		t.Fatalf("changed before all approvals or missed request: %d", requests)
	}
}

func TestScanReimportsChangedIndexedValue(t *testing.T) {
	dir, env, _ := undoFixture(t)
	secret := "sk-" + scanRandomSecret(t)
	writeTestFile(t, env, "OPENAI_API_KEY="+secret+"\n", 0600)
	oldAdd, oldRead, oldLoad := scanAddItem, scanReadItem, scanLoadTaken
	defer func() { scanAddItem, scanReadItem, scanLoadTaken = oldAdd, oldRead, oldLoad }()
	vault := map[string][]byte{}
	scanLoadTaken = func(context.Context, string) (map[string]bool, func(string) bool) {
		taken := map[string]bool{}
		for label := range vault {
			taken[label] = true
		}
		return taken, func(label string) bool { _, ok := vault[label]; return ok }
	}
	scanAddItem = func(_ context.Context, label string, value []byte, _ bool) error {
		vault[label] = append([]byte(nil), value...)
		return nil
	}
	scanReadItem = func(_ context.Context, label string) ([]byte, error) {
		return append([]byte(nil), vault[label]...), nil
	}
	if err := runScan([]string{"--dir", dir, "--keep"}, nil, io.Discard); err != nil {
		t.Fatal(err)
	}
	if len(vault) != 1 {
		t.Fatal("first import missing")
	}
	for label := range vault {
		vault[label] = []byte(scanRandomSecret(t))
	}
	if err := runScan([]string{"--dir", dir, "--keep"}, nil, io.Discard); err != nil {
		t.Fatal(err)
	}
	if len(vault) != 2 {
		t.Fatal("changed vault entry was reused")
	}
	idx, err := loadScanImported()
	if err != nil {
		t.Fatal(err)
	}
	defer zeroBytes(idx.key)
	if len(idx.entries) != 1 || string(vault[idx.entries[0].Label]) != secret {
		t.Fatal("index does not point to verified replacement")
	}
}

func TestScanUnverifiedImportEntersPendingIndex(t *testing.T) {
	dir, env, _ := undoFixture(t)
	writeTestFile(t, env, "OPENAI_API_KEY=sk-"+scanRandomSecret(t)+"\n", 0600)
	oldAdd, oldRead, oldLoad := scanAddItem, scanReadItem, scanLoadTaken
	defer func() { scanAddItem, scanReadItem, scanLoadTaken = oldAdd, oldRead, oldLoad }()
	scanLoadTaken = func(context.Context, string) (map[string]bool, func(string) bool) {
		return map[string]bool{}, func(string) bool { return false }
	}
	scanAddItem = func(context.Context, string, []byte, bool) error { return nil }
	scanReadItem = func(context.Context, string) ([]byte, error) { return nil, errors.New("pending") }
	var out strings.Builder
	if err := runScan([]string{"--dir", dir, "--keep"}, nil, &out); err != nil {
		t.Fatal(err)
	}
	idx, err := loadScanImported()
	if err != nil {
		t.Fatal(err)
	}
	defer zeroBytes(idx.key)
	if len(idx.entries) != 1 || idx.entries[0].Status != "pending" || !strings.Contains(out.String(), "等手機核准") {
		t.Fatal("pending entry or message missing")
	}
}

func TestScanMixedProvidersReportsPlaintextReason(t *testing.T) {
	dir, env, pkg := undoFixture(t)
	installScanTestLionkey(t)
	secret, db := "sk-"+scanRandomSecret(t), "postgres://user:"+scanRandomSecret(t)+"@localhost/app"
	writeTestFile(t, env, "OPENAI_API_KEY="+secret+"\nDATABASE_URL="+db+"\n", 0600)
	writeTestFile(t, pkg, "{\"scripts\":{\"dev\":\"next dev\"}}\n", 0600)
	oldAdd, oldRead, oldLoad, oldProxy, oldTracked := scanAddItem, scanReadItem, scanLoadTaken, proxyLoadValues, scanGitTracked
	defer func() {
		scanAddItem, scanReadItem, scanLoadTaken, proxyLoadValues, scanGitTracked = oldAdd, oldRead, oldLoad, oldProxy, oldTracked
	}()
	vault := map[string][]byte{}
	scanLoadTaken = func(context.Context, string) (map[string]bool, func(string) bool) {
		return map[string]bool{}, func(string) bool { return false }
	}
	scanAddItem = func(_ context.Context, label string, value []byte, _ bool) error {
		vault[label] = append([]byte(nil), value...)
		return nil
	}
	scanReadItem = func(_ context.Context, label string) ([]byte, error) {
		return append([]byte(nil), vault[label]...), nil
	}
	proxyLoadValues = func(_ string, labels []string) (map[string][]byte, error) {
		values := map[string][]byte{}
		for _, label := range labels {
			values[label] = append([]byte(nil), vault[label]...)
		}
		return values, nil
	}
	scanGitTracked = func(string) bool { return false }
	var out strings.Builder
	if err := runScan([]string{"--dir", dir, "--remove"}, nil, &out); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(env)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "OPENAI_API_KEY=lionkey:") || !strings.Contains(string(data), "DATABASE_URL="+db) || !strings.Contains(out.String(), "代理尚未支援此服務") {
		t.Fatal("mixed provider migration or explanation is incorrect")
	}
}

func TestScanApprovalRequiresMatchingRequest(t *testing.T) {
	oldReq, oldTick, oldSync, oldState, oldMatch := scanRequestApproval, scanApprovalTick, scanSyncApproval, scanApprovalState, scanApprovalMatch
	defer func() {
		scanRequestApproval, scanApprovalTick, scanSyncApproval, scanApprovalState, scanApprovalMatch = oldReq, oldTick, oldSync, oldState, oldMatch
	}()
	scanRequestApproval = func(context.Context, string, string, io.Writer) (string, error) { return "current", nil }
	scanSyncApproval = func(context.Context, string) error { return nil }
	scanApprovalState = func(context.Context, string, string) (bool, error) { return false, nil }
	calls := 0
	scanApprovalTick = func(context.Context) bool { calls++; return calls <= 2 }
	scanApprovalMatch = func(_ context.Context, _, _, id string) (bool, error) {
		if id != "current" {
			t.Fatal("wrong request ID")
		}
		return calls == 2, nil
	}
	ready, err := scanWaitForApprovals(context.Background(), []string{"label"}, "", io.Discard, true)
	if err != nil || !ready || calls != 2 {
		t.Fatalf("ready=%v calls=%d err=%v", ready, calls, err)
	}
}

func TestScanRerunAfterNoWaitReusesPendingImport(t *testing.T) {
	testScanPendingRerun(t, "approved")
}

func TestScanRerunAfterPendingItemDeleted(t *testing.T) {
	testScanPendingRerun(t, "deleted")
}

func TestScanRerunWhilePendingDoesNotReimport(t *testing.T) {
	testScanPendingRerun(t, "pending")
}

func testScanPendingRerun(t *testing.T, scenario string) {
	t.Helper()
	dir, env, pkg := undoFixture(t)
	installScanTestLionkey(t)
	secret := "sk-" + scanRandomSecret(t)
	writeTestFile(t, env, "OPENAI_API_KEY="+secret+"\n", 0600)
	writeTestFile(t, pkg, "{\"scripts\":{\"dev\":\"next dev\"}}\n", 0600)
	oldAdd, oldRead, oldLoad := scanAddItem, scanReadItem, scanLoadTaken
	oldState, oldRequest, oldProxy, oldTracked := scanApprovalState, scanRequestApproval, proxyLoadValues, scanGitTracked
	defer func() {
		scanAddItem, scanReadItem, scanLoadTaken = oldAdd, oldRead, oldLoad
		scanApprovalState, scanRequestApproval, proxyLoadValues, scanGitTracked = oldState, oldRequest, oldProxy, oldTracked
	}()
	vault := map[string][]byte{}
	approved := false
	imports := 0
	scanLoadTaken = func(context.Context, string) (map[string]bool, func(string) bool) {
		taken := map[string]bool{}
		for label := range vault {
			taken[label] = true
		}
		return taken, func(label string) bool { _, ok := vault[label]; return ok }
	}
	scanAddItem = func(_ context.Context, label string, value []byte, _ bool) error {
		imports++
		vault[label] = append([]byte(nil), value...)
		return nil
	}
	scanReadItem = func(_ context.Context, label string) ([]byte, error) {
		if !approved {
			return nil, errors.New("pending")
		}
		return append([]byte(nil), vault[label]...), nil
	}
	scanApprovalState = func(context.Context, string, string) (bool, error) { return !approved, nil }
	scanRequestApproval = func(context.Context, string, string, io.Writer) (string, error) { return "approval", nil }
	proxyLoadValues = func(_ string, labels []string) (map[string][]byte, error) {
		values := map[string][]byte{}
		for _, label := range labels {
			values[label] = append([]byte(nil), vault[label]...)
		}
		return values, nil
	}
	scanGitTracked = func(string) bool { return false }
	if err := runScan([]string{"--dir", dir, "--remove", "--no-wait"}, nil, io.Discard); err != nil {
		t.Fatal(err)
	}
	if imports != 1 {
		t.Fatalf("first imports = %d", imports)
	}
	idx, err := loadScanImported()
	if err != nil {
		t.Fatal(err)
	}
	defer zeroBytes(idx.key)
	if len(idx.entries) != 1 || idx.entries[0].Status != "pending" || idx.entries[0].ApprovalID != "approval" {
		t.Fatal("pending index or approval missing")
	}
	if scenario == "approved" {
		approved = true
	}
	if scenario == "deleted" {
		for label := range vault {
			delete(vault, label)
		}
	}
	var out strings.Builder
	if err := runScan([]string{"--dir", dir, "--remove", "--no-wait"}, nil, &out); err != nil {
		t.Fatal(err)
	}
	want := 1
	if scenario == "deleted" {
		want = 2
	}
	if imports != want {
		t.Fatalf("imports = %d, want %d", imports, want)
	}
	idx2, err := loadScanImported()
	if err != nil {
		t.Fatal(err)
	}
	defer zeroBytes(idx2.key)
	if len(idx2.entries) != 1 {
		t.Fatal("wrong index size")
	}
	data, err := os.ReadFile(env)
	if err != nil {
		t.Fatal(err)
	}
	if scenario == "approved" {
		if idx2.entries[0].Status != "verified" || !strings.Contains(string(data), "lionkey:") {
			t.Fatal("approved item not verified and replaced")
		}
	} else if idx2.entries[0].Status != "pending" || !strings.Contains(out.String(), "等手機核准") || !strings.Contains(string(data), secret) {
		t.Fatal("pending item changed or not reported")
	}
}
