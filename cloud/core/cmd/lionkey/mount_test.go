package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	core "lionkey.com.tw/core"
	"lionkey.com.tw/core/client"
)

type mountTestFixture struct {
	deps   mountDeps
	cose   []byte
	credID string
}

func newMountTestFixture(t *testing.T) mountTestFixture {
	t.Helper()
	tfx := newTierTestFixture(t)

	now := fxNowMS
	deps := mountDeps{
		StateDir:  t.TempDir(),
		Trust:     tfx.deps.Trust,
		MachineID: tfx.deps.MachineID,
		MountStatus: func(context.Context, string) (bool, error) {
			return true, nil
		},
		RecordMount: func(context.Context, string, string, string) error {
			return nil
		},
		Notify: func(context.Context, string, string) error { return nil },
		Now:    func() time.Time { return time.UnixMilli(now) },
		Sleep:  func(context.Context, time.Duration) error { return nil },
	}
	return mountTestFixture{
		deps:   deps,
		cose:   tfx.cose,
		credID: tfx.credID,
	}
}

type signedMountTestOpts struct {
	fileProject    string
	fileItemID     string
	paramProject   string
	paramItemID    string
	issuedMS       int64
	untilMS        int64
	forgeSigSuffix string
	mutateParams   string
	mode           string // empty means mountMode
}

func writeSignedMountForTest(t *testing.T, fx mountTestFixture, opts signedMountTestOpts) string {
	t.Helper()

	paramsJSON, err := json.Marshal(mountUseParams{
		Item:        opts.paramItemID,
		Project:     opts.paramProject,
		ProjectHash: mountSHA256Hex(opts.paramProject),
		Until:       opts.untilMS,
	})
	if err != nil {
		t.Fatalf("marshal params: %v", err)
	}

	fields := map[string]string{
		"vault":   fx.deps.Trust.VaultID,
		"rp":      fx.deps.Trust.RPID,
		"machine": fx.deps.MachineID,
		"mode":    mountMode,
		"cap":     mountCapability,
		"tmpl":    mountTemplateHash(),
		"host":    mountHost,
		"items":   opts.paramItemID + "=alpha",
		"params":  base64.RawURLEncoding.EncodeToString(paramsJSON),
		"summary": base64.RawURLEncoding.EncodeToString([]byte(mountSummary(opts.paramProject, "alpha"))),
		"trust":   "0",
		"issued":  strconv.FormatInt(opts.issuedMS, 10),
		"expires": strconv.FormatInt(opts.issuedMS+proxyUseLifetimeMS, 10),
		"nonce":   core.EncodeBase64(bytes.Repeat([]byte{5}, 16)),
	}
	if opts.mode != "" {
		fields["mode"] = opts.mode
	}
	signedText, err := core.BuildCanonical(useCanonicalHeader, fields)
	if err != nil {
		t.Fatalf("BuildCanonical: %v", err)
	}
	sig := fakeSig(fx.cose, fx.deps.Trust.RPID, fx.deps.Trust.Origin, signedText+opts.forgeSigSuffix)

	storedText := signedText
	if opts.mutateParams != "" {
		fields["params"] = base64.RawURLEncoding.EncodeToString([]byte(opts.mutateParams))
		storedText, err = core.BuildCanonical(useCanonicalHeader, fields)
		if err != nil {
			t.Fatalf("BuildCanonical tampered: %v", err)
		}
	}

	raw, err := json.Marshal(tierSignedRecord{
		Text: storedText,
		Assertion: tierAssertionRecord{
			CredentialID:      fx.credID,
			AuthenticatorData: "auth",
			ClientDataJSON:    "client",
			Signature:         sig,
		},
	})
	if err != nil {
		t.Fatalf("marshal signed record: %v", err)
	}

	path, err := mountRecordPath(fx.deps.StateDir, opts.fileProject, opts.fileItemID)
	if err != nil {
		t.Fatalf("mountRecordPath: %v", err)
	}
	if err := writeTierFile(path, raw); err != nil {
		t.Fatalf("writeTierFile: %v", err)
	}
	return storedText
}

func TestVerifyMountGrantValid(t *testing.T) {
	fx := newMountTestFixture(t)
	project := "/workspace/demo"
	storedText := writeSignedMountForTest(t, fx, signedMountTestOpts{
		fileProject:  project,
		fileItemID:   "item-1",
		paramProject: project,
		paramItemID:  "item-1",
		issuedMS:     fxNowMS,
		untilMS:      fxNowMS + mountMaxLifetimeMS,
	})

	var gotHash string
	fx.deps.MountStatus = func(_ context.Context, hash string) (bool, error) {
		gotHash = hash
		return true, nil
	}

	if !verifyMountGrant(context.Background(), fx.deps, "item-1", project) {
		t.Fatal("verifyMountGrant = false, want true")
	}
	if want := mountSHA256Hex(storedText); gotHash != want {
		t.Errorf("MountStatus hash = %q, want %q", gotHash, want)
	}
}

func TestVerifyMountGrantOtherProject(t *testing.T) {
	fx := newMountTestFixture(t)
	projectA := "/workspace/projA"
	projectB := "/workspace/projB"

	// Grant stored for projA, queried for projB (one char different).
	writeSignedMountForTest(t, fx, signedMountTestOpts{
		fileProject:  projectA,
		fileItemID:   "item-1",
		paramProject: projectA,
		paramItemID:  "item-1",
		issuedMS:     fxNowMS,
		untilMS:      fxNowMS + mountMaxLifetimeMS,
	})
	if verifyMountGrant(context.Background(), fx.deps, "item-1", projectB) {
		t.Fatal("verifyMountGrant = true for other project path, want false")
	}

	// Even if copied into projB's directory, params.project/project_hash must reject it.
	writeSignedMountForTest(t, fx, signedMountTestOpts{
		fileProject:  projectB,
		fileItemID:   "item-1",
		paramProject: projectA,
		paramItemID:  "item-1",
		issuedMS:     fxNowMS,
		untilMS:      fxNowMS + mountMaxLifetimeMS,
	})
	if verifyMountGrant(context.Background(), fx.deps, "item-1", projectB) {
		t.Fatal("verifyMountGrant = true when record copied to other project hash dir, want false")
	}
}

func TestVerifyMountGrantOtherItem(t *testing.T) {
	fx := newMountTestFixture(t)
	project := "/workspace/demo"

	// Record signed for item-1 placed at item-2's path must be rejected.
	writeSignedMountForTest(t, fx, signedMountTestOpts{
		fileProject:  project,
		fileItemID:   "item-2",
		paramProject: project,
		paramItemID:  "item-1",
		issuedMS:     fxNowMS,
		untilMS:      fxNowMS + mountMaxLifetimeMS,
	})
	if verifyMountGrant(context.Background(), fx.deps, "item-2", project) {
		t.Fatal("verifyMountGrant = true for mismatched item id, want false")
	}
}

func TestVerifyMountGrantForgedSignature(t *testing.T) {
	fx := newMountTestFixture(t)
	project := "/workspace/demo"

	writeSignedMountForTest(t, fx, signedMountTestOpts{
		fileProject:    project,
		fileItemID:     "item-1",
		paramProject:   project,
		paramItemID:    "item-1",
		issuedMS:       fxNowMS,
		untilMS:        fxNowMS + mountMaxLifetimeMS,
		forgeSigSuffix: "x",
	})
	if verifyMountGrant(context.Background(), fx.deps, "item-1", project) {
		t.Fatal("verifyMountGrant = true for forged signature, want false")
	}
}

func TestVerifyMountGrantUntilInPast(t *testing.T) {
	fx := newMountTestFixture(t)
	project := "/workspace/demo"

	writeSignedMountForTest(t, fx, signedMountTestOpts{
		fileProject:  project,
		fileItemID:   "item-1",
		paramProject: project,
		paramItemID:  "item-1",
		issuedMS:     fxNowMS - 10_000,
		untilMS:      fxNowMS - 1,
	})
	if verifyMountGrant(context.Background(), fx.deps, "item-1", project) {
		t.Fatal("verifyMountGrant = true for until in the past, want false")
	}
}

func TestVerifyMountGrantUntilExceeds90Days(t *testing.T) {
	fx := newMountTestFixture(t)
	project := "/workspace/demo"

	writeSignedMountForTest(t, fx, signedMountTestOpts{
		fileProject:  project,
		fileItemID:   "item-1",
		paramProject: project,
		paramItemID:  "item-1",
		issuedMS:     fxNowMS,
		untilMS:      fxNowMS + mountMaxLifetimeMS + 1,
	})
	if verifyMountGrant(context.Background(), fx.deps, "item-1", project) {
		t.Fatal("verifyMountGrant = true for until > issued+90d, want false")
	}
}

func TestVerifyMountGrantRevoked(t *testing.T) {
	fx := newMountTestFixture(t)
	project := "/workspace/demo"

	writeSignedMountForTest(t, fx, signedMountTestOpts{
		fileProject:  project,
		fileItemID:   "item-1",
		paramProject: project,
		paramItemID:  "item-1",
		issuedMS:     fxNowMS,
		untilMS:      fxNowMS + mountMaxLifetimeMS,
	})
	fx.deps.MountStatus = func(context.Context, string) (bool, error) {
		return false, nil
	}
	if verifyMountGrant(context.Background(), fx.deps, "item-1", project) {
		t.Fatal("verifyMountGrant = true when MountStatus returns false, want false")
	}
}

func TestVerifyMountGrantStatusError(t *testing.T) {
	fx := newMountTestFixture(t)
	project := "/workspace/demo"

	writeSignedMountForTest(t, fx, signedMountTestOpts{
		fileProject:  project,
		fileItemID:   "item-1",
		paramProject: project,
		paramItemID:  "item-1",
		issuedMS:     fxNowMS,
		untilMS:      fxNowMS + mountMaxLifetimeMS,
	})
	fx.deps.MountStatus = func(context.Context, string) (bool, error) {
		return true, errors.New("cloud unavailable")
	}
	if verifyMountGrant(context.Background(), fx.deps, "item-1", project) {
		t.Fatal("verifyMountGrant = true when MountStatus returns error, want false")
	}
}

func TestVerifyMountGrantTamperedParams(t *testing.T) {
	fx := newMountTestFixture(t)
	project := "/workspace/demo"

	tampered, err := json.Marshal(mountUseParams{
		Item:        "item-1",
		Project:     project,
		ProjectHash: mountSHA256Hex(project),
		Until:       fxNowMS + mountMaxLifetimeMS - 1000,
	})
	if err != nil {
		t.Fatalf("marshal tampered params: %v", err)
	}

	writeSignedMountForTest(t, fx, signedMountTestOpts{
		fileProject:  project,
		fileItemID:   "item-1",
		paramProject: project,
		paramItemID:  "item-1",
		issuedMS:     fxNowMS,
		untilMS:      fxNowMS + mountMaxLifetimeMS,
		mutateParams: string(tampered),
	})
	if verifyMountGrant(context.Background(), fx.deps, "item-1", project) {
		t.Fatal("verifyMountGrant = true for tampered params, want false")
	}
}

func TestVerifyMountGrantOtherMode(t *testing.T) {
	const project = "/workspace/demo"
	fx := newMountTestFixture(t)
	fx.deps.MountStatus = func(context.Context, string) (bool, error) { return true, nil }
	// A genuinely signed approval of another kind (here a tier change) must not count as a project grant.
	writeSignedMountForTest(t, fx, signedMountTestOpts{
		fileProject:  project,
		fileItemID:   "item-1",
		paramProject: project,
		paramItemID:  "item-1",
		issuedMS:     fxNowMS,
		untilMS:      fxNowMS + mountMaxLifetimeMS,
		mode:         "tier",
	})
	if verifyMountGrant(context.Background(), fx.deps, "item-1", project) {
		t.Fatal("verifyMountGrant accepted a signed text whose mode is not mount")
	}
}

func TestAIProjectRoot(t *testing.T) {
	base := t.TempDir()
	canonBase, err := filepath.EvalSymlinks(base)
	if err != nil {
		t.Fatalf("EvalSymlinks(base): %v", err)
	}
	canonBase = filepath.Clean(canonBase)

	// 1. Nested dir inside a git repository (.git directory).
	repoDir := filepath.Join(base, "repo")
	nestedDir := filepath.Join(repoDir, "a", "b", "c")
	if err := os.MkdirAll(filepath.Join(repoDir, ".git"), 0o700); err != nil {
		t.Fatalf("mkdir .git: %v", err)
	}
	if err := os.MkdirAll(nestedDir, 0o700); err != nil {
		t.Fatalf("mkdir nested: %v", err)
	}

	wantRepo := filepath.Join(canonBase, "repo")
	got, err := aiProjectRoot(nestedDir)
	if err != nil {
		t.Fatalf("aiProjectRoot(nestedDir): %v", err)
	}
	if got != wantRepo {
		t.Errorf("aiProjectRoot(nestedDir) = %q, want %q", got, wantRepo)
	}

	// 2. Git worktree/submodule (.git regular file).
	worktreeDir := filepath.Join(base, "worktree")
	wtNested := filepath.Join(worktreeDir, "sub")
	if err := os.MkdirAll(wtNested, 0o700); err != nil {
		t.Fatalf("mkdir wtNested: %v", err)
	}
	if err := os.WriteFile(filepath.Join(worktreeDir, ".git"), []byte("gitdir: ../repo/.git/worktrees/wt\n"), 0o600); err != nil {
		t.Fatalf("write .git file: %v", err)
	}
	wantWT := filepath.Join(canonBase, "worktree")
	got, err = aiProjectRoot(wtNested)
	if err != nil {
		t.Fatalf("aiProjectRoot(wtNested): %v", err)
	}
	if got != wantWT {
		t.Errorf("aiProjectRoot(wtNested) = %q, want %q", got, wantWT)
	}

	// 3. Symlinked directory resolves to the same canonical git root.
	symlinkRepo := filepath.Join(base, "repo-link")
	if err := os.Symlink(repoDir, symlinkRepo); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	gotLink, err := aiProjectRoot(filepath.Join(symlinkRepo, "a", "b"))
	if err != nil {
		t.Fatalf("aiProjectRoot(symlink): %v", err)
	}
	if gotLink != wantRepo {
		t.Errorf("aiProjectRoot(symlink) = %q, want %q", gotLink, wantRepo)
	}

	// 4. Directory with no .git returns the canonical directory itself.
	noGitDir := filepath.Join(base, "plain", "sub")
	if err := os.MkdirAll(noGitDir, 0o700); err != nil {
		t.Fatalf("mkdir noGitDir: %v", err)
	}
	wantNoGit := filepath.Join(canonBase, "plain", "sub")
	gotNoGit, err := aiProjectRoot(noGitDir)
	if err != nil {
		t.Fatalf("aiProjectRoot(noGitDir): %v", err)
	}
	if gotNoGit != wantNoGit {
		t.Errorf("aiProjectRoot(noGitDir) = %q, want %q", gotNoGit, wantNoGit)
	}
}

func TestApplyMountDecisions(t *testing.T) {
	const project = "/workspace/demo"

	t.Run("no low binding makes no request", func(t *testing.T) {
		fx := newMountTestFixture(t)
		reqCalls := 0
		statusCalls := 0
		fx.deps.MountStatus = func(context.Context, string) (bool, error) {
			statusCalls++
			return true, nil
		}
		fx.deps.RequestUse = func(context.Context, string) (client.ApprovalRequestResponseV3, error) {
			reqCalls++
			return client.ApprovalRequestResponseV3{}, nil
		}

		bindings := []proxyBinding{
			{Provider: "openai", Label: "alpha", Tier: tierNormal},
			{Provider: "anthropic", Label: "beta", Tier: tierStrict},
		}
		var errOut bytes.Buffer
		applyMountDecisions(context.Background(), fx.deps, bindings, map[string]string{"alpha": "item-1", "beta": "item-2"}, project, &errOut)

		if reqCalls != 0 || statusCalls != 0 {
			t.Errorf("calls: req=%d status=%d, want 0/0", reqCalls, statusCalls)
		}
		if bindings[0].Tier != tierNormal || bindings[1].Tier != tierStrict {
			t.Errorf("tiers changed unexpectedly: %+v", bindings)
		}
	})

	t.Run("low with valid grant stays low without request", func(t *testing.T) {
		fx := newMountTestFixture(t)
		writeSignedMountForTest(t, fx, signedMountTestOpts{
			fileProject:  project,
			fileItemID:   "item-1",
			paramProject: project,
			paramItemID:  "item-1",
			issuedMS:     fxNowMS,
			untilMS:      fxNowMS + mountMaxLifetimeMS,
		})
		reqCalls := 0
		fx.deps.RequestUse = func(context.Context, string) (client.ApprovalRequestResponseV3, error) {
			reqCalls++
			return client.ApprovalRequestResponseV3{}, nil
		}

		bindings := []proxyBinding{{Provider: "openai", Label: "alpha", Tier: tierLow}}
		var errOut bytes.Buffer
		applyMountDecisions(context.Background(), fx.deps, bindings, map[string]string{"alpha": "item-1"}, project, &errOut)

		if reqCalls != 0 {
			t.Errorf("RequestUse called %d times, want 0", reqCalls)
		}
		if bindings[0].Tier != tierLow {
			t.Errorf("tier = %v, want tierLow", bindings[0].Tier)
		}
	})

	t.Run("low without grant and phone approves stays low and writes grant", func(t *testing.T) {
		fx := newMountTestFixture(t)
		var capturedText string
		recordCalls := 0
		claimCalls := 0

		fx.deps.RequestUse = func(_ context.Context, text string) (client.ApprovalRequestResponseV3, error) {
			capturedText = text
			return client.ApprovalRequestResponseV3{
				ApprovalID: "appr-1",
				URL:        "https://app.example.com/a/appr-1",
			}, nil
		}
		fx.deps.UseStatus = func(_ context.Context, id string) (client.UseStatusV3, error) {
			return client.UseStatusV3{
				State:             "approved",
				CredentialID:      fx.credID,
				AuthenticatorData: "auth",
				ClientDataJSON:    "client",
				Signature:         fakeSig(fx.cose, fx.deps.Trust.RPID, fx.deps.Trust.Origin, capturedText),
			}, nil
		}
		fx.deps.ClaimUse = func(_ context.Context, id string) error {
			claimCalls++
			return nil
		}
		fx.deps.RecordMount = func(_ context.Context, itemID, approvalID, text string) error {
			recordCalls++
			if itemID != "item-1" || approvalID != "appr-1" || text != capturedText {
				t.Errorf("RecordMount args = (%q, %q, textMatch=%v)", itemID, approvalID, text == capturedText)
			}
			return nil
		}

		bindings := []proxyBinding{{Provider: "openai", Label: "alpha", Tier: tierLow}}
		var errOut bytes.Buffer
		applyMountDecisions(context.Background(), fx.deps, bindings, map[string]string{"alpha": "item-1"}, project, &errOut)

		if bindings[0].Tier != tierLow {
			t.Fatalf("tier = %v, want tierLow (errOut=%q)", bindings[0].Tier, errOut.String())
		}
		if claimCalls != 1 || recordCalls != 1 {
			t.Errorf("calls: claim=%d record=%d, want 1/1", claimCalls, recordCalls)
		}
		recordPath, err := mountRecordPath(fx.deps.StateDir, project, "item-1")
		if err != nil {
			t.Fatalf("mountRecordPath: %v", err)
		}
		info, err := os.Stat(recordPath)
		if err != nil {
			t.Fatalf("expected grant file written at %s: %v", recordPath, err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Errorf("file mode = %o, want 0600", info.Mode().Perm())
		}
		if !verifyMountGrant(context.Background(), fx.deps, "item-1", project) {
			t.Error("written grant file failed verifyMountGrant")
		}
		if !strings.Contains(errOut.String(), "已核准，這個專案 90 天內不會再問。") {
			t.Errorf("expected approval confirmation in output, got %q", errOut.String())
		}
	})

	t.Run("phone returns expired downgrades to normal and prints line", func(t *testing.T) {
		fx := newMountTestFixture(t)
		recordCalls := 0
		fx.deps.RequestUse = func(_ context.Context, text string) (client.ApprovalRequestResponseV3, error) {
			return client.ApprovalRequestResponseV3{
				ApprovalID: "appr-exp",
				URL:        "https://app.example.com/a/appr-exp",
			}, nil
		}
		fx.deps.UseStatus = func(context.Context, string) (client.UseStatusV3, error) {
			return client.UseStatusV3{State: "expired"}, nil
		}
		fx.deps.ClaimUse = func(context.Context, string) error { return nil }
		fx.deps.RecordMount = func(context.Context, string, string, string) error {
			recordCalls++
			return nil
		}

		bindings := []proxyBinding{{Provider: "openai", Label: "alpha", Tier: tierLow}}
		var errOut bytes.Buffer
		applyMountDecisions(context.Background(), fx.deps, bindings, map[string]string{"alpha": "item-1"}, project, &errOut)

		if bindings[0].Tier != tierNormal {
			t.Errorf("tier = %v, want tierNormal", bindings[0].Tier)
		}
		if recordCalls != 0 {
			t.Errorf("RecordMount called %d times, want 0", recordCalls)
		}
		wantLine := "lionkey：手機沒有核准，金鑰「alpha」這次改成一般等級（寫入會先詢問）。"
		if !strings.Contains(errOut.String(), wantLine) {
			t.Errorf("errOut = %q, want substring %q", errOut.String(), wantLine)
		}
	})

	t.Run("two bindings sharing one label request at most once", func(t *testing.T) {
		fx := newMountTestFixture(t)
		reqCalls := 0
		var capturedText string
		fx.deps.RequestUse = func(_ context.Context, text string) (client.ApprovalRequestResponseV3, error) {
			reqCalls++
			capturedText = text
			return client.ApprovalRequestResponseV3{
				ApprovalID: "appr-shared",
				URL:        "https://app.example.com/a/appr-shared",
			}, nil
		}
		fx.deps.UseStatus = func(context.Context, string) (client.UseStatusV3, error) {
			return client.UseStatusV3{
				State:             "approved",
				CredentialID:      fx.credID,
				AuthenticatorData: "auth",
				ClientDataJSON:    "client",
				Signature:         fakeSig(fx.cose, fx.deps.Trust.RPID, fx.deps.Trust.Origin, capturedText),
			}, nil
		}
		fx.deps.ClaimUse = func(context.Context, string) error { return nil }

		bindings := []proxyBinding{
			{Provider: "openai", Label: "shared", Tier: tierLow},
			{Provider: "anthropic", Label: "shared", Tier: tierLow},
		}
		var errOut bytes.Buffer
		applyMountDecisions(context.Background(), fx.deps, bindings, map[string]string{"shared": "item-1"}, project, &errOut)

		if reqCalls != 1 {
			t.Errorf("RequestUse called %d times, want 1", reqCalls)
		}
		if bindings[0].Tier != tierLow || bindings[1].Tier != tierLow {
			t.Errorf("tiers = (%v, %v), want (tierLow, tierLow)", bindings[0].Tier, bindings[1].Tier)
		}
	})

	t.Run("two bindings sharing one label denied asks once", func(t *testing.T) {
		fx := newMountTestFixture(t)
		reqCalls := 0
		fx.deps.RequestUse = func(context.Context, string) (client.ApprovalRequestResponseV3, error) {
			reqCalls++
			return client.ApprovalRequestResponseV3{ApprovalID: "appr-deny", URL: "https://app.example.com/a/appr-deny"}, nil
		}
		fx.deps.UseStatus = func(context.Context, string) (client.UseStatusV3, error) {
			return client.UseStatusV3{State: "expired"}, nil
		}
		fx.deps.ClaimUse = func(context.Context, string) error { return nil }
		fx.deps.RecordMount = func(context.Context, string, string, string) error { return nil }

		bindings := []proxyBinding{
			{Provider: "openai", Label: "shared", Tier: tierLow},
			{Provider: "anthropic", Label: "shared", Tier: tierLow},
		}
		var errOut bytes.Buffer
		applyMountDecisions(context.Background(), fx.deps, bindings, map[string]string{"shared": "item-1"}, project, &errOut)

		if reqCalls != 1 {
			t.Errorf("RequestUse called %d times, want 1 (the phone must not be asked twice for one key)", reqCalls)
		}
		if bindings[0].Tier != tierNormal || bindings[1].Tier != tierNormal {
			t.Errorf("tiers = (%v, %v), want (tierNormal, tierNormal)", bindings[0].Tier, bindings[1].Tier)
		}
	})

	t.Run("oversized project path refuses without calling RequestUse", func(t *testing.T) {
		fx := newMountTestFixture(t)
		reqCalls := 0
		fx.deps.RequestUse = func(context.Context, string) (client.ApprovalRequestResponseV3, error) {
			reqCalls++
			return client.ApprovalRequestResponseV3{}, nil
		}
		fx.deps.UseStatus = func(context.Context, string) (client.UseStatusV3, error) {
			return client.UseStatusV3{}, nil
		}
		fx.deps.ClaimUse = func(context.Context, string) error { return nil }

		hugeProject := "/" + strings.Repeat("p", mountMaxParamsBytes)
		bindings := []proxyBinding{{Provider: "openai", Label: "alpha", Tier: tierLow}}
		var errOut bytes.Buffer
		applyMountDecisions(context.Background(), fx.deps, bindings, map[string]string{"alpha": "item-1"}, hugeProject, &errOut)

		if reqCalls != 0 {
			t.Errorf("RequestUse called %d times, want 0", reqCalls)
		}
		if bindings[0].Tier != tierNormal {
			t.Errorf("tier = %v, want tierNormal", bindings[0].Tier)
		}
		wantLine := "lionkey：手機沒有核准，金鑰「alpha」這次改成一般等級（寫入會先詢問）。"
		if !strings.Contains(errOut.String(), wantLine) {
			t.Errorf("errOut = %q, want substring %q", errOut.String(), wantLine)
		}
	})
}

func TestRequestMountGrantCanonicalTextAndSummary(t *testing.T) {
	fx := newMountTestFixture(t)
	longBase := strings.Repeat("專", 75)
	project := "/workspace/" + longBase

	var capturedText string
	fx.deps.RequestUse = func(_ context.Context, text string) (client.ApprovalRequestResponseV3, error) {
		capturedText = text
		return client.ApprovalRequestResponseV3{
			ApprovalID: "appr-text",
			URL:        "https://app.example.com/a/appr-text",
		}, nil
	}
	fx.deps.UseStatus = func(context.Context, string) (client.UseStatusV3, error) {
		return client.UseStatusV3{
			State:             "approved",
			CredentialID:      fx.credID,
			AuthenticatorData: "auth",
			ClientDataJSON:    "client",
			Signature:         fakeSig(fx.cose, fx.deps.Trust.RPID, fx.deps.Trust.Origin, capturedText),
		}, nil
	}
	fx.deps.ClaimUse = func(context.Context, string) error { return nil }

	var out bytes.Buffer
	if err := requestMountGrant(context.Background(), fx.deps, "item-1", "mykey", project, &out); err != nil {
		t.Fatalf("requestMountGrant: %v", err)
	}

	header, fields, err := core.ParseCanonical(capturedText)
	if err != nil {
		t.Fatalf("ParseCanonical: %v", err)
	}
	if header != useCanonicalHeader {
		t.Errorf("header = %q, want %q", header, useCanonicalHeader)
	}
	if fields["mode"] != mountMode {
		t.Errorf("mode = %q, want %q", fields["mode"], mountMode)
	}
	if fields["cap"] != mountCapability {
		t.Errorf("cap = %q, want %q", fields["cap"], mountCapability)
	}
	if fields["tmpl"] != mountTemplateHash() {
		t.Errorf("tmpl = %q, want %q", fields["tmpl"], mountTemplateHash())
	}
	if fields["host"] != mountHost {
		t.Errorf("host = %q, want %q", fields["host"], mountHost)
	}
	if fields["items"] != "item-1=mykey" {
		t.Errorf("items = %q, want %q", fields["items"], "item-1=mykey")
	}
	if fields["trust"] != "0" {
		t.Errorf("trust = %q, want 0", fields["trust"])
	}

	// Ensure no external/AI-provided fields exist in canonical text.
	allowedKeys := map[string]bool{
		"vault": true, "rp": true, "machine": true, "mode": true,
		"cap": true, "tmpl": true, "host": true, "items": true,
		"params": true, "summary": true, "trust": true, "issued": true,
		"expires": true, "nonce": true,
	}
	if len(fields) != len(allowedKeys) {
		t.Errorf("field count = %d, want %d (%v)", len(fields), len(allowedKeys), fields)
	}
	for k := range fields {
		if !allowedKeys[k] {
			t.Errorf("unexpected canonical field %q", k)
		}
	}

	summaryBytes, err := base64.RawURLEncoding.DecodeString(fields["summary"])
	if err != nil {
		t.Fatalf("decode summary: %v", err)
	}
	if !utf8.Valid(summaryBytes) {
		t.Fatal("summary is not valid UTF-8")
	}
	if len(summaryBytes) > mountMaxSummaryBytes {
		t.Errorf("summary bytes = %d, want <= %d", len(summaryBytes), mountMaxSummaryBytes)
	}
	wantSummary := "AI 想在專案「" + strings.Repeat("專", 60) + "」使用金鑰「mykey」（小權限：核准後這個專案 90 天內自動放行讀寫）"
	if string(summaryBytes) != wantSummary {
		t.Errorf("summary = %q, want %q", string(summaryBytes), wantSummary)
	}

	paramsBytes, err := base64.RawURLEncoding.DecodeString(fields["params"])
	if err != nil {
		t.Fatalf("decode params: %v", err)
	}
	var paramsMap map[string]any
	if err := json.Unmarshal(paramsBytes, &paramsMap); err != nil {
		t.Fatalf("unmarshal params: %v", err)
	}
	if len(paramsMap) != 4 {
		t.Errorf("params keys = %#v, want exactly 4 keys (item, project, project_hash, until)", paramsMap)
	}
	if paramsMap["item"] != "item-1" || paramsMap["project"] != project || paramsMap["project_hash"] != mountSHA256Hex(project) {
		t.Errorf("unexpected params content: %#v", paramsMap)
	}
	wantUntil := float64(fxNowMS + mountMaxLifetimeMS)
	if paramsMap["until"] != wantUntil {
		t.Errorf("params.until = %v, want %v", paramsMap["until"], wantUntil)
	}
}

func TestUnmountItem(t *testing.T) {
	fx := newMountTestFixture(t)
	project := "/workspace/demo"

	// 1. Absent record prints message and does not call revoke.
	revokeCalls := 0
	var out bytes.Buffer
	err := unmountItem(context.Background(), fx.deps.StateDir, project, "item-1", "alpha", func(context.Context, string) error {
		revokeCalls++
		return nil
	}, &out)
	if err != nil {
		t.Fatalf("unmountItem(absent): %v", err)
	}
	if revokeCalls != 0 {
		t.Errorf("revoke called %d times for absent grant, want 0", revokeCalls)
	}
	if !strings.Contains(out.String(), "這個專案沒有「alpha」的授權。") {
		t.Errorf("out = %q, want absent message", out.String())
	}

	// 2. Revoke failure returns error and preserves local file.
	storedText := writeSignedMountForTest(t, fx, signedMountTestOpts{
		fileProject:  project,
		fileItemID:   "item-1",
		paramProject: project,
		paramItemID:  "item-1",
		issuedMS:     fxNowMS,
		untilMS:      fxNowMS + mountMaxLifetimeMS,
	})
	recordPath, err := mountRecordPath(fx.deps.StateDir, project, "item-1")
	if err != nil {
		t.Fatalf("mountRecordPath: %v", err)
	}

	out.Reset()
	err = unmountItem(context.Background(), fx.deps.StateDir, project, "item-1", "alpha", func(context.Context, string) error {
		return errors.New("revoke failed")
	}, &out)
	if err == nil {
		t.Fatal("expected error when revoke fails")
	}
	if _, statErr := os.Stat(recordPath); statErr != nil {
		t.Fatalf("grant file should be kept after revoke failure: %v", statErr)
	}

	// 3. Revoke success passes SHA-256 of text, deletes file, and prints confirmation.
	var gotHash string
	out.Reset()
	err = unmountItem(context.Background(), fx.deps.StateDir, project, "item-1", "alpha", func(_ context.Context, hash string) error {
		gotHash = hash
		return nil
	}, &out)
	if err != nil {
		t.Fatalf("unmountItem(success): %v", err)
	}
	if want := mountSHA256Hex(storedText); gotHash != want {
		t.Errorf("revoke hash = %q, want %q", gotHash, want)
	}
	if _, statErr := os.Stat(recordPath); !errors.Is(statErr, os.ErrNotExist) {
		t.Errorf("grant file still exists after revoke: %v", statErr)
	}
	if !strings.Contains(out.String(), "已撤銷「alpha」在這個專案的授權。") {
		t.Errorf("out = %q, want revoked message", out.String())
	}
}

// A grant signed with a future issue time must not last longer than 90 days from now.
func TestVerifyMountGrantFutureIssuedCannotStretch(t *testing.T) {
	fx := newMountTestFixture(t)
	fx.deps.MountStatus = func(context.Context, string) (bool, error) { return true, nil }
	project := "/workspace/demo"
	future := fxNowMS + 365*24*time.Hour.Milliseconds()
	writeSignedMountForTest(t, fx, signedMountTestOpts{
		fileProject:  project,
		fileItemID:   "item-1",
		paramProject: project,
		paramItemID:  "item-1",
		issuedMS:     future,
		untilMS:      future + 30*24*time.Hour.Milliseconds(),
	})
	if verifyMountGrant(context.Background(), fx.deps, "item-1", project) {
		t.Fatal("verifyMountGrant = true for a grant ending more than 90 days from now")
	}
}
