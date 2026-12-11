package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	core "lionkey.com.tw/core"
	"lionkey.com.tw/core/client"
)

const (
	mountTemplateSeed        = "lionkey-mount-v1"
	mountCapability          = "mount.project"
	mountMode                = "mount"
	mountHost                = "localhost"
	mountMaxLifetimeMS       = int64(90 * 24 * time.Hour / time.Millisecond)
	mountMaxParamsBytes      = 4096
	mountMaxSummaryBytes     = 600
	mountMaxProjectBaseRunes = 60
)

var proxyMountSetup = defaultProxyMountSetup

type mountDeps struct {
	StateDir    string
	Trust       core.TrustState
	MachineID   string
	MountStatus func(ctx context.Context, textSHA256Hex string) (bool, error)
	RecordMount func(ctx context.Context, itemID, approvalID, text string) error
	RequestUse  func(ctx context.Context, text string) (client.ApprovalRequestResponseV3, error)
	UseStatus   func(ctx context.Context, id string) (client.UseStatusV3, error)
	ClaimUse    func(ctx context.Context, id string) error
	Notify      func(ctx context.Context, id, summary string) error
	Now         func() time.Time
	Sleep       func(ctx context.Context, d time.Duration) error
	Rand        io.Reader
}

type mountUseParams struct {
	Item        string `json:"item"`
	Project     string `json:"project"`
	ProjectHash string `json:"project_hash"`
	Until       int64  `json:"until"`
}

func mountSHA256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func mountTemplateHash() string {
	return mountSHA256Hex(mountTemplateSeed)
}

func mountRecordPath(baseDir, project, itemID string) (string, error) {
	if baseDir == "" || project == "" || !validTierItemID(itemID) {
		return "", errors.New("invalid mount state path")
	}
	return filepath.Join(baseDir, "mounts", mountSHA256Hex(project), itemID+".json"), nil
}

func truncateRunes(s string, maxRunes int) string {
	if maxRunes <= 0 {
		return ""
	}
	if utf8.RuneCountInString(s) <= maxRunes {
		return s
	}
	var b strings.Builder
	count := 0
	for _, r := range s {
		if count >= maxRunes {
			break
		}
		b.WriteRune(r)
		count++
	}
	return b.String()
}

func truncateUTF8Bytes(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	if maxBytes <= 0 {
		return ""
	}
	n := 0
	for i := range s {
		if i > maxBytes {
			break
		}
		n = i
	}
	return s[:n]
}

func mountSummary(project, label string) string {
	base := truncateRunes(filepath.Base(project), mountMaxProjectBaseRunes)
	const (
		prefix = "AI 想在專案「"
		middle = "」使用金鑰「"
		suffix = "」（小權限：核准後這個專案 90 天內自動放行讀寫）"
	)
	summary := prefix + base + middle + label + suffix
	if len(summary) <= mountMaxSummaryBytes {
		return summary
	}
	budget := mountMaxSummaryBytes - len(prefix) - len(base) - len(middle) - len(suffix)
	if budget < 0 {
		baseBudget := mountMaxSummaryBytes - len(prefix) - len(middle) - len(suffix)
		base = truncateUTF8Bytes(base, baseBudget)
		label = ""
	} else {
		label = truncateUTF8Bytes(label, budget)
	}
	return prefix + base + middle + label + suffix
}

func aiProjectRoot(startDir string) (string, error) {
	if startDir == "" {
		return "", errors.New("empty start directory")
	}
	abs, err := filepath.Abs(startDir)
	if err != nil {
		return "", err
	}
	resolved, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return "", err
	}
	canon := filepath.Clean(resolved)

	cur := canon
	for {
		gitPath := filepath.Join(cur, ".git")
		if _, err := os.Stat(gitPath); err == nil {
			return filepath.Clean(cur), nil
		} else if !errors.Is(err, os.ErrNotExist) {
			return "", err
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return canon, nil
		}
		cur = parent
	}
}

func aiProjectRootFromCwd() (string, error) {
	cwd, err := os.Getwd()
	if err != nil {
		return "", err
	}
	return aiProjectRoot(cwd)
}

func verifyMountGrant(ctx context.Context, d mountDeps, itemID, project string) bool {
	if d.StateDir == "" || d.Trust.VaultID == "" || d.Trust.RPID == "" || d.MachineID == "" || project == "" || !validTierItemID(itemID) || d.MountStatus == nil {
		return false
	}

	recordPath, err := mountRecordPath(d.StateDir, project, itemID)
	if err != nil {
		return false
	}
	raw, err := os.ReadFile(recordPath)
	if err != nil {
		return false
	}

	var rec tierSignedRecord
	if err := json.Unmarshal(raw, &rec); err != nil {
		return false
	}

	header, rawFields, err := core.ParseCanonical(rec.Text)
	if err != nil || header != useCanonicalHeader {
		return false
	}

	issued, err := strconv.ParseInt(rawFields["issued"], 10, 64)
	if err != nil {
		return false
	}

	assertion := core.Assertion{
		CredentialID:      rec.Assertion.CredentialID,
		AuthenticatorData: rec.Assertion.AuthenticatorData,
		ClientDataJSON:    rec.Assertion.ClientDataJSON,
		Signature:         rec.Assertion.Signature,
	}
	values, err := verifyUseApproval(d.Trust, d.MachineID, rec.Text, assertion, issued+1)
	if err != nil {
		return false
	}
	// items must name exactly this one item (Codex review 11/24).
	if values["mode"] != mountMode || values["cap"] != mountCapability || values["tmpl"] != mountTemplateHash() ||
		!strings.HasPrefix(values["items"], itemID+"=") || strings.Contains(values["items"], ",") {
		return false
	}

	paramsBytes, err := base64.RawURLEncoding.DecodeString(values["params"])
	if err != nil || len(paramsBytes) > mountMaxParamsBytes {
		return false
	}
	var params mountUseParams
	if err := json.Unmarshal(paramsBytes, &params); err != nil {
		return false
	}
	if params.Item != itemID || params.Project != project || params.ProjectHash != mountSHA256Hex(project) {
		return false
	}

	nowFn := d.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	nowMS := nowFn().UnixMilli()
	// until is also bounded from now, so a text issued in the future cannot stretch the 90 days (Codex review 11/24).
	if params.Until <= nowMS || params.Until < issued || params.Until-issued > mountMaxLifetimeMS || params.Until-nowMS > mountMaxLifetimeMS {
		return false
	}

	active, err := d.MountStatus(ctx, mountSHA256Hex(rec.Text))
	if err != nil || !active {
		return false
	}
	return true
}

func requestMountGrant(ctx context.Context, d mountDeps, itemID, label, project string, out io.Writer) error {
	if out == nil {
		out = io.Discard
	}
	if !validTierItemID(itemID) {
		return fmt.Errorf("invalid item id %q", itemID)
	}
	if project == "" {
		return errors.New("empty project path")
	}
	if d.StateDir == "" || d.Trust.VaultID == "" || d.Trust.RPID == "" || d.MachineID == "" {
		return errors.New("mount approval missing trust state")
	}
	if d.RequestUse == nil || d.UseStatus == nil || d.ClaimUse == nil || d.RecordMount == nil {
		return errors.New("mount approval missing client callbacks")
	}

	nowFn := d.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	sleepFn := d.Sleep
	if sleepFn == nil {
		sleepFn = sleepWithContext
	}
	randReader := d.Rand
	if randReader == nil {
		randReader = rand.Reader
	}
	notify := d.Notify
	if notify == nil {
		notify = notifyApprovalViaAgent
	}

	issuedMS := nowFn().UnixMilli()
	expiresMS := issuedMS + proxyUseLifetimeMS
	untilMS := issuedMS + mountMaxLifetimeMS

	paramsJSON, err := json.Marshal(mountUseParams{
		Item:        itemID,
		Project:     project,
		ProjectHash: mountSHA256Hex(project),
		Until:       untilMS,
	})
	if err != nil {
		return err
	}
	if len(paramsJSON) > mountMaxParamsBytes {
		return errors.New("mount params exceed maximum size")
	}

	summaryText := mountSummary(project, label)

	var nonce [16]byte
	if _, err := io.ReadFull(randReader, nonce[:]); err != nil {
		return fmt.Errorf("read nonce: %w", err)
	}

	fields := map[string]string{
		"vault":   d.Trust.VaultID,
		"rp":      d.Trust.RPID,
		"machine": d.MachineID,
		"mode":    mountMode,
		"cap":     mountCapability,
		"tmpl":    mountTemplateHash(),
		"host":    mountHost,
		"items":   itemID + "=" + label,
		"params":  base64.RawURLEncoding.EncodeToString(paramsJSON),
		"summary": base64.RawURLEncoding.EncodeToString([]byte(summaryText)),
		"trust":   "0",
		"issued":  strconv.FormatInt(issuedMS, 10),
		"expires": strconv.FormatInt(expiresMS, 10),
		"nonce":   core.EncodeBase64(nonce[:]),
	}
	text, err := core.BuildCanonical(useCanonicalHeader, fields)
	if err != nil {
		return fmt.Errorf("build mount use canonical: %w", err)
	}

	reqResp, err := d.RequestUse(ctx, text)
	if err != nil {
		return err
	}
	if reqResp.ApprovalID == "" {
		return errors.New("request use returned empty approval id")
	}

	approvalID := reqResp.ApprovalID
	go func() {
		nctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
		defer cancel()
		_ = notify(nctx, approvalID, summaryText)
	}()

	_, _ = fmt.Fprintf(out, "請用手機打開這個連結，核准 AI 在這個專案使用金鑰「%s」：\n  %s\n", label, reqResp.URL)

	for {
		if nowFn().UnixMilli() >= expiresMS {
			return errors.New("phone mount approval timed out")
		}
		status, err := d.UseStatus(ctx, approvalID)
		if err != nil {
			return err
		}

		switch status.State {
		case "approved":
			assertion := core.Assertion{
				CredentialID:      status.CredentialID,
				AuthenticatorData: status.AuthenticatorData,
				ClientDataJSON:    status.ClientDataJSON,
				Signature:         status.Signature,
			}
			if _, err := verifyUseApproval(d.Trust, d.MachineID, text, assertion, nowFn().UnixMilli()); err != nil {
				return err
			}
			if err := d.ClaimUse(ctx, approvalID); err != nil {
				return err
			}
			if err := d.RecordMount(ctx, itemID, approvalID, text); err != nil {
				return err
			}

			recordPath, err := mountRecordPath(d.StateDir, project, itemID)
			if err != nil {
				return err
			}
			recordBytes, err := json.Marshal(tierSignedRecord{
				Text: text,
				Assertion: tierAssertionRecord{
					CredentialID:      assertion.CredentialID,
					AuthenticatorData: assertion.AuthenticatorData,
					ClientDataJSON:    assertion.ClientDataJSON,
					Signature:         assertion.Signature,
				},
			})
			if err != nil {
				return err
			}
			if err := writeTierFile(recordPath, recordBytes); err != nil {
				return err
			}
			_, _ = fmt.Fprintln(out, "已核准，這個專案 90 天內不會再問。")
			return nil
		case "pending":
			if err := sleepFn(ctx, proxyUsePollInterval); err != nil {
				return err
			}
		case "expired", "claimed":
			return fmt.Errorf("use approval %s", status.State)
		default:
			return fmt.Errorf("unexpected use approval state %q", status.State)
		}
	}
}

func hasLowBinding(bindings []proxyBinding) bool {
	for _, b := range bindings {
		if b.Tier == tierLow {
			return true
		}
	}
	return false
}

func downgradeAllLowBindings(bindings []proxyBinding, errOut io.Writer) {
	changed := false
	for i := range bindings {
		if bindings[i].Tier == tierLow {
			bindings[i].Tier = tierNormal
			changed = true
		}
	}
	if changed && errOut != nil {
		_, _ = fmt.Fprintln(errOut, "lionkey：無法確認專案授權，小權限金鑰這次改成一般等級。")
	}
}

func applyMountDecisions(ctx context.Context, d mountDeps, bindings []proxyBinding, labelToItem map[string]string, project string, errOut io.Writer) {
	if !hasLowBinding(bindings) {
		return
	}
	if project == "" {
		downgradeAllLowBindings(bindings, errOut)
		return
	}

	decided := make(map[string]keyTier)
	for i := range bindings {
		if bindings[i].Tier != tierLow {
			continue
		}
		label := bindings[i].Label
		if tier, ok := decided[label]; ok {
			bindings[i].Tier = tier
			continue
		}

		itemID := labelToItem[label]
		if itemID == "" || !validTierItemID(itemID) {
			decided[label] = tierNormal
			bindings[i].Tier = tierNormal
			if errOut != nil {
				_, _ = fmt.Fprintln(errOut, "lionkey：無法確認專案授權，小權限金鑰這次改成一般等級。")
			}
			continue
		}

		if verifyMountGrant(ctx, d, itemID, project) {
			decided[label] = tierLow
			continue
		}

		if err := requestMountGrant(ctx, d, itemID, label, project, errOut); err != nil {
			decided[label] = tierNormal
			bindings[i].Tier = tierNormal
			if errOut != nil {
				_, _ = fmt.Fprintf(errOut, "lionkey：手機沒有核准，金鑰「%s」這次改成一般等級（寫入會先詢問）。\n", label)
			}
			continue
		}
		decided[label] = tierLow
	}
}

func defaultProxyMountSetup(ctx context.Context, api string, bindings []proxyBinding, project string, errOut io.Writer) {
	if !hasLowBinding(bindings) {
		return
	}
	if project == "" {
		downgradeAllLowBindings(bindings, errOut)
		return
	}

	dir, device, err := findProxyDevice()
	if err != nil {
		downgradeAllLowBindings(bindings, errOut)
		return
	}
	snap, err := loadMachineSnapshotV3(ctx, dir, device, api)
	if err != nil {
		downgradeAllLowBindings(bindings, errOut)
		return
	}
	if snap.httpClient == nil || snap.device.DeviceID == "" || snap.trust.VaultID == "" {
		downgradeAllLowBindings(bindings, errOut)
		return
	}
	sDir, err := stateDir()
	if err != nil {
		downgradeAllLowBindings(bindings, errOut)
		return
	}

	labelToItem := make(map[string]string, len(snap.labels))
	for itemID, label := range snap.labels {
		if label != "" {
			labelToItem[label] = itemID
		}
	}

	deps := mountDeps{
		StateDir:    sDir,
		Trust:       snap.trust,
		MachineID:   snap.device.DeviceID,
		MountStatus: snap.httpClient.MountStatus,
		RecordMount: snap.httpClient.RecordMount,
		RequestUse:  snap.httpClient.RequestUse,
		UseStatus:   snap.httpClient.UseStatus,
		ClaimUse:    snap.httpClient.ClaimUse,
		Notify:      notifyApprovalViaAgent,
		Now:         tierNow,
		Sleep:       sleepWithContext,
		Rand:        rand.Reader,
	}

	applyMountDecisions(ctx, deps, bindings, labelToItem, project, errOut)
}

func parseUnmountArgs(args []string) (api, label string, err error) {
	var pos []string
	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch {
		case arg == "--api":
			if i+1 >= len(args) || args[i+1] == "" {
				return "", "", usageError(errors.New("用法錯誤：--api 需要指定網址"))
			}
			api = args[i+1]
			i++
		case strings.HasPrefix(arg, "--api="):
			api = strings.TrimPrefix(arg, "--api=")
			if api == "" {
				return "", "", usageError(errors.New("用法錯誤：--api 需要指定網址"))
			}
		case strings.HasPrefix(arg, "-"):
			return "", "", usageError(fmt.Errorf("用法錯誤：不支援的選項 %q", arg))
		default:
			pos = append(pos, arg)
		}
	}
	if len(pos) != 1 || pos[0] == "" {
		return "", "", usageError(errors.New("用法錯誤：lionkey unmount <LABEL> [--api URL]"))
	}
	return api, pos[0], nil
}

func unmountItem(ctx context.Context, baseDir, project, itemID, label string, revoke func(ctx context.Context, textSHA256 string) error, out io.Writer) error {
	if out == nil {
		out = io.Discard
	}
	if revoke == nil {
		return errors.New("missing revoke callback")
	}

	recordPath, err := mountRecordPath(baseDir, project, itemID)
	if err != nil {
		return err
	}

	raw, err := os.ReadFile(recordPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			_, _ = fmt.Fprintf(out, "這個專案沒有「%s」的授權。\n", label)
			return nil
		}
		return err
	}

	var rec tierSignedRecord
	if err := json.Unmarshal(raw, &rec); err != nil {
		return err
	}
	if rec.Text == "" {
		return errors.New("mount record missing canonical text")
	}

	if err := revoke(ctx, mountSHA256Hex(rec.Text)); err != nil {
		return err
	}
	if err := os.Remove(recordPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	_, _ = fmt.Fprintf(out, "已撤銷「%s」在這個專案的授權。\n", label)
	return nil
}

func runUnmount(args []string, out io.Writer) error {
	api, label, err := parseUnmountArgs(args)
	if err != nil {
		return err
	}

	ctx := context.Background()
	dir, device, err := findProxyDevice()
	if err != nil {
		return err
	}
	snap, err := loadMachineSnapshotV3(ctx, dir, device, api)
	if err != nil {
		return err
	}
	if snap.httpClient == nil || snap.device.DeviceID == "" || snap.trust.VaultID == "" {
		return errors.New("machine snapshot incomplete")
	}
	sDir, err := stateDir()
	if err != nil {
		return err
	}

	var itemID string
	for id, lbl := range snap.labels {
		if lbl == label {
			itemID = id
			break
		}
	}
	if itemID == "" {
		return fmt.Errorf("找不到名為 %q 的金鑰", label)
	}

	project, err := aiProjectRootFromCwd()
	if err != nil {
		return err
	}

	return unmountItem(ctx, sDir, project, itemID, label, snap.httpClient.RevokeMount, out)
}
