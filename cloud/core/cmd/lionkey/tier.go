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

	core "lionkey.com.tw/core"
	"lionkey.com.tw/core/client"
)

const (
	tierTemplateSeed = "lionkey-tier-v1"
	tierCapability   = "tier.set"
	tierMode         = "tier"
	tierHost         = "localhost"
)

var proxyTierSetup func(ctx context.Context, api string, bindings []proxyBinding) (map[string]keyTier, error) = defaultProxyTierSetup

var tierNow = time.Now

type tierDeps struct {
	StateDir      string
	Trust         core.TrustState
	MachineID     string
	TierSeq       func(ctx context.Context, itemID string) (uint64, error)
	RequestUse    func(ctx context.Context, text string) (client.ApprovalRequestResponseV3, error)
	UseStatus     func(ctx context.Context, id string) (client.UseStatusV3, error)
	ClaimUse      func(ctx context.Context, id string) error
	RecordTierSeq func(ctx context.Context, itemID, approvalID, text string, seq uint64) error
	Notify        func(ctx context.Context, id, summary string) error
	Now           func() time.Time
	Sleep         func(ctx context.Context, d time.Duration) error
	Rand          io.Reader
}

type tierUseParams struct {
	Item string `json:"item"`
	Tier string `json:"tier"`
	Seq  uint64 `json:"seq"`
}

type tierAssertionRecord struct {
	CredentialID      string `json:"credential_id"`
	AuthenticatorData string `json:"authenticator_data"`
	ClientDataJSON    string `json:"client_data_json"`
	Signature         string `json:"signature"`
}

type tierSignedRecord struct {
	Text      string              `json:"text"`
	Assertion tierAssertionRecord `json:"assertion"`
}

func tierTemplateHash() string {
	sum := sha256.Sum256([]byte(tierTemplateSeed))
	return hex.EncodeToString(sum[:])
}

func parseKeyTier(s string) (keyTier, bool) {
	switch s {
	case "low":
		return tierLow, true
	case "normal":
		return tierNormal, true
	case "strict":
		return tierStrict, true
	default:
		return tierStrict, false
	}
}

func keyTierString(t keyTier) string {
	switch t {
	case tierLow:
		return "low"
	case tierNormal:
		return "normal"
	default:
		return "strict"
	}
}

func tierStrictness(t keyTier) int {
	switch t {
	case tierLow:
		return 0
	case tierNormal:
		return 1
	default:
		return 2
	}
}

func stricterTier(a, b keyTier) keyTier {
	if tierStrictness(a) >= tierStrictness(b) {
		return a
	}
	return b
}

func validTierItemID(itemID string) bool {
	if itemID == "" || itemID == "." || itemID == ".." {
		return false
	}
	if strings.ContainsAny(itemID, `/\`) {
		return false
	}
	return filepath.Base(itemID) == itemID
}

func tierSignedPath(baseDir, itemID string) (string, error) {
	if baseDir == "" || !validTierItemID(itemID) {
		return "", errors.New("invalid tier state path")
	}
	return filepath.Join(baseDir, "tiers", itemID+".json"), nil
}

func tierTightenPath(baseDir, itemID string) (string, error) {
	if baseDir == "" || !validTierItemID(itemID) {
		return "", errors.New("invalid tier tighten path")
	}
	return filepath.Join(baseDir, "tiers", itemID+".tighten"), nil
}

func writeTierFile(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".tier-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func effectiveTier(ctx context.Context, d tierDeps, itemID string) keyTier {
	if d.StateDir == "" || d.Trust.VaultID == "" || d.Trust.RPID == "" || d.MachineID == "" || !validTierItemID(itemID) {
		return tierStrict
	}

	signedPath, err := tierSignedPath(d.StateDir, itemID)
	if err != nil {
		return tierStrict
	}
	tightenPath, err := tierTightenPath(d.StateDir, itemID)
	if err != nil {
		return tierStrict
	}

	base := tierNormal
	signedRaw, err := os.ReadFile(signedPath)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return tierStrict
		}
	} else {
		verifiedBase, ok := verifySignedTierRecord(ctx, d, itemID, signedRaw)
		if !ok {
			return tierStrict
		}
		base = verifiedBase
	}

	tightenRaw, err := os.ReadFile(tightenPath)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return tierStrict
		}
		return base
	}

	tightenTier, ok := parseKeyTier(strings.TrimSpace(string(tightenRaw)))
	if !ok {
		return tierStrict
	}
	return stricterTier(base, tightenTier)
}

func verifySignedTierRecord(ctx context.Context, d tierDeps, itemID string, raw []byte) (keyTier, bool) {
	if d.TierSeq == nil {
		return tierStrict, false
	}

	var rec tierSignedRecord
	if err := json.Unmarshal(raw, &rec); err != nil {
		return tierStrict, false
	}

	header, rawFields, err := core.ParseCanonical(rec.Text)
	if err != nil || header != useCanonicalHeader {
		return tierStrict, false
	}

	issued, err := strconv.ParseInt(rawFields["issued"], 10, 64)
	if err != nil {
		return tierStrict, false
	}

	assertion := core.Assertion{
		CredentialID:      rec.Assertion.CredentialID,
		AuthenticatorData: rec.Assertion.AuthenticatorData,
		ClientDataJSON:    rec.Assertion.ClientDataJSON,
		Signature:         rec.Assertion.Signature,
	}
	values, err := verifyUseApproval(d.Trust, d.MachineID, rec.Text, assertion, issued+1)
	if err != nil {
		return tierStrict, false
	}
	if values["mode"] != tierMode || values["cap"] != tierCapability || values["tmpl"] != tierTemplateHash() {
		return tierStrict, false
	}

	paramsBytes, err := base64.RawURLEncoding.DecodeString(values["params"])
	if err != nil {
		return tierStrict, false
	}
	var params tierUseParams
	if err := json.Unmarshal(paramsBytes, &params); err != nil {
		return tierStrict, false
	}
	if params.Item != itemID {
		return tierStrict, false
	}

	tierVal, ok := parseKeyTier(params.Tier)
	if !ok {
		return tierStrict, false
	}

	cloudSeq, err := d.TierSeq(ctx, itemID)
	if err != nil {
		return tierStrict, false
	}
	// The signed record must be exactly the one the cloud recorded last (Codex review 11/24).
	if params.Seq != cloudSeq {
		return tierStrict, false
	}
	return tierVal, true
}

func defaultProxyTierSetup(ctx context.Context, api string, bindings []proxyBinding) (map[string]keyTier, error) {
	dir, device, err := findProxyDevice()
	if err != nil {
		return nil, err
	}
	snap, err := loadMachineSnapshotV3(ctx, dir, device, api)
	if err != nil {
		return nil, err
	}
	if snap.httpClient == nil || snap.device.DeviceID == "" || snap.trust.VaultID == "" {
		return nil, errors.New("machine snapshot incomplete")
	}
	sDir, err := stateDir()
	if err != nil {
		return nil, err
	}

	labelToItem := make(map[string]string, len(snap.labels))
	for itemID, label := range snap.labels {
		if label != "" {
			labelToItem[label] = itemID
		}
	}

	deps := tierDeps{
		StateDir:  sDir,
		Trust:     snap.trust,
		MachineID: snap.device.DeviceID,
		TierSeq:   snap.httpClient.TierSeq,
	}

	tiers := make(map[string]keyTier, len(bindings))
	for _, b := range bindings {
		itemID, ok := labelToItem[b.Label]
		if !ok || itemID == "" {
			return nil, fmt.Errorf("label %q not found in machine snapshot", b.Label)
		}
		tiers[b.Provider] = effectiveTier(ctx, deps, itemID)
	}
	return tiers, nil
}

func applyProxyTiers(ctx context.Context, api string, bindings []proxyBinding, errOut io.Writer) {
	if len(bindings) == 0 {
		return
	}
	tiers, err := proxyTierSetup(ctx, api, bindings)
	if err != nil {
		for i := range bindings {
			bindings[i].Tier = tierStrict
		}
		if errOut != nil {
			_, _ = fmt.Fprintln(errOut, "lionkey：無法確認金鑰等級，這次一律每次詢問。")
		}
		return
	}
	for i := range bindings {
		if tier, ok := tiers[bindings[i].Provider]; ok {
			bindings[i].Tier = tier
		} else {
			bindings[i].Tier = tierStrict
		}
	}
}

func parseTierArgs(args []string) (api, label string, target keyTier, err error) {
	var pos []string
	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch {
		case arg == "--api":
			if i+1 >= len(args) || args[i+1] == "" {
				return "", "", tierStrict, usageError(errors.New("用法錯誤：--api 需要指定網址"))
			}
			api = args[i+1]
			i++
		case strings.HasPrefix(arg, "--api="):
			api = strings.TrimPrefix(arg, "--api=")
			if api == "" {
				return "", "", tierStrict, usageError(errors.New("用法錯誤：--api 需要指定網址"))
			}
		case strings.HasPrefix(arg, "-"):
			return "", "", tierStrict, usageError(fmt.Errorf("用法錯誤：不支援的選項 %q", arg))
		default:
			pos = append(pos, arg)
		}
	}
	if len(pos) != 2 || pos[0] == "" {
		return "", "", tierStrict, usageError(errors.New("用法錯誤：lionkey tier <LABEL> <low|normal|strict>"))
	}
	parsed, ok := parseKeyTier(pos[1])
	if !ok {
		return "", "", tierStrict, usageError(fmt.Errorf("用法錯誤：等級必須是 low、normal 或 strict（收到 %q）", pos[1]))
	}
	return api, pos[0], parsed, nil
}

func runTier(args []string, out io.Writer) error {
	api, label, target, err := parseTierArgs(args)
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

	deps := tierDeps{
		StateDir:      sDir,
		Trust:         snap.trust,
		MachineID:     snap.device.DeviceID,
		TierSeq:       snap.httpClient.TierSeq,
		RequestUse:    snap.httpClient.RequestUse,
		UseStatus:     snap.httpClient.UseStatus,
		ClaimUse:      snap.httpClient.ClaimUse,
		RecordTierSeq: snap.httpClient.RecordTierSeq,
		Notify:        notifyApprovalViaAgent,
		Now:           tierNow,
		Sleep:         sleepWithContext,
		Rand:          rand.Reader,
	}
	return setItemTier(ctx, deps, itemID, label, target, out)
}

func tierLoosenSummary(label string, target keyTier) (string, error) {
	switch target {
	case tierLow:
		return fmt.Sprintf("把金鑰「%s」放寬為 小權限（自動放行讀寫）", label), nil
	case tierNormal:
		return fmt.Sprintf("把金鑰「%s」放寬為 一般", label), nil
	default:
		return "", fmt.Errorf("cannot loosen to %s", keyTierString(target))
	}
}

func setItemTier(ctx context.Context, d tierDeps, itemID, label string, target keyTier, out io.Writer) error {
	if out == nil {
		out = io.Discard
	}
	if !validTierItemID(itemID) {
		return fmt.Errorf("invalid item id %q", itemID)
	}

	current := effectiveTier(ctx, d, itemID)
	targetStr := keyTierString(target)

	tightenPath, err := tierTightenPath(d.StateDir, itemID)
	if err != nil {
		return err
	}
	if tierStrictness(target) >= tierStrictness(current) {
		if err := writeTierFile(tightenPath, []byte(targetStr)); err != nil {
			return err
		}
		_, _ = fmt.Fprintf(out, "已把「%s」收緊為 %s（不需手機）\n", label, targetStr)
		return nil
	}

	if d.TierSeq == nil || d.RequestUse == nil || d.UseStatus == nil || d.ClaimUse == nil || d.RecordTierSeq == nil {
		return errors.New("tier approval missing client callbacks")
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

	cloudSeq, err := d.TierSeq(ctx, itemID)
	if err != nil {
		return err
	}
	seq := cloudSeq + 1

	paramsJSON, err := json.Marshal(tierUseParams{
		Item: itemID,
		Tier: targetStr,
		Seq:  seq,
	})
	if err != nil {
		return err
	}
	summaryText, err := tierLoosenSummary(label, target)
	if err != nil {
		return err
	}

	issuedMS := nowFn().UnixMilli()
	expiresMS := issuedMS + proxyUseLifetimeMS

	var nonce [16]byte
	if _, err := io.ReadFull(randReader, nonce[:]); err != nil {
		return fmt.Errorf("read nonce: %w", err)
	}

	fields := map[string]string{
		"vault":   d.Trust.VaultID,
		"rp":      d.Trust.RPID,
		"machine": d.MachineID,
		"mode":    tierMode,
		"cap":     tierCapability,
		"tmpl":    tierTemplateHash(),
		"host":    tierHost,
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
		return fmt.Errorf("build tier use canonical: %w", err)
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

	_, _ = fmt.Fprintf(out, "請用手機打開這個連結核准放寬金鑰「%s」：\n  %s\n", label, reqResp.URL)

	for {
		if nowFn().UnixMilli() >= expiresMS {
			return errors.New("phone tier approval timed out")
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
			if err := d.RecordTierSeq(ctx, itemID, approvalID, text, seq); err != nil {
				return err
			}

			signedPath, err := tierSignedPath(d.StateDir, itemID)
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
			if err := writeTierFile(signedPath, recordBytes); err != nil {
				return err
			}
			if err := os.Remove(tightenPath); err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
			_, _ = fmt.Fprintln(out, "已放寬")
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
