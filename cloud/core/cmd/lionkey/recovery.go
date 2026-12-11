package main

import (
	"bytes"
	"context"
	crand "crypto/rand"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	core "lionkey.com.tw/core"
	"lionkey.com.tw/core/client"
)

// recoveryRand is the entropy source for recovery codes and salts; tests replace it.
var recoveryRand io.Reader = crand.Reader

// recoverDeps carries the clock and retry pacing used while completing a recovery; tests replace them.
type recoverDeps struct {
	now          func() time.Time
	pollInterval time.Duration
	timeout      time.Duration
}

// defaultRecoverDeps returns the production clock and pacing for recover --finish.
func defaultRecoverDeps() recoverDeps { return recoverDeps{lk3Now, 15 * time.Second, 10 * time.Minute} }

// runRecoveryKit implements `lionkey recovery-kit`: create, show and confirm a recovery code.
func runRecoveryKit(args []string, in io.Reader, out io.Writer) error {
	args = moveKnownFlagsFirst(args, map[string]bool{"--api": true})
	fs := newFlagSet("recovery-kit")
	api := fs.String("api", "", "API base URL")
	if err := fs.Parse(args); err != nil {
		return usageError(err)
	}
	if fs.NArg() > 0 {
		return usageError(errors.New("recovery-kit takes no arguments"))
	}
	dir, err := stateDir()
	if err != nil {
		return err
	}
	device, _, err := loadV3Machine(dir)
	if err != nil {
		return err
	}
	p, err := defaultPrompter(in, out)
	if err != nil {
		return err
	}
	ctx := context.Background()
	c, err := newV3Client(device, *api)
	if err != nil {
		return err
	}
	now := lk3Now()
	ts, err := syncTrustV3(ctx, c, dir, now)
	if err != nil {
		return err
	}
	_, err = createRecoveryKit(ctx, dir, device, *api, ts, p, out, now)
	if errors.Is(err, errRecoveryLater) {
		tellUser(out, "沒有建立。加入第二台電腦前要先建立：之後再執行 lionkey recovery-kit。")
		return nil
	}
	return err
}

// createRecoveryKit derives recovery keys, shows the code once, confirms it and logs set-recovery.
func createRecoveryKit(ctx context.Context, dir string, device client.Device, api string, ts core.TrustState, p humanPrompter, out io.Writer, now time.Time) (core.TrustState, error) {
	// E2E-8 (R1): paper code or recovery card (the card holds the same code, sealed under the card password).
	kind, err := chooseRecoveryKind(ctx, p)
	if err != nil {
		return ts, err
	}
	code, err := core.NewRecoveryCode(recoveryRand)
	if err != nil {
		return ts, err
	}
	salt := make([]byte, 16)
	if _, err := io.ReadFull(recoveryRand, salt); err != nil {
		return ts, err
	}
	keys, err := core.DeriveRecoveryKeys(code, salt)
	if err != nil {
		return ts, err
	}
	defer keys.Zero()
	c, err := newV3Client(device, api)
	if err != nil {
		return ts, err
	}
	if kind == "card" {
		// set-recovery is logged only after the card was saved and test-unlocked, so a failed card loses nothing.
		ce := cardEnv{srv: newCardServer(c), vaultID: ts.VaultID, api: cardAPIFor(selectAPI(api, &device)), forbidden: []string{device.Name}}
		path, err := createCardFlow(ctx, ce, code, p, out)
		if err != nil {
			return ts, err
		}
		if err := testCardFlow(ctx, ce.srv, path, ce.api, p); err != nil {
			return ts, err
		}
	} else if err := showAndConfirmPaperCode(ctx, p, code); err != nil {
		return ts, err
	}
	return logRecoveryKit(ctx, dir, device, api, c, ts, salt, keys, out, now)
}

// showAndConfirmPaperCode shows the paper recovery code once and asks for its last 4 characters (3 tries).
func showAndConfirmPaperCode(ctx context.Context, p humanPrompter, code string) error {
	if err := p.Show(ctx, "lionkey 恢復碼", "這是你的 lionkey 恢復碼："+code+"。請用紙筆抄下來收好。手機和電腦都不見時，只有它能救回你的金鑰。不要拍照，不要貼給任何人或任何 AI。", "我抄好了"); err != nil {
		if errors.Is(err, errCancelled) {
			return usageError(errors.New("cancelled"))
		}
		return err
	}
	noDash := strings.ReplaceAll(code, "-", "")
	want := noDash[len(noDash)-4:]
	confirmed := false
	for i := 0; i < 3; i++ {
		b, err := p.Secret(ctx, "lionkey 恢復碼", "請輸入恢復碼最後 4 個字元（確認你已經抄好）")
		if err != nil {
			if errors.Is(err, errCancelled) {
				return usageError(errors.New("cancelled"))
			}
			return err
		}
		got := strings.ToUpper(strings.TrimSpace(string(b)))
		zeroBytes(b)
		if got == want {
			confirmed = true
			break
		}
	}
	if !confirmed {
		return &verificationError{err: errors.New("恢復碼沒有確認成功，沒有建立。請再執行一次 lionkey recovery-kit。")}
	}
	return nil
}

// logRecoveryKit appends the set-recovery entry and fills the recovery wraps.
func logRecoveryKit(ctx context.Context, dir string, device client.Device, api string, c *client.Client, ts core.TrustState, salt []byte, keys core.RecoveryKeys, out io.Writer, now time.Time) (core.TrustState, error) {
	values := map[string]string{
		"vault":             ts.VaultID,
		"salt":              core.EncodeBase64(salt),
		"recovery-pub":      core.EncodeBase64(keys.EncPub),
		"recovery-sign-pub": core.EncodeBase64(keys.SignPub),
		"issued":            strconv.FormatInt(now.UnixMilli(), 10),
	}
	_, effectivePub, effectiveSignPub := ts.EffectiveRecovery(now.UnixMilli())
	rotation := len(effectivePub) != 0
	if rotation {
		values["prev-recovery-sign-pub"] = core.EncodeBase64(effectiveSignPub)
		values["effective"] = strconv.FormatInt(now.UnixMilli()+core.RecoveryDelayMS, 10)
	}
	text, err := core.BuildCanonical("lionkey-recovery-v1", values)
	if err != nil {
		return ts, err
	}
	resp, err := c.RequestApproval(ctx, client.ApprovalRequestV3{Kind: "set-recovery", Text: text})
	if err != nil {
		return ts, err
	}
	if rotation {
		tellUser(out, "請用手機打開下面的連結（或掃 QR 碼），使用手機的 passkey 確認輪替恢復碼。")
	} else {
		tellUser(out, "請用手機打開下面的連結（或掃 QR 碼），使用手機的 passkey 確認設定恢復碼。")
	}
	printApprovalLink(out, resp.URL, os.Getenv("NO_COLOR") != "")
	deps := defaultRecoverDeps()
	start := time.Now()
	var row client.DutyApprovalV3
	for {
		duties, err := c.Duties(ctx)
		if err != nil {
			return ts, err
		}
		if err := saveDutiesTokens(dir, duties); err != nil {
			return ts, err
		}
		for _, candidate := range duties.Approvals {
			if candidate.ID == resp.ApprovalID && candidate.Kind == "set-recovery" {
				row = candidate
				break
			}
		}
		if row.ID != "" {
			break
		}
		if time.Since(start) >= deps.timeout {
			return ts, &verificationError{err: errors.New("等待手機 passkey 核准逾時，請重新建立恢復碼")}
		}
		select {
		case <-ctx.Done():
			return ts, ctx.Err()
		case <-time.After(deps.pollInterval):
		}
	}
	ts, err = syncTrustV3(ctx, c, dir, deps.now())
	if err != nil {
		return ts, err
	}
	a, err := checkRecoveryKitApproval(ts, row, text, deps.now().UnixMilli())
	if err != nil {
		_, _ = c.ReportApproval(ctx, row.ID, "rejected", "bad_approval")
		return ts, &verificationError{err: fmt.Errorf("recovery approval: %w", err)}
	}
	next, err := appendSignedEntry(ctx, c, dir, device, ts, "set-recovery", text, &a, "", deps.now())
	if err != nil {
		return ts, err
	}
	_, _ = c.ReportApproval(ctx, row.ID, "done", "")
	snap, err := loadMachineSnapshotV3(ctx, dir, device, api)
	if err == nil {
		_, err = fillRecoveryWraps(ctx, &snap, nil)
	}
	if err != nil {
		fmt.Fprintln(out, "（部分金鑰的恢復備份稍後會由背景程式補上）")
	}
	if rotation {
		tellUser(out, "輪替將於 72 小時後生效，期間舊恢復碼仍有效，可用 lionkey recovery cancel 取消。")
	} else {
		tellUser(out, "恢復碼已經建立。請把抄下來的恢復碼收在安全的地方；lionkey 不會再顯示它。")
	}
	return next, nil
}

// checkRecoveryKitApproval binds the phone assertion to the locally generated recovery keys.
func checkRecoveryKitApproval(ts core.TrustState, row client.DutyApprovalV3, text string, now int64) (core.Assertion, error) {
	if row.Kind != "set-recovery" || row.Text != text {
		return core.Assertion{}, errors.New("recovery approval mismatch")
	}
	a := core.Assertion{CredentialID: row.CredentialID, AuthenticatorData: row.AuthenticatorData, ClientDataJSON: row.ClientDataJSON, Signature: row.Signature}
	h, _, err := core.VerifyApproval(ts, lk3Verifier, text, a, now)
	if err != nil || h != "lionkey-recovery-v1" {
		return core.Assertion{}, errors.New("invalid recovery approval")
	}
	return a, nil
}

// askRecoveryCode prompts for the recovery code and returns keys only when they match the vault's recovery key.
func askRecoveryCode(ctx context.Context, p humanPrompter, salt, wantEncPub, wantSignPub []byte) (core.RecoveryKeys, error) {
	for i := 0; i < 3; i++ {
		b, err := p.Secret(ctx, "lionkey 恢復", "請輸入你的 lionkey 恢復碼（只在這個視窗輸入；不要貼到網頁或 AI 對話）")
		if err != nil {
			if errors.Is(err, errCancelled) {
				return core.RecoveryKeys{}, usageError(errors.New("cancelled"))
			}
			return core.RecoveryKeys{}, err
		}
		code := strings.TrimSpace(string(b))
		zeroBytes(b)
		keys, err := core.DeriveRecoveryKeys(code, salt)
		if err == nil && bytes.Equal(keys.EncPub, wantEncPub) && bytes.Equal(keys.SignPub, wantSignPub) {
			return keys, nil
		}
		keys.Zero()
	}
	return core.RecoveryKeys{}, &verificationError{err: errors.New("恢復碼不對")}
}

// runRecover implements `lionkey recover` (start on a fresh machine, --finish after the delay).
func runRecover(args []string, in io.Reader, out io.Writer) error {
	args = moveKnownFlagsFirst(args, map[string]bool{"--finish": false, "--passkeys": false, "--name": true, "--api": true})
	fs := newFlagSet("recover")
	finish := fs.Bool("finish", false, "finish a pending recovery")
	passkeys := fs.Bool("passkeys", false, "reset passkeys")
	nameFlag := fs.String("name", "", "device name")
	api := fs.String("api", "", "API base URL")
	if err := fs.Parse(args); err != nil {
		return usageError(err)
	}
	if fs.NArg() > 0 {
		return usageError(errors.New("recover takes no positional arguments"))
	}
	if *passkeys {
		fmt.Fprintln(out, "v1 不支援重設 passkey；請用 iCloud 或 Google 同步的 passkey。")
		return usageError(errors.New("--passkeys is not supported in v1"))
	}
	dir, err := stateDir()
	if err != nil {
		return err
	}
	p, err := defaultPrompter(in, out)
	if err != nil {
		return err
	}
	ctx := context.Background()
	if *finish {
		device, err := client.NewKeyStore(dir).Load()
		if err != nil {
			return err
		}
		return recoverFinish(ctx, dir, device, *api, p, out, defaultRecoverDeps())
	}
	exists, err := deviceFileExists(dir)
	if err != nil {
		return err
	}
	if exists {
		return &verificationError{err: errors.New("這台電腦已經設定過 lionkey；恢復要在剛安裝 lionkey 的電腦上執行")}
	}
	name := *nameFlag
	if name == "" {
		name = defaultMachineName()
	}
	if !validDeviceName(name) {
		return usageError(errors.New("invalid device name"))
	}
	return recoverStart(ctx, dir, selectAPI(*api, nil), name, p, out, lk3Now())
}

// recoverStart enrolls a fresh machine via recovery code and logs the recover-machine entry.
func recoverStart(ctx context.Context, dir, base, name string, p humanPrompter, out io.Writer, now time.Time) error {
	if err := client.CheckWritable(dir); err != nil {
		return err
	}
	keys, err := core.GenerateDeviceKeys(crand.Reader)
	if err != nil {
		return err
	}
	defer zeroDeviceKeys(&keys)
	enc, sign := core.EncodeBase64(keys.EncryptionPublic), core.EncodeBase64(keys.SigningPublic)
	sec := now.Unix()
	proof, err := client.SignEnrollment(keys.SigningPrivate, "machine", name, enc, sign, sec)
	if err != nil {
		return err
	}
	c0, err := client.NewClient(base, nil)
	if err != nil {
		return err
	}
	resp, err := c0.RecoverStart(ctx, client.RecoverStartRequestV3{Name: name, Alg: keys.Alg, EncPub: enc, SignPub: sign, Timestamp: sec, Proof: proof})
	if err != nil {
		return err
	}
	device, err := client.NewDevice(resp.DeviceID, "machine", name, base, keys)
	if err != nil {
		return err
	}
	c, err := client.NewClient(base, &device)
	if err != nil {
		return err
	}
	entries, err := fetchLogV3(ctx, c)
	if err != nil {
		return err
	}
	ts, err := core.ApplyLog(core.NewTrustState(), entries, lk3Verifier, now.UnixMilli())
	if err != nil {
		return &verificationError{err: err}
	}
	if !ts.Initialized {
		return &verificationError{err: errors.New("the vault log is empty")}
	}
	ts.RecoverySalt, ts.RecoveryPub, ts.RecoverySignPub = ts.EffectiveRecovery(now.UnixMilli())
	if len(ts.RecoveryPub) == 0 {
		return &verificationError{err: errors.New("這個 lionkey 沒有建立恢復碼，無法用恢復碼恢復")}
	}
	rk, err := obtainRecoveryKeys(ctx, p, out, newCardServer(c), cardAPIFor(base), ts)
	if err != nil {
		return err
	}
	defer rk.Zero()
	if err := saveDevice(dir, device); err != nil {
		return err
	}
	if err := client.NewFileStateStore(dir).Save(client.NewEnrollmentState("", false)); err != nil {
		return err
	}
	if err := (&client.TrustStore{Dir: dir}).Save(entries); err != nil {
		return err
	}
	ms := now.UnixMilli()
	var ids []string
	for id := range ts.Machines {
		if _, ok := ts.Active(id, ms); ok {
			ids = append(ids, id)
		}
	}
	sort.Strings(ids)
	var revoke []string
	for _, id := range ids {
		m := ts.Machines[id]
		label := "辨識字 " + machineWordsText(m.EncPub, m.SignPub)
		yes, err := p.YesNo(ctx, "lionkey 恢復", "要撤銷這台舊電腦嗎？（"+label+"）撤銷後它就不能再用你的金鑰。", "撤銷", "保留")
		if err != nil {
			if errors.Is(err, errCancelled) {
				return usageError(errors.New("cancelled"))
			}
			return err
		}
		if yes {
			revoke = append(revoke, id)
		}
	}
	rev := "-"
	if len(revoke) > 0 {
		rev = strings.Join(revoke, ",")
	}
	text, err := core.BuildCanonical("lionkey-recover-machine-v1", map[string]string{
		"vault":       ts.VaultID,
		"machine":     device.DeviceID,
		"name-sha256": nameSHA256(name),
		"enc-pub":     enc,
		"sign-pub":    sign,
		"revoke":      rev,
		"issued":      strconv.FormatInt(ms, 10),
		"effective":   strconv.FormatInt(ms+core.RecoveryDelayMS, 10),
	})
	if err != nil {
		return err
	}
	if _, err := appendEntryAs(ctx, c, dir, ts, core.LogEntry{Type: "recover-machine", Text: text}, "recovery", rk.SignPriv, now); err != nil {
		return err
	}
	tellUser(out, T_RECOVER_STARTED)
	fmt.Fprintf(out, "生效時間：%s\n", formatTimeMS(ms+core.RecoveryDelayMS))
	return nil
}

// recoverFinish waits for server activation, then re-wraps and restores every recovered item.
func recoverFinish(ctx context.Context, dir string, device client.Device, api string, p humanPrompter, out io.Writer, deps recoverDeps) error {
	now := deps.now()
	ms := now.UnixMilli()
	me := device.DeviceID
	c, err := newV3Client(device, api)
	if err != nil {
		return err
	}
	ts, err := syncTrustV3(ctx, c, dir, now)
	if err != nil {
		return err
	}
	var r *core.PendingRecovery
	for _, pr := range ts.Recoveries {
		if pr.Machine == me && (r == nil || pr.Seq > r.Seq) {
			r = pr
		}
	}
	if r == nil {
		return &verificationError{err: errors.New("這台電腦沒有進行中的恢復")}
	}
	if r.Cancelled {
		tellUser(out, "這次恢復已被取消。")
		return &verificationError{err: errors.New("recovery was cancelled")}
	}
	if ms < r.Effective {
		tellUser(out, "還沒到時間："+formatTimeMS(r.Effective)+" 之後再執行。")
		return usageError(errors.New("recovery is not effective yet"))
	}
	ts.RecoverySalt, ts.RecoveryPub, ts.RecoverySignPub = ts.EffectiveRecovery(ms)
	rk, err := obtainRecoveryKeys(ctx, p, out, newCardServer(c), cardAPIFor(selectAPI(api, &device)), ts)
	if err != nil {
		return err
	}
	defer rk.Zero()
	start := deps.now()
	told := false
	var resp client.RecoveryItemsResponseV3
	for {
		resp, err = c.RecoveryItems(ctx)
		if err == nil {
			break
		}
		var he *client.HTTPError
		if errors.As(err, &he) && he.StatusCode == 403 {
			if !told {
				fmt.Fprintln(out, "伺服器還在啟用這台電腦（生效後最多約 5 分鐘），稍候自動重試……")
				told = true
			}
			if deps.now().Sub(start) >= deps.timeout {
				return &verificationError{err: errors.New("伺服器還沒啟用這台電腦，請過幾分鐘再執行 lionkey recover --finish")}
			}
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(deps.pollInterval):
			}
			continue
		}
		return err
	}
	state, err := client.NewFileStateStore(dir).Load()
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			state = client.NewEnrollmentState("", false)
		} else {
			return err
		}
	}
	if state.AIAllowed == nil {
		state.AIAllowed = map[string]bool{}
	}
	if state.ItemAuthors == nil {
		state.ItemAuthors = map[string]string{}
	}
	keys, err := device.Keys()
	if err != nil {
		return err
	}
	defer zeroDeviceKeys(&keys)
	restored, missing := 0, 0
	for _, it := range resp.Items {
		id := it.ItemID
		if !validLabel(it.Label) {
			continue
		}
		pv, err := parseItemVersion(it.Version)
		if err != nil {
			continue
		}
		author := ts.Machines[it.ItemSignedBy]
		if author == nil {
			continue
		}
		sig, err := core.DecodeBase64(it.ItemSig)
		if err != nil {
			continue
		}
		if core.VerifyItem(author.SignPub, id, it.Version, it.Ciphertext, it.Label, sig) != nil {
			continue
		}
		if it.RecoveryWrap == "none" {
			missing++
			continue
		}
		dek, err := core.UnwrapFromRecovery(rk.EncPriv, it.RecoveryWrap, id, it.Version)
		if err != nil {
			missing++
			continue
		}
		_, authorActive := ts.Active(it.ItemSignedBy, ms)
		if authorActive {
			wrap, err := core.WrapToDevice(keys.EncryptionPublic, dek, "dek", me, id, it.Version)
			if err != nil {
				zeroBytes(dek)
				return err
			}
			gsig, err := core.SignGrant(keys.SigningPrivate, id, it.Version, me, wrap)
			if err != nil {
				zeroBytes(dek)
				return err
			}
			if err := c.PutGrantV3(ctx, client.GrantRequestV3{ItemID: id, Version: it.Version, DeviceID: me, WrappedDEK: wrap, Sig: core.EncodeBase64(gsig)}); err != nil {
				zeroBytes(dek)
				return err
			}
			state.ItemAuthors[id] = it.ItemSignedBy
			_ = state.AcceptItemVersion(id, it.Version)
		} else {
			pt, err := core.OpenItem(dek, it.Ciphertext, id, it.Version)
			if err != nil {
				zeroBytes(dek)
				missing++
				continue
			}
			v := pv + 1
			vt := strconv.FormatUint(v, 10)
			ndek, err := core.NewDEK()
			if err != nil {
				zeroBytes(pt)
				zeroBytes(dek)
				return err
			}
			nct, err := core.SealItem(ndek, pt, id, vt)
			zeroBytes(pt)
			if err != nil {
				zeroBytes(ndek)
				zeroBytes(dek)
				return err
			}
			rw, err := core.WrapToRecovery(ts.RecoveryPub, ndek, id, vt)
			if err != nil {
				zeroBytes(ndek)
				zeroBytes(dek)
				return err
			}
			isig, err := core.SignItem(keys.SigningPrivate, id, vt, nct, it.Label)
			if err != nil {
				zeroBytes(ndek)
				zeroBytes(dek)
				return err
			}
			if err := c.PutItemV3(ctx, client.PutItemRequestV3{ID: id, Version: vt, Label: it.Label, Title: it.Label, Ciphertext: nct, RecoveryWrap: rw, RecoverySignPub: core.EncodeBase64(ts.RecoverySignPub), Sig: core.EncodeBase64(isig)}); err != nil {
				zeroBytes(ndek)
				zeroBytes(dek)
				return err
			}
			wrap, err := core.WrapToDevice(keys.EncryptionPublic, ndek, "dek", me, id, vt)
			if err != nil {
				zeroBytes(ndek)
				zeroBytes(dek)
				return err
			}
			gsig, err := core.SignGrant(keys.SigningPrivate, id, vt, me, wrap)
			if err != nil {
				zeroBytes(ndek)
				zeroBytes(dek)
				return err
			}
			if err := c.PutGrantV3(ctx, client.GrantRequestV3{ItemID: id, Version: vt, DeviceID: me, WrappedDEK: wrap, Sig: core.EncodeBase64(gsig)}); err != nil {
				zeroBytes(ndek)
				zeroBytes(dek)
				return err
			}
			zeroBytes(ndek)
			state.ItemAuthors[id] = me
			_ = state.AcceptItemVersion(id, vt)
		}
		state.AIAllowed[id] = true
		zeroBytes(dek)
		restored++
	}
	if err := client.NewFileStateStore(dir).Save(state); err != nil {
		return err
	}
	tellUser(out, fmt.Sprintf("已恢復 %d 把金鑰。", restored))
	if missing > 0 {
		tellUser(out, fmt.Sprintf("有 %d 把金鑰沒有恢復備份，無法救回。", missing))
	}
	return nil
}
