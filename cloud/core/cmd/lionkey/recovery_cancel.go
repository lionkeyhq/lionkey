package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"time"

	core "lionkey.com.tw/core"
	"lionkey.com.tw/core/client"
)

// runRecovery handles `lionkey recovery cancel [--api URL]`.
func runRecovery(args []string, in io.Reader, out io.Writer) error {
	if len(args) == 0 || args[0] != "cancel" {
		return usageError(errors.New("usage: lionkey recovery cancel"))
	}
	for _, a := range args[1:] {
		if a == "--yes" || a == "-y" || len(a) >= 6 && a[:6] == "--yes=" {
			return usageError(errors.New("lionkey recovery cancel 一定要你本人在視窗裡確認，沒有 --yes"))
		}
	}
	fs := newFlagSet("recovery cancel")
	api := fs.String("api", "", "API base URL")
	if err := fs.Parse(args[1:]); err != nil {
		return usageError(err)
	}
	if fs.NArg() > 0 {
		return usageError(errors.New("usage: lionkey recovery cancel [--api URL]"))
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
	return recoveryCancel(context.Background(), dir, device, selectAPI(*api, &device), p, out, defaultRecoverDeps())
}

// recoveryCancel cancels a pending recovery after human and owner-passkey confirmation.
func recoveryCancel(ctx context.Context, dir string, device client.Device, api string, p humanPrompter, out io.Writer, deps recoverDeps) error {
	return recoveryCancelSeq(ctx, dir, device, api, p, out, deps, 0)
}

// recoveryCancelSeq selects the requested pending recovery; zero keeps the CLI default.
func recoveryCancelSeq(ctx context.Context, dir string, device client.Device, api string, p humanPrompter, out io.Writer, deps recoverDeps, seq uint64) error {
	now := deps.now()
	ms := now.UnixMilli()
	c, err := newV3Client(device, api)
	if err != nil {
		return err
	}
	ts, err := syncTrustV3(ctx, c, dir, now)
	if err != nil {
		return err
	}
	r, ok := ts.PendingRecovery(ms)
	if !ok {
		if rot, exists := ts.PendingRecoveryRotation(ms); exists {
			r = &core.PendingRecovery{Seq: rot.Seq, Machine: rot.Signer, Effective: rot.Effective}
			ok = true
		}
	}
	if seq != 0 {
		r = ts.Recoveries[seq]
		if r == nil && ts.Rotation != nil && ts.Rotation.Seq == seq {
			r = &core.PendingRecovery{Seq: seq, Machine: ts.Rotation.Signer, Effective: ts.Rotation.Effective}
		}
		ok = r != nil && !r.Cancelled && ms < r.Effective
	}
	if !ok {
		tellUser(out, "目前沒有等待中的恢復。")
		return &verificationError{err: errors.New("no pending recovery")}
	}
	if r.Machine == device.DeviceID {
		return &verificationError{err: errors.New("這台電腦就是正在恢復的電腦，不能取消自己的恢復")}
	}
	name := r.Machine
	if m := ts.Machines[r.Machine]; m != nil {
		name = "辨識字 " + machineWordsText(m.EncPub, m.SignPub)
	}
	yes, err := p.YesNo(ctx, "lionkey 警告", "要取消「"+name+"」的恢復嗎？只有不是你本人操作時才取消。", "取消恢復", "保留")
	if err != nil {
		if errors.Is(err, errCancelled) {
			fmt.Fprintln(out, "沒有取消，恢復會照常生效。")
			return nil
		}
		return err
	}
	if !yes {
		fmt.Fprintln(out, "沒有取消，恢復會照常生效。")
		return nil
	}
	resp, err := c.RequestCancelRecover(ctx, r.Seq)
	if err != nil {
		return err
	}
	// Record the human's confirmation on this computer so the background agent
	// can finish the cancel only after the owner passkey approval arrives too.
	store := client.NewFileStateStore(dir)
	state, err := store.Load()
	if err != nil {
		return err
	}
	if state.CancelConfirmed == nil {
		state.CancelConfirmed = map[string]uint64{}
	}
	state.CancelConfirmed[resp.ApprovalID] = r.Seq
	if err := store.Save(state); err != nil {
		return err
	}
	tellUser(out, "請用手機打開下面的連結（或掃 QR 碼），用 Face ID 確認取消這次恢復。")
	printApprovalLink(out, resp.URL, os.Getenv("NO_COLOR") != "")
	start := deps.now()
	var row client.DutyApprovalV3
	for {
		duties, err := c.Duties(ctx)
		if err != nil {
			return err
		}
		if err := saveDutiesTokens(dir, duties); err != nil {
			return err
		}
		found := false
		for _, cand := range duties.Approvals {
			if cand.ID == resp.ApprovalID && cand.Kind == "cancel-recover" {
				row = cand
				found = true
				break
			}
		}
		if found {
			break
		}
		ts2, err := syncTrustV3(ctx, c, dir, deps.now())
		if err != nil {
			return err
		}
		if pr := ts2.Recoveries[r.Seq]; pr != nil && pr.Cancelled {
			tellUser(out, "已經取消這次恢復。")
			return nil
		}
		if deps.now().Sub(start) >= deps.timeout {
			tellUser(out, "已記下你在這台電腦的確認。等你在手機上用 Face ID 同意後，背景程式會完成取消。")
			return &verificationError{err: errors.New("waiting for the Face ID approval timed out")}
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(deps.pollInterval):
		}
	}
	ts2, err := syncTrustV3(ctx, c, dir, deps.now())
	if err != nil {
		return err
	}
	if pr := ts2.Recoveries[r.Seq]; pr != nil && pr.Cancelled {
		tellUser(out, "已經取消這次恢復。")
		return nil
	}
	state, err = store.Load()
	if err != nil {
		return err
	}
	f, a, err := checkCancelApproval(ts2, &state, row, r.Seq, deps.now().UnixMilli())
	if err != nil {
		var rej *actionRejected
		if errors.As(err, &rej) {
			_, _ = c.ReportApproval(ctx, row.ID, "rejected", rej.reason)
			if state.CancelConfirmed != nil {
				delete(state.CancelConfirmed, row.ID)
			}
			if serr := store.Save(state); serr != nil {
				return serr
			}
		}
		return &verificationError{err: fmt.Errorf("cancel approval: %w", err)}
	}
	if _, err := appendSignedEntry(ctx, c, dir, device, ts2, "cancel-recover", row.Text, &a, "", deps.now()); err != nil {
		return err
	}
	issued, _ := strconv.ParseInt(f["issued"], 10, 64)
	rememberNonce(&state, f["nonce"], issued)
	delete(state.CancelConfirmed, row.ID)
	if err := store.Save(state); err != nil {
		return err
	}
	_, _ = c.ReportApproval(ctx, row.ID, "done", "")
	tellUser(out, "已經取消這次恢復。")
	return nil
}

// checkCancelApproval validates an approved cancel-recover duty row for recovery seq against this machine's
// own trust log and state. It returns the text fields and the assertion; every refusal is a reject(reason).
func checkCancelApproval(ts core.TrustState, state *client.State, row client.DutyApprovalV3, seq uint64, now int64) (map[string]string, core.Assertion, error) {
	return checkRecoveryApproval(ts, state, row, seq, now, "cancel-recover")
}

func checkRecoveryApproval(ts core.TrustState, state *client.State, row client.DutyApprovalV3, seq uint64, now int64, kind string) (map[string]string, core.Assertion, error) {
	if (kind != "cancel-recover" && kind != "freeze-recover") || row.Kind != kind {
		return nil, core.Assertion{}, reject("kind")
	}
	r := ts.Recoveries[seq]
	if r == nil && kind == "cancel-recover" && ts.Rotation != nil && ts.Rotation.Seq == seq {
		r = &core.PendingRecovery{Seq: seq, Machine: ts.Rotation.Signer, Effective: ts.Rotation.Effective}
	}
	if r == nil || r.Cancelled || now >= r.Effective {
		return nil, core.Assertion{}, reject("not_pending")
	}
	a := core.Assertion{CredentialID: row.CredentialID, AuthenticatorData: row.AuthenticatorData, ClientDataJSON: row.ClientDataJSON, Signature: row.Signature}
	h, f, err := core.VerifyApproval(ts, lk3Verifier, row.Text, a, now)
	if err != nil {
		if errors.Is(err, core.ErrUntrustedPasskey) {
			return nil, core.Assertion{}, reject("untrusted_passkey")
		}
		return nil, core.Assertion{}, reject("bad_approval")
	}
	if h != "lionkey-"+kind+"-v1" {
		return nil, core.Assertion{}, reject("kind")
	}
	if f["recover-seq"] != strconv.FormatUint(seq, 10) || f["machine"] != r.Machine {
		return nil, core.Assertion{}, reject("mismatch")
	}
	issued, err := strconv.ParseInt(f["issued"], 10, 64)
	if err != nil {
		return nil, core.Assertion{}, reject("bad_approval")
	}
	if issued < now-24*3600*1000 || issued > now+5*60*1000 || issued >= r.Effective {
		return nil, core.Assertion{}, reject("stale")
	}
	if _, ok := state.SeenNonces[f["nonce"]]; ok {
		return nil, core.Assertion{}, reject("replay")
	}
	if _, ok := ts.Nonces[f["nonce"]]; ok {
		return nil, core.Assertion{}, reject("replay")
	}
	return f, a, nil
}
