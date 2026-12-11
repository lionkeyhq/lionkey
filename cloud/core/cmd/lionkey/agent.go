package main

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"sort"
	"strconv"
	"syscall"
	"time"

	core "lionkey.com.tw/core"
	"lionkey.com.tw/core/client"
)

// runAgent runs the background agent loop that executes owner-approved actions.
func runAgent(args []string, in io.Reader, out, errOut io.Writer) error {
	defer stopArmAdvertisement("")
	fs := newFlagSet("agent")
	once := fs.Bool("once", false, "")
	interval := fs.Duration("interval", 20*time.Second, "")
	api := fs.String("api", "", "")
	if err := fs.Parse(args); err != nil {
		return usageError(err)
	}
	if fs.NArg() > 0 || *interval < time.Second {
		return usageError(errors.New("agent accepts only --once, --interval (>= 1s) and --api"))
	}
	dir, err := stateDir()
	if err != nil {
		return err
	}
	device, _, err := loadV3Machine(dir)
	if err != nil {
		return err
	}
	p, perr := defaultPrompter(in, errOut)
	if perr != nil {
		p = nil
	}
	if p != nil {
		p = &serialPrompter{p: p}
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	// E2E-8 D6: IPC socket + dashboard; pair-start (menu bar, dashboard, add-computer) wakes the loop.
	kick := make(chan struct{}, 1)
	if !*once {
		stopServices := startAgentServices(ctx, dir, device, *api, p, kick, errOut)
		defer stopServices()
	}
	for {
		err := agentPass(ctx, dir, device, *api, out, lk3Now(), p)
		var fork *client.ForkError
		if errors.As(err, &fork) {
			fmt.Fprintf(errOut, "ALARM: %v\n", err)
			if p != nil {
				_ = p.Show(ctx, "lionkey 警告", "這台電腦的 lionkey 信任記錄和伺服器不一致，lionkey 已經停止。請先不要使用 lionkey，並聯絡 lionkey 支援。", "知道了")
			}
			return err
		}
		if *once {
			return err
		}
		if err != nil && ctx.Err() == nil {
			fmt.Fprintf(errOut, "agent: %v\n", err)
		}
		select {
		case <-ctx.Done():
			return nil
		case <-kick:
		case <-time.After(*interval):
		}
	}
}

// agentPass performs one full pass of duties for this machine; the last step serves a ceremony
// this machine armed when no foreground add-computer holds the ceremony lock.
func agentPass(ctx context.Context, dir string, device client.Device, api string, out io.Writer, now time.Time, p humanPrompter) error {
	if err := pruneLocalApprovals(dir, now); err != nil {
		return err
	}
	snap, err := loadMachineSnapshotV3(ctx, dir, device, api)
	if err != nil {
		return err
	}
	c := snap.httpClient
	state := &snap.state
	ts := snap.trust
	me := device.DeviceID
	duties, err := c.Duties(ctx)
	if err != nil {
		return err
	}
	if err := saveDutiesTokens(dir, duties); err != nil {
		return err
	}
	pruneNonces(state, now)
	var firstErr error
	report := func(row client.DutyApprovalV3, result, reason string) {
		if err := client.NewFileStateStore(dir).Save(*state); err != nil {
			if firstErr == nil {
				firstErr = err
			}
		}
		if _, err := c.ReportApproval(ctx, row.ID, result, reason); err != nil && firstErr == nil {
			firstErr = err
		}
		if reason != "" {
			fmt.Fprintf(out, "%s %s %s: %s\n", row.Kind, row.ID, result, reason)
		} else {
			fmt.Fprintf(out, "%s %s %s\n", row.Kind, row.ID, result)
		}
	}
	for _, row := range duties.Approvals {
		// Recovery setup is completed only by the process holding the new recovery keys.
		if row.Kind == "set-recovery" {
			continue
		}
		var f map[string]string
		var err error
		if row.Kind == "cancel-recover" || row.Kind == "freeze-recover" {
			// A passkey approval alone is not enough: act only if this
			// computer's human confirmed the cancel locally.
			seq, ok := state.CancelConfirmed[row.ID]
			if !ok {
				continue
			}
			var a core.Assertion
			f, a, err = checkRecoveryApproval(ts, state, row, seq, now.UnixMilli(), row.Kind)
			if err == nil {
				next, err2 := appendSignedEntry(ctx, c, dir, device, ts, row.Kind, row.Text, &a, "", now)
				err = err2
				if err2 == nil {
					ts = next
					snap.trust = next
				}
			}
		} else {
			f, err = verifyApproval(ts, me, row, state, now)
			if err == nil && !localRequesterMatches(dir, me, row, f, now) {
				err = reject("local_request_mismatch")
				if p != nil {
					_ = p.Show(ctx, "lionkey 警告", "核准內容與這台電腦發出的請求不符或找不到紀錄，已拒絕執行。請不要在手機核准不明請求。", "知道了")
				}
			}
			if err == nil {
				switch row.Kind {
				case "grant":
					err = executeGrant(ctx, &snap, f, row.ID, now)
				case "revoke-machine", "revoke-grant":
					a := core.Assertion{CredentialID: row.CredentialID, AuthenticatorData: row.AuthenticatorData, ClientDataJSON: row.ClientDataJSON, Signature: row.Signature}
					var next core.TrustState
					next, err = appendSignedEntry(ctx, c, dir, device, ts, row.Kind, row.Text, &a, "", now)
					if err == nil {
						ts = next
						snap.trust = next
					}
				}
			}
		}
		if err != nil {
			var le *core.LogError
			if errors.As(err, &le) {
				err = reject("log_rejected_" + le.Reason)
			}
		}
		issued, _ := strconv.ParseInt(f["issued"], 10, 64)
		var rej *actionRejected
		if errors.As(err, &rej) {
			if row.Kind == "cancel-recover" || row.Kind == "freeze-recover" {
				delete(state.CancelConfirmed, row.ID)
			}
			if f != nil {
				rememberNonce(state, f["nonce"], issued)
			}
			report(row, "rejected", rej.reason)
		} else if err != nil {
			fmt.Fprintf(out, "%s %s pending: %v\n", row.Kind, row.ID, err)
			if firstErr == nil {
				firstErr = err
			}
		} else {
			if row.Kind == "cancel-recover" || row.Kind == "freeze-recover" {
				delete(state.CancelConfirmed, row.ID)
			}
			rememberNonce(state, f["nonce"], issued)
			report(row, "done", "")
		}
	}
	n, err := fillRecoveryWraps(ctx, &snap, duties.RecoveryWrapsNeeded)
	if err != nil {
		firstErr = err
	}
	if n > 0 {
		fmt.Fprintf(out, "recovery wraps filled: %d\n", n)
	}
	names := map[uint64]string{}
	for _, pr := range duties.PendingRecoveries {
		names[pr.Seq] = pr.DeviceName
	}
	snap.trust = ts
	if err := notifyPendingRecoveries(ctx, &snap, names, p, now); err != nil {
		firstErr = err
	}
	if err := client.NewFileStateStore(dir).Save(*state); err != nil {
		firstErr = err
	}
	// Ceremony duties last: the state is saved above and reloaded by serveCeremonyDuties.
	if err := serveCeremonyDuties(ctx, &snap, p, out, now); err != nil && firstErr == nil {
		firstErr = err
	}
	return firstErr
}

// verifyApproval fully validates a duty approval row against local trust state.
func verifyApproval(ts core.TrustState, me string, row client.DutyApprovalV3, state *client.State, now time.Time) (map[string]string, error) {
	n := now.UnixMilli()
	a := core.Assertion{CredentialID: row.CredentialID, AuthenticatorData: row.AuthenticatorData, ClientDataJSON: row.ClientDataJSON, Signature: row.Signature}
	h, f, err := core.VerifyApproval(ts, lk3Verifier, row.Text, a, n)
	if err != nil {
		if errors.Is(err, core.ErrUntrustedPasskey) {
			return nil, reject("untrusted_passkey")
		}
		return nil, reject("bad_approval")
	}
	switch row.Kind {
	case "grant", "revoke-machine", "revoke-grant":
	default:
		return nil, reject("kind")
	}
	if ((row.Kind == "grant" || row.Kind == "revoke-machine") && h != core.ApprovalHeaderV2) || (row.Kind == "revoke-grant" && h != core.ApprovalHeader) {
		return nil, reject("kind")
	}
	if f["kind"] != row.Kind {
		return nil, reject("kind")
	}
	issued, err := strconv.ParseInt(f["issued"], 10, 64)
	if err != nil {
		return nil, reject("bad_approval")
	}
	if issued < n-24*3600*1000 || issued > n+5*60*1000 {
		return nil, reject("stale")
	}
	nonce := f["nonce"]
	if _, ok := state.SeenNonces[nonce]; ok {
		return nil, reject("replay")
	}
	if _, ok := ts.Nonces[nonce]; ok {
		return nil, reject("replay")
	}
	target := f["target"]
	m := ts.Machines[target]
	if m == nil {
		return nil, reject("unknown_target")
	}
	if row.Kind == "grant" || row.Kind == "revoke-machine" {
		if _, ok := ts.Active(target, n); !ok {
			return nil, reject("target_not_active")
		}
	}
	if machineFP(m.SignPub) != f["target-fp"] {
		return nil, reject("fingerprint")
	}
	if row.Kind == "grant" || row.Kind == "revoke-machine" {
		words, err := core.MachineWords(m.EncPub, m.SignPub)
		if err != nil || core.JoinWords(words) != f["target-words"] {
			return nil, reject("words")
		}
	}
	switch row.Kind {
	case "grant":
		if f["lasts"] != "until-revoked" {
			return nil, reject("lasts")
		}
		items, err := core.ParseItems(f["items"])
		if err != nil {
			return nil, reject("items")
		}
		for _, item := range items {
			if rev, ok := ts.GrantRevocations[item[0]+"|"+target]; ok && rev >= issued {
				return nil, reject("revoked_grant")
			}
		}
		if target != me && len(ts.RecoveryPub) == 0 {
			return nil, reject("recovery_kit_required")
		}
	case "revoke-grant":
		if _, err := core.ParseItems(f["items"]); err != nil {
			return nil, reject("items")
		}
	}
	return f, nil
}

// executeGrant wraps and uploads the DEKs for a granted target machine.
func executeGrant(ctx context.Context, snap *machineSnapshotV3, f map[string]string, approvalID string, now time.Time) error {
	me := snap.device.DeviceID
	target := f["target"]
	items, err := core.ParseItems(f["items"])
	if err != nil {
		return reject("items")
	}
	tm, ok := snap.trust.Active(target, now.UnixMilli())
	if !ok {
		return reject("target_not_active")
	}
	for _, item := range items {
		it, held := snap.items[item[0]]
		if !held {
			return reject("not_holder")
		}
		if label, _ := itemLabelChainV3(snap.trust, snap.state, it); label != item[1] {
			return reject("label")
		}
	}
	if target != me {
		statuses, err := snap.httpClient.DeviceStatuses(ctx)
		if err != nil {
			return err
		}
		if deviceStatusMap(statuses)[target] != "active" {
			return errors.New("target is not confirmed active")
		}
	}
	if target == me {
		if snap.state.AIAllowed == nil {
			snap.state.AIAllowed = map[string]bool{}
		}
		if snap.state.SelfGrantApprovals == nil {
			snap.state.SelfGrantApprovals = map[string]string{}
		}
		for _, item := range items {
			snap.state.AIAllowed[item[0]] = true
			snap.state.SelfGrantApprovals[item[0]] = approvalID
		}
		return nil
	}
	keys, err := snap.device.Keys()
	if err != nil {
		return err
	}
	defer zeroDeviceKeys(&keys)
	for _, item := range items {
		id := item[0]
		it := snap.items[id]
		dek, err := core.UnwrapForDevice(keys.EncryptionPrivate, it.WrappedDEK, "dek", me, id, it.Version)
		if err != nil {
			return reject("unwrap")
		}
		wrap, err := core.WrapToDevice(tm.EncPub, dek, "dek", target, id, it.Version)
		if err != nil {
			zeroBytes(dek)
			return err
		}
		zeroBytes(dek)
		sig, err := core.SignGrant(keys.SigningPrivate, id, it.Version, target, wrap)
		if err != nil {
			return err
		}
		approval := approvalID
		if err := snap.httpClient.PutGrantV3(ctx, client.GrantRequestV3{ItemID: id, Version: it.Version, DeviceID: target, WrappedDEK: wrap, Sig: core.EncodeBase64(sig), ApprovalID: &approval}); err != nil {
			return err
		}
	}
	return nil
}

// fillRecoveryWraps uploads missing recovery wraps for items this machine holds.
func fillRecoveryWraps(ctx context.Context, snap *machineSnapshotV3, needs []client.RecoveryWrapNeedV3) (int, error) {
	_, pub, signPub := snap.trust.EffectiveRecovery(lk3Now().UnixMilli())
	if len(pub) != 32 {
		return 0, nil
	}
	me := snap.device.DeviceID
	ids := map[string]bool{}
	for id, it := range snap.items {
		if it.RecoveryWrap == "none" {
			ids[id] = true
		}
	}
	for _, need := range needs {
		if it, ok := snap.items[need.ItemID]; ok && it.Version == need.Version {
			ids[need.ItemID] = true
		}
	}
	sorted := make([]string, 0, len(ids))
	for id := range ids {
		sorted = append(sorted, id)
	}
	sort.Strings(sorted)
	keys, err := snap.device.Keys()
	if err != nil {
		return 0, err
	}
	defer zeroDeviceKeys(&keys)
	var firstErr error
	count := 0
	for _, id := range sorted {
		it := snap.items[id]
		dek, err := core.UnwrapForDevice(keys.EncryptionPrivate, it.WrappedDEK, "dek", me, id, it.Version)
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		wrap, err := core.WrapToRecovery(pub, dek, id, it.Version)
		zeroBytes(dek)
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		err = snap.httpClient.PutRecoveryWrap(ctx, id, it.Version, wrap, core.EncodeBase64(signPub))
		if errors.Is(err, client.ErrRecoveryWrapAlreadySet) {
			continue
		}
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		count++
		it.RecoveryWrap = wrap
		snap.items[id] = it
	}
	return count, firstErr
}

// notifyPendingRecoveries offers active members a daily chance to freeze a pending recovery.
func notifyPendingRecoveries(ctx context.Context, snap *machineSnapshotV3, names map[uint64]string, p humanPrompter, now time.Time) error {
	if _, active := snap.trust.Active(snap.device.DeviceID, now.UnixMilli()); !active {
		snap.state.PendingRecovery = ""
		return nil
	}
	var pending []*core.PendingRecovery
	for _, r := range snap.trust.Recoveries {
		if r != nil && !r.Cancelled && r.Machine != snap.device.DeviceID && now.UnixMilli() < r.Effective {
			pending = append(pending, r)
		}
	}
	sort.Slice(pending, func(i, j int) bool { return pending[i].Seq < pending[j].Seq })
	// The menu bar shows this line on every refresh until the recovery is cancelled or settled.
	snap.state.PendingRecovery = ""
	if len(pending) > 0 {
		snap.state.PendingRecovery = fmt.Sprintf("%s，%s 生效", pendingRecoveryName(snap, names, pending[0]), formatTimeMS(pending[0].Effective))
	}
	if p == nil || !p.HasGUI() {
		return nil
	}
	for _, r := range pending {
		if last, ok := snap.state.RecoveryReminderTimes[r.Seq]; ok && now.UnixMilli()-last < int64(24*time.Hour/time.Millisecond) {
			continue
		}
		name := pendingRecoveryName(snap, names, r)
		if snap.state.RecoveryReminderTimes == nil {
			snap.state.RecoveryReminderTimes = make(map[uint64]int64)
		}
		snap.state.RecoveryReminderTimes[r.Seq] = now.UnixMilli()
		if err := client.NewFileStateStore(snap.dir).Save(snap.state); err != nil {
			return err
		}
		text := fmt.Sprintf("有人用恢復卡申請加入電腦「%s」，%s 生效。如果不是你，請按「凍結 7 天」。", name, formatTimeMS(r.Effective))
		freeze, err := p.YesNo(ctx, "lionkey", text, "凍結 7 天", "是我")
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			continue
		}
		if !freeze {
			continue
		}
		if r.FreezeCount >= 2 {
			resp, err := snap.httpClient.RequestFreezeRecover(ctx, r.Seq)
			if err != nil {
				return err
			}
			if snap.state.CancelConfirmed == nil {
				snap.state.CancelConfirmed = map[string]uint64{}
			}
			snap.state.CancelConfirmed[resp.ApprovalID] = r.Seq
			if err := client.NewFileStateStore(snap.dir).Save(snap.state); err != nil {
				return err
			}
			// A native dialog cannot render a terminal QR code; show the link only.
			if err := p.Show(ctx, "lionkey", "請用手機打開這個連結，用 Face ID 核准再凍結 7 天：\n\n"+resp.URL, "知道了"); err != nil {
				return err
			}
			continue
		}
		nonce := make([]byte, 16)
		if _, err := rand.Read(nonce); err != nil {
			return err
		}
		canonical, err := core.BuildCanonical("lionkey-freeze-recover-v1", map[string]string{
			"vault": snap.trust.VaultID, "rp": snap.trust.RPID,
			"recover-seq": strconv.FormatUint(r.Seq, 10), "machine": r.Machine,
			"issued": strconv.FormatInt(now.UnixMilli(), 10), "nonce": core.EncodeBase64(nonce),
		})
		if err != nil {
			return err
		}
		next, err := appendSignedEntry(ctx, snap.httpClient, snap.dir, snap.device, snap.trust, "freeze-recover", canonical, nil, "", now)
		if err != nil {
			return err
		}
		snap.trust = next
	}
	return nil
}

// Replay protection for executed approvals (moved from approver.go).
const (
	approverNonceKeep = 7 * 24 * time.Hour
	approverMaxNonces = 5000
)

// actionRejected is a refusal with a short, fixed reason token (never key material).
type actionRejected struct{ reason string }

func (e *actionRejected) Error() string { return "rejected: " + e.reason }

func reject(reason string) error { return &actionRejected{reason: reason} }

// pruneNonces drops remembered approval nonces older than the keep window.
func pruneNonces(state *client.State, now time.Time) {
	cutoff := now.Add(-approverNonceKeep).UnixMilli()
	for nonce, issued := range state.SeenNonces {
		if issued < cutoff {
			delete(state.SeenNonces, nonce)
		}
	}
}

// rememberNonce records an executed approval nonce (bounded).
func rememberNonce(state *client.State, nonce string, issued int64) {
	if state.SeenNonces == nil {
		state.SeenNonces = make(map[string]int64)
	}
	if len(state.SeenNonces) >= approverMaxNonces {
		return
	}
	state.SeenNonces[nonce] = issued
}

// pendingRecoveryName names the machine a pending recovery would add.
func pendingRecoveryName(snap *machineSnapshotV3, names map[uint64]string, r *core.PendingRecovery) string {
	if name := names[r.Seq]; name != "" {
		return name
	}
	if m := snap.trust.Machines[r.Machine]; m != nil {
		return "辨識字 " + machineWordsText(m.EncPub, m.SignPub)
	}
	return r.Machine
}
