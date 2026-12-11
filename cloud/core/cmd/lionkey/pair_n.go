package main

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"time"

	core "lionkey.com.tw/core"
	"lionkey.com.tw/core/client"
	"lionkey.com.tw/core/lanpair"
)

// lanServeN serves the LAN pairing responder; tests replace it.
var lanServeN = serveLANPairing

const (
	T_E8_N_CEREMONY_ID = "請輸入舊電腦螢幕上顯示的 8 碼配對碼（例如 ABCD-EFGH）："
	T_E8_N_CODE_LAN    = "新電腦的代碼：%s\n\n請用手機在核准網頁上輸入這 6 個數字，再用 Face ID 同意。不要把代碼告訴任何 AI，也不要貼到其他地方。"
	T_E8_N_CODE_RELAY  = "新電腦的代碼：%s\n\n請先把這 6 個數字打進舊電腦跳出的視窗，再在手機核准網頁上輸入同一組數字。不要把代碼告訴任何 AI。"
	T_E8_N_STDOUT_GUI  = "新電腦已經跳出一個有 6 位數代碼的視窗，請照視窗上的說明做。"
	T_E8_N_STDOUT_TTY  = "新電腦的代碼：%s。請你自己把它打進舊電腦跳出的視窗，再在手機上輸入同一組數字。不要告訴任何 AI。"
	T_E8_N_PICK        = "請輸入舊電腦螢幕上顯示的 6 位數代碼。只看舊電腦的螢幕，不要用網頁或 AI 告訴你的數字。"
	T_E8_N_PICK_TTY    = "請輸入舊電腦螢幕上顯示的 6 位數代碼。網頁上或 AI 告訴你的數字都不要輸入。"
	T_E8_N_PICK_FAIL   = "這台電腦沒有加入。為了安全，請在這台電腦執行 lionkey reset，再從頭來一次。"
	T_E8_N_DONE        = "這台電腦已加入 lionkey（辨識字 %s）。"
	T_E8_N_ABORTED     = "加入已經取消（可能逾時，或有另一台電腦同時加入）。請在舊電腦重新按「新增電腦」，然後在這台電腦執行 lionkey reset 再重新設定。"
	T_E8_MISMATCH_N    = "加入已經取消：代碼對不上或逾時。請先不要使用這台電腦上的 lionkey：執行 lionkey reset，再從頭來一次。"
)

// lanResult carries the LAN responder outcome back to the wait loop.
type lanResult struct {
	res lanpair.ResponderResult
	err error
}

// continueJoin drives the new-computer side of enrollment from the commit to completion.
func continueJoin(ctx context.Context, dir string, device client.Device, out io.Writer, deps setupDeps, p humanPrompter) error {
	release, ok, err := acquireNamedLock(dir, "join.lock")
	if err != nil {
		return err
	}
	if !ok {
		return errors.New("另一個 lionkey 正在進行配對確認")
	}
	defer release()
	store := client.NewFileStateStore(dir)
	state, err := store.Load()
	if err != nil {
		return err
	}
	j := state.Join
	if j == nil || j.CeremonyID == "" {
		return errors.New("no pending enrollment; run lionkey setup first")
	}
	if j.ConfirmFails >= 3 {
		return abortConfirm(dir, store, &state, out)
	}
	keys, err := device.Keys()
	if err != nil {
		return err
	}
	defer zeroDeviceKeys(&keys)
	encPub, err1 := core.DecodeBase64(device.EncryptionPublic)
	signPub, err2 := core.DecodeBase64(device.SigningPublic)
	if err1 != nil || err2 != nil {
		return &verificationError{err: errors.New("this computer's keys are invalid")}
	}
	bundle, err := core.PKBundle(encPub, signPub)
	if err != nil {
		return &verificationError{err: err}
	}
	rN, err := core.DecodeBase64(j.RN)
	if err != nil {
		return err
	}
	defer zeroBytes(rN)
	commit, err := core.EnrollCommit(bundle, rN)
	if err != nil {
		return err
	}
	c, err := newV3Client(device, selectAPI("", &device))
	if err != nil {
		return err
	}
	if j.NonceM == "" {
		if err := awaitNonceM(ctx, c, store, state, j, device, hex.EncodeToString(commit), out, deps); err != nil {
			return err
		}
	} else if j.Transport == "relay" {
		if st, serr := c.CeremonyState(ctx, j.CeremonyID); serr == nil && st.State == "nonce" {
			if err := c.PostReveal(ctx, j.CeremonyID, j.RN); err != nil {
				return err
			}
		}
	}
	if j.NonceM == "" {
		return errors.New("timed out waiting for the other computer; run lionkey setup again to continue")
	}
	nonceM, err := core.DecodeBase64(j.NonceM)
	if err != nil {
		return err
	}
	vpub, err := core.DecodeBase64(j.VerifierSignPub)
	if err != nil {
		return err
	}
	tb, err := core.TransportByte(j.Transport)
	if err != nil {
		return &verificationError{err: errors.New("ceremony data is malformed")}
	}
	sas6, confirm6, err := core.EnrollSASv2(tb, bundle, rN, nonceM, vpub, j.VaultID, j.CeremonyID)
	if err != nil {
		return err
	}
	if sas6 == confirm6 {
		return &verificationError{err: errors.New("confirmation codes collide; restart enrollment")}
	}
	if st0, serr := c.CeremonyState(ctx, j.CeremonyID); serr != nil || st0.State != "done" {
		spaced := sas6[:3] + " " + sas6[3:]
		codeMsg := T_E8_N_CODE_RELAY
		if j.Transport == "lan" {
			codeMsg = T_E8_N_CODE_LAN
		}
		if p != nil && p.HasGUI() {
			tellUser(out, T_E8_N_STDOUT_GUI)
			go func() { _ = p.Show(ctx, "lionkey 新電腦", fmt.Sprintf(codeMsg, spaced), "好") }()
		} else {
			tellUser(out, fmt.Sprintf(T_E8_N_STDOUT_TTY, spaced))
		}
	}
	st, err := pollCeremony(ctx, c, j.CeremonyID, deps, func(s client.CeremonyStateV3) bool { return s.State == "done" })
	if err != nil {
		return err
	}
	if st.State != "done" {
		tellUser(out, T_E8_MISMATCH_N)
		return &verificationError{err: errors.New("the enrollment was aborted")}
	}
	entries, err := fetchLogV3(ctx, c)
	if err != nil {
		return err
	}
	ts, err := core.ApplyLog(core.NewTrustState(), entries, lk3Verifier, lk3Now().UnixMilli())
	if err != nil {
		return &verificationError{err: err}
	}
	if err := verifyOwnEnrollEntry(entries, ts, device, *j); err != nil {
		return err
	}
	// Always confirm: without a GUI the terminal prompt is used, so --lenient-join no longer
	// skips the confirm6 check (12/01 review: lenient mode bypassed the last defence).
	if err := pickConfirm(ctx, p, out, confirm6, dir, store, &state); err != nil {
		return err
	}
	state.Join.ConfirmPending = true
	if err := store.Save(state); err != nil {
		return err
	}
	if err := (&client.TrustStore{Dir: dir}).Save(entries); err != nil {
		return err
	}
	if err := confirmPendingDevice(ctx, c, store, &state, dir, device); err != nil {
		return err
	}
	fmt.Fprintf(out, T_E8_N_DONE+"記錄：%s\n", machineWordsText(keys.EncryptionPublic, keys.SigningPublic), client.HeadLabel(ts))
	return nil
}

// awaitNonceM waits until exactly one transport reveals r_N, filling and saving j's received fields.
func awaitNonceM(ctx context.Context, c *client.Client, store interface{ Save(client.State) error }, state client.State, j *client.PendingJoin, device client.Device, commitHex string, out io.Writer, deps setupDeps) error {
	gate := &lanpair.RevealGate{}
	lanCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	ch := make(chan lanResult, 1)
	go func() {
		r, err := lanServeN(lanCtx, lanpair.ResponderInput{
			Ceremony: j.CeremonyID, Device: device.DeviceID, Name: device.Name,
			EncPub: device.EncryptionPublic, SignPub: device.SigningPublic,
			Commit: commitHex, RN: j.RN, Gate: gate,
		})
		ch <- lanResult{res: r, err: err}
	}()
	start := time.Now()
	lanDone := false
	for time.Since(start) < deps.timeout {
		select {
		case r := <-ch:
			if r.err != nil {
				lanDone = true
				break
			}
			if err := checkNonceM(r.res.NonceM, r.res.VerifierSignPub, r.res.Vault); err != nil {
				return err
			}
			j.NonceM, j.VerifierSignPub, j.VaultID = r.res.NonceM, r.res.VerifierSignPub, r.res.Vault
			j.Transport = "lan"
			if err := store.Save(state); err != nil {
				return err
			}
			cancel()
			return nil
		default:
		}
		st, err := c.CeremonyState(ctx, j.CeremonyID)
		if err == nil {
			if st.State == "aborted" {
				tellUser(out, T_E8_N_ABORTED)
				return &verificationError{err: errors.New("enrollment was aborted")}
			}
			if st.State == "nonce" && st.NonceM != "" && gate.Claim(core.TransportRelay) {
				if err := checkNonceM(st.NonceM, st.VerifierSignPub, st.VaultID); err != nil {
					return err
				}
				j.NonceM, j.VerifierSignPub, j.VaultID = st.NonceM, st.VerifierSignPub, st.VaultID
				j.Transport = "relay"
				if err := store.Save(state); err != nil {
					return err
				}
				if err := c.PostReveal(ctx, j.CeremonyID, j.RN); err != nil {
					return err
				}
				cancel()
				return nil
			}
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(deps.pollInterval):
		}
	}
	_ = lanDone // a failed LAN leaves the relay path open
	return nil
}

// checkNonceM validates the fields received from the other computer.
func checkNonceM(nonceM, verifierSignPub, vault string) error {
	nb, err := core.DecodeBase64(nonceM)
	if err != nil || len(nb) != 16 {
		return errors.New("the nonce received from the other computer is invalid")
	}
	vb, err := core.DecodeBase64(verifierSignPub)
	if err != nil || len(vb) != 32 {
		return errors.New("the verifier key received from the other computer is invalid")
	}
	if !core.ValidVaultIDHex(vault) {
		return errors.New("the vault id received from the other computer is invalid")
	}
	return nil
}

// pickConfirm checks the independent confirmation code and persists failed attempts.
func pickConfirm(ctx context.Context, p humanPrompter, out io.Writer, confirm6, dir string, store *client.FileStateStore, state *client.State) error {
	if p == nil {
		return errNoHuman
	}
	prompt := T_E8_N_PICK_TTY
	if p.HasGUI() {
		prompt = T_E8_N_PICK
	}
	for state.Join.ConfirmFails < 3 {
		typed, err := p.Text(ctx, "lionkey 新電腦", prompt)
		if err != nil {
			if errors.Is(err, errCancelled) {
				return usageError(errors.New("cancelled"))
			}
			return err
		}
		if core.CheckCode(typed, confirm6) {
			return nil
		}
		latest, err := store.Load()
		if err != nil {
			return err
		}
		if latest.Join == nil || latest.Join.CeremonyID != state.Join.CeremonyID {
			return errors.New("配對狀態已變更")
		}
		if latest.Join.ConfirmFails > state.Join.ConfirmFails {
			state.Join.ConfirmFails = latest.Join.ConfirmFails
		}
		state.Join.ConfirmFails++
		if err := store.Save(*state); err != nil {
			return err
		}
		if state.Join.ConfirmFails < 3 {
			fmt.Fprintln(out, "數字不對，請再看一次舊電腦螢幕上的 6 位數代碼。")
		}
	}
	return abortConfirm(dir, store, state, out)
}

const retirePendingMessage = "這台電腦配對失敗，正在向雲端退出；請保持網路連線，或在舊電腦的裝置清單移除它"

func abortConfirm(dir string, store *client.FileStateStore, state *client.State, out io.Writer) error {
	state.Join.RetirePending = true
	if err := store.Save(*state); err != nil {
		return err
	}
	if err := retirePendingDevice(dir, store, state); err != nil {
		tellUser(out, retirePendingMessage)
		return &verificationError{err: errors.New(retirePendingMessage)}
	}
	tellUser(out, T_E8_N_PICK_FAIL)
	return &verificationError{err: errors.New("確認數字不對：這台電腦沒有加入。")}
}

// retirePendingDevice retains the credentials until the server confirms retirement.
func retirePendingDevice(dir string, store *client.FileStateStore, state *client.State) error {
	device, err := client.NewKeyStore(dir).Load()
	if err != nil {
		return err
	}
	c, err := newV3Client(device, selectAPI("", &device))
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	err = c.RetireSelf(ctx)
	cancel()
	if err != nil {
		return err
	}
	// The worker has revoked this device: clear the pending flag first so an interruption
	// can never leave the computer stuck retrying with keys already gone. Leftover keys are
	// useless (the worker rejects a revoked device) and are deleted right after.
	state.Join = &client.PendingJoin{}
	if err := store.Save(*state); err != nil {
		return err
	}
	if ks, ok := client.NewKeyStore(dir).(*client.KeychainKeyStore); ok {
		if err := ks.Delete(); err != nil {
			return err
		}
	}
	if err := os.Remove(filepath.Join(dir, client.DeviceFileName)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

// retryPendingRetire serializes retirement with the join confirmation flow.
func retryPendingRetire(dir string, out io.Writer) error {
	store := client.NewFileStateStore(dir)
	state, err := store.Load()
	if err != nil || state.Join == nil || !state.Join.RetirePending {
		return err
	}
	release, ok, err := acquireNamedLock(dir, "join.lock")
	if err != nil {
		return err
	}
	if !ok {
		return errors.New(retirePendingMessage)
	}
	defer release()
	state, err = store.Load()
	if err != nil {
		return err
	}
	if state.Join == nil || !state.Join.RetirePending {
		return nil
	}
	if err := retirePendingDevice(dir, store, &state); err != nil {
		return errors.New(retirePendingMessage)
	}
	return nil
}

// verifyOwnEnrollEntry checks the trust log has exactly one valid enroll entry for this device from this ceremony and transport.
func verifyOwnEnrollEntry(entries []core.LogEntry, ts core.TrustState, device client.Device, j client.PendingJoin) error {
	bad := func(reason string) error { return &verificationError{err: errors.New(reason)} }
	rN, err := core.DecodeBase64(j.RN)
	if err != nil {
		return err
	}
	defer zeroBytes(rN)
	encPub, err1 := core.DecodeBase64(device.EncryptionPublic)
	signPub, err2 := core.DecodeBase64(device.SigningPublic)
	if err1 != nil || err2 != nil {
		return bad("this computer's keys are invalid")
	}
	bundle, err := core.PKBundle(encPub, signPub)
	if err != nil {
		return bad("the log has no enroll entry for this computer")
	}
	var found *core.LogEntry
	var values map[string]string
	for i := range entries {
		e := entries[i]
		if e.Type != "enroll" {
			continue
		}
		_, v, perr := core.ParseCanonical(e.Text)
		if perr != nil {
			continue
		}
		if v["machine"] != device.DeviceID {
			continue
		}
		if found != nil {
			return bad("the log has two enroll entries for this computer")
		}
		found = &entries[i]
		values = v
	}
	if found == nil {
		return bad("the log has no enroll entry for this computer")
	}
	v := values
	if v["kind"] != "enroll2" || v["transport"] != j.Transport {
		return bad("the enroll entry does not match this ceremony")
	}
	if v["enc-pub"] != device.EncryptionPublic || v["sign-pub"] != device.SigningPublic {
		return bad("the enroll entry keys do not match this computer")
	}
	if v["ceremony"] != j.CeremonyID || v["nonce-m"] != j.NonceM {
		return bad("the enroll entry does not match this ceremony")
	}
	if found.Extra != j.RN {
		return bad("the enroll entry does not match this ceremony")
	}
	if v["verifier"] != found.Signer {
		return bad("the enroll entry signer is not the verifier")
	}
	m := ts.Machines[found.Signer]
	if m == nil || core.EncodeBase64(m.SignPub) != j.VerifierSignPub {
		return bad("the enrolling machine is not in the trust log")
	}
	if ts.VaultID != j.VaultID {
		return bad("the vault id does not match this ceremony")
	}
	commit, err := core.EnrollCommit(bundle, rN)
	if err != nil || hex.EncodeToString(commit) != v["commit"] {
		return bad("the enroll entry commit does not match this computer")
	}
	if _, ok := ts.Active(device.DeviceID, lk3Now().UnixMilli()); !ok {
		return bad("this computer is not active in the trust log")
	}
	return nil
}

const confirmPendingMessage = "確認碼已核對，正在等待雲端確認加入；請保持網路連線後再試"

func confirmPendingDevice(ctx context.Context, c *client.Client, store *client.FileStateStore, state *client.State, dir string, device client.Device) error {
	if err := c.ConfirmSelf(ctx); err != nil {
		var he *client.HTTPError
		if errors.As(err, &he) && (he.StatusCode == http.StatusUnauthorized || he.StatusCode == http.StatusConflict) {
			state.Join = &client.PendingJoin{}
			if saveErr := store.Save(*state); saveErr != nil {
				return saveErr
			}
			if ks, ok := client.NewKeyStore(dir).(*client.KeychainKeyStore); ok {
				if err := ks.Delete(); err != nil {
					return err
				}
			}
			for _, name := range []string{client.DeviceFileName, client.TrustFileName} {
				if err := os.Remove(filepath.Join(dir, name)); err != nil && !errors.Is(err, os.ErrNotExist) {
					return err
				}
			}
			return errors.New("這台電腦已被移除，請重新加入")
		}
		return errors.New(confirmPendingMessage)
	}
	// A crash may have occurred after persisting ConfirmPending but before saving the log.
	entries, err := fetchLogV3(ctx, c)
	if err != nil {
		return errors.New(confirmPendingMessage)
	}
	ts, err := core.ApplyLog(core.NewTrustState(), entries, lk3Verifier, lk3Now().UnixMilli())
	if err != nil {
		return err
	}
	if err := verifyOwnEnrollEntry(entries, ts, device, *state.Join); err != nil {
		return err
	}
	if err := (&client.TrustStore{Dir: dir}).Save(entries); err != nil {
		return err
	}
	state.Join = &client.PendingJoin{}
	return store.Save(*state)
}

func retryPendingConfirm(dir string) error {
	store := client.NewFileStateStore(dir)
	state, err := store.Load()
	if err != nil || state.Join == nil || !state.Join.ConfirmPending {
		return err
	}
	release, ok, err := acquireNamedLock(dir, "join.lock")
	if err != nil {
		return err
	}
	if !ok {
		return errors.New(confirmPendingMessage)
	}
	defer release()
	state, err = store.Load()
	if err != nil || state.Join == nil || !state.Join.ConfirmPending {
		return err
	}
	device, err := client.NewKeyStore(dir).Load()
	if err != nil {
		return err
	}
	c, err := newV3Client(device, selectAPI("", &device))
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return confirmPendingDevice(ctx, c, store, &state, dir, device)
}
