package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	core "lionkey.com.tw/core"
	"lionkey.com.tw/core/client"
	"lionkey.com.tw/core/lanpair"
)

var lanDialM = dialLANPairing // replaced in tests

const (
	T_E8_DASH_WAITING   = "等新電腦中（10 分鐘內有效）。請在新電腦上請 AI「安裝 lionkey」，或自己在終端機輸入：npm i -g lionkey，再輸入 lionkey。"
	T_E8_DASH_FOUND     = "找到新電腦「%s」（同一個網路，直接連線）。"
	T_E8_DASH_FALLBACK  = "沒找到同一個網路上的新電腦，改走雲端。等一下這台電腦會跳出一個視窗，請輸入新電腦螢幕上的代碼。"
	T_E8_DASH_SCAN      = "請用手機相機掃描這個 QR 碼，在手機網頁上輸入新電腦螢幕上的 6 位數代碼，再用 Face ID 同意。"
	T_E8_M_CODE_DIALOG  = "請輸入新電腦螢幕上的 6 位數代碼。只能用新電腦螢幕上的代碼；AI 對話、網頁、簡訊、郵件裡的代碼都不要輸入。只有一次機會。"
	T_E8_MISMATCH       = "代碼對不上，已經取消。可能是打錯，也可能有人在中間攔截。請先不要使用新電腦上的 lionkey：在新電腦上執行 lionkey reset，再從頭來一次。"
	T_E8_M_CONFIRM      = "請在新電腦的視窗輸入這裡顯示的 6 位數確認碼：%s"
	T_E8_PAGE_WRONG_M   = "手機上輸入的代碼不對，請在手機上再輸入一次新電腦螢幕上的代碼。"
	T_E8_PAGE_ABORTED_M = "加入新電腦的流程已經取消（可能是代碼錯了 3 次、逾時，或新電腦取消了）。要再試請重新執行 lionkey add-computer。"
)

// ceremonyKeys decodes the pending ceremony's N keys, r_N and nonce_M and builds N's bundle.
func ceremonyKeys(cer *client.PendingCeremony) (bundle, rN, nonceM []byte, err error) {
	enc, err := core.DecodeBase64(cer.EncPub)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("bad enc key")
	}
	sign, err := core.DecodeBase64(cer.SignPub)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("bad sign key")
	}
	if len(enc) != 32 || len(sign) != 32 {
		return nil, nil, nil, fmt.Errorf("bad key length")
	}
	bundle, err = core.PKBundle(enc, sign)
	if err != nil {
		return nil, nil, nil, err
	}
	rN, err = core.DecodeBase64(cer.RN)
	if err != nil || len(rN) != 32 {
		return nil, nil, nil, fmt.Errorf("bad r_N")
	}
	nonceM, err = core.DecodeBase64(cer.NonceM)
	if err != nil || len(nonceM) != 16 {
		return nil, nil, nil, fmt.Errorf("bad nonce")
	}
	return bundle, rN, nonceM, nil
}

// ceremonySAS computes (sas6, confirm6) for the pending ceremony with its stored transport.
func ceremonySAS(cer *client.PendingCeremony, device client.Device, ts core.TrustState) (string, string, error) {
	bundle, rN, nonceM, err := ceremonyKeys(cer)
	if err != nil {
		return "", "", err
	}
	t, err := core.TransportByte(cer.Transport)
	if err != nil {
		return "", "", err
	}
	vsp, err := core.DecodeBase64(device.SigningPublic)
	if err != nil {
		return "", "", fmt.Errorf("bad verifier sign key")
	}
	return core.EnrollSASv2(t, bundle, rN, nonceM, vsp, ts.VaultID, cer.ID)
}

// stepCeremonyM advances the M side of an enrollment ceremony by one state.
func stepCeremonyM(ctx context.Context, c *client.Client, dir string, device client.Device, ts core.TrustState, p humanPrompter, out io.Writer, now time.Time, noColor bool) (bool, core.TrustState, error) {
	store := client.NewFileStateStore(dir)
	state, err := store.Load()
	if err != nil {
		return false, ts, err
	}
	cer := state.Ceremony
	if cer == nil || cer.ID == "" {
		return true, ts, nil
	}
	st, err := c.CeremonyState(ctx, cer.ID)
	if err != nil {
		var he *client.HTTPError
		if errors.As(err, &he) && he.StatusCode == 404 {
			_ = clearCeremony(dir, &state)
			return true, ts, errors.New("the ceremony expired; run lionkey add-computer again")
		}
		return false, ts, err
	}
	switch st.State {
	case "armed":
		if now.UnixMilli() > cer.ArmedUntil {
			if err := clearCeremony(dir, &state); err != nil {
				return false, ts, err
			}
			tellUser(out, "等了 10 分鐘都沒有新電腦加入，已經取消。要加入新電腦請再執行一次 lionkey add-computer。")
			return true, ts, errors.New("timed out")
		}
		return false, ts, nil
	case "committed":
		if st.CommitCount != 1 || st.Device == nil || !core.ValidCommitHex(st.Commit) {
			return abortBusy(ctx, c, dir, state, cer, ts)
		}
		if _, ok := b32key(st.Device.EncPub); !ok {
			return abortBusy(ctx, c, dir, state, cer, ts)
		}
		if _, ok := b32key(st.Device.SignPub); !ok {
			return abortBusy(ctx, c, dir, state, cer, ts)
		}
		if cer.NonceM == "" {
			// The Worker's committed row and a fresh nonce_M are saved BEFORE the LAN dial or the relay post.
			nb := make([]byte, 16)
			if _, err := rand.Read(nb); err != nil {
				return false, ts, err
			}
			cer.NewDeviceID, cer.Name = st.Device.ID, st.Device.Name
			cer.EncPub, cer.SignPub, cer.CommitHex = st.Device.EncPub, st.Device.SignPub, st.Commit
			cer.NonceM = core.EncodeBase64(nb)
			if err := store.Save(state); err != nil {
				return false, ts, err
			}
		} else if st.Device.ID != cer.NewDeviceID || st.Commit != cer.CommitHex || st.Device.EncPub != cer.EncPub || st.Device.SignPub != cer.SignPub {
			return abortBusy(ctx, c, dir, state, cer, ts)
		}
		if !cer.LanTried {
			cer.LanTried = true
			if err := store.Save(state); err != nil {
				return false, ts, err
			}
			in := lanpair.InitiatorInput{Ceremony: cer.ID, Device: cer.NewDeviceID, Name: cer.Name, EncPub: cer.EncPub, SignPub: cer.SignPub, Commit: cer.CommitHex, NonceM: cer.NonceM, Vault: ts.VaultID, Verifier: device.DeviceID, VerifierSignPub: device.SigningPublic}
			rN, derr := lanDialM(ctx, in, 5*time.Second)
			if derr == nil && core.ValidRN(rN) && commitOpens(cer, rN) {
				cer.RN, cer.Transport = rN, "lan"
				if err := store.Save(state); err != nil {
					return false, ts, err
				}
				if err := c.MarkLAN(ctx, cer.ID); err != nil {
					return false, ts, err
				}
				tellUser(out, fmt.Sprintf(T_E8_DASH_FOUND, cer.Name))
				return false, ts, proposeEnrollment2(ctx, c, dir, ts, device, &state, out, now, noColor)
			}
			tellUser(out, T_E8_DASH_FALLBACK)
			cer.Transport = "relay"
			if err := store.Save(state); err != nil {
				return false, ts, err
			}
		}
		if cer.Transport == "lan" {
			// r_N already came over the LAN; only the lan mark is missing (a failed request): retry it, never fall back.
			if err := c.MarkLAN(ctx, cer.ID); err != nil {
				return false, ts, err
			}
			return false, ts, proposeEnrollment2(ctx, c, dir, ts, device, &state, out, now, noColor)
		}
		if err := c.PostNonce(ctx, cer.ID, cer.NonceM); err != nil {
			return false, ts, err
		}
		return false, ts, nil
	case "lan":
		if cer.Text == "" {
			return false, ts, proposeEnrollment2(ctx, c, dir, ts, device, &state, out, now, noColor)
		}
		return false, ts, nil
	case "nonce", "proposed":
		return false, ts, nil
	case "revealed":
		if st.CommitCount != 1 || st.Device == nil || !core.ValidCommitHex(st.Commit) {
			return abortBusy(ctx, c, dir, state, cer, ts)
		}
		if _, _, _, kerr := ceremonyKeys(&client.PendingCeremony{EncPub: st.Device.EncPub, SignPub: st.Device.SignPub, RN: st.RN, NonceM: cer.NonceM}); kerr != nil {
			return abortBusy(ctx, c, dir, state, cer, ts)
		}
		if st.Device.ID != cer.NewDeviceID || st.Commit != cer.CommitHex || st.Device.EncPub != cer.EncPub || st.Device.SignPub != cer.SignPub || !core.ValidRN(st.RN) {
			_ = c.AbortCeremony(ctx, cer.ID, "busy")
			if err := clearCeremony(dir, &state); err != nil {
				return false, ts, err
			}
			tellUser(out, "同時有不只一台電腦想加入，已經取消。請再試一次。")
			return false, ts, &verificationError{err: errors.New("ceremony data changed")}
		}
		if cer.WordsOK && cer.Text != "" {
			return false, ts, nil
		}
		if cer.Attempted && !cer.WordsOK {
			_, merr := mismatchAbort(ctx, c, dir, &state, cer, out, now)
			return true, ts, merr
		}
		cer.RN = st.RN
		if err := store.Save(state); err != nil {
			return false, ts, err
		}
		if cer.WordsOK {
			return false, ts, proposeEnrollment2(ctx, c, dir, ts, device, &state, out, now, noColor)
		}
		ok, err := promptCodeAndCheck(ctx, c, dir, ts, device, p, &state, out, now)
		if err != nil || !ok {
			return false, ts, err
		}
		return false, ts, proposeEnrollment2(ctx, c, dir, ts, device, &state, out, now, noColor)
	case "approved":
		next, err := completeEnrollment2(ctx, c, dir, ts, device, st, &state, p, out, now)
		return false, next, err
	case "done":
		if _, err := os.Stat(filepath.Join(dir, "confirm-code.json")); err == nil {
			_ = showSavedConfirm(ctx, dir, p, out, now)
		}
		if err := clearCeremony(dir, &state); err != nil {
			return false, ts, err
		}
		return true, ts, nil
	case "aborted":
		if err := clearCeremony(dir, &state); err != nil {
			return false, ts, err
		}
		tellUser(out, T_E8_PAGE_ABORTED_M)
		return true, ts, &verificationError{err: errors.New("ceremony aborted")}
	}
	return false, ts, nil
}

// commitOpens reports whether rN opens the commit stored for the pending ceremony (defence in depth: lanpair.Initiate already checks it).
func commitOpens(cer *client.PendingCeremony, rN string) bool {
	probe := *cer
	probe.RN = rN
	if probe.NonceM == "" {
		probe.NonceM = core.EncodeBase64(make([]byte, 16))
	}
	bundle, r, _, err := ceremonyKeys(&probe)
	if err != nil {
		return false
	}
	commit, err := core.EnrollCommit(bundle, r)
	return err == nil && hex.EncodeToString(commit) == cer.CommitHex
}

// abortBusy aborts the ceremony when another joiner made the row ambiguous.
func abortBusy(ctx context.Context, c *client.Client, dir string, state client.State, cer *client.PendingCeremony, ts core.TrustState) (bool, core.TrustState, error) {
	_ = c.AbortCeremony(ctx, cer.ID, "busy")
	if err := clearCeremony(dir, &state); err != nil {
		return false, ts, err
	}
	return true, ts, &verificationError{err: errors.New("同時有不只一台電腦想加入，已經取消。請再試一次。")}
}

// promptCodeAndCheck asks for the 6-digit code once (relay) and aborts on mismatch.
func promptCodeAndCheck(ctx context.Context, c *client.Client, dir string, ts core.TrustState, device client.Device, p humanPrompter, state *client.State, out io.Writer, now time.Time) (bool, error) {
	cer := state.Ceremony
	store := client.NewFileStateStore(dir)
	if cer.Attempted {
		return false, &verificationError{err: errors.New("只有一次機會，這次已經用過了")}
	}
	if p == nil {
		return false, errNoHuman
	}
	typed, err := p.Text(ctx, "lionkey 加入新電腦", T_E8_M_CODE_DIALOG)
	if err != nil && !errors.Is(err, errCancelled) {
		return false, err
	}
	if err != nil {
		_ = c.AbortCeremony(ctx, cer.ID, "cancelled")
		if cerr := clearCeremony(dir, state); cerr != nil {
			return false, cerr
		}
		tellUser(out, "已取消加入新電腦。")
		return false, usageError(errors.New("cancelled"))
	}
	cer.Attempted = true
	if err := store.Save(*state); err != nil {
		return false, err
	}
	bundle, rN, _, kerr := ceremonyKeys(cer)
	if kerr != nil {
		return false, kerr
	}
	commit, cerr := core.EnrollCommit(bundle, rN)
	if cerr != nil || hex.EncodeToString(commit) != cer.CommitHex {
		return mismatchAbort(ctx, c, dir, state, cer, out, now)
	}
	sas6, _, serr := ceremonySAS(cer, device, ts)
	if serr != nil {
		return false, serr
	}
	if !core.CheckCode(typed, sas6) {
		return mismatchAbort(ctx, c, dir, state, cer, out, now)
	}
	cer.WordsOK = true
	if err := store.Save(*state); err != nil {
		return false, err
	}
	return true, nil
}

// mismatchAbort aborts the ceremony after a code mismatch and records the failure.
func mismatchAbort(ctx context.Context, c *client.Client, dir string, state *client.State, cer *client.PendingCeremony, out io.Writer, now time.Time) (bool, error) {
	_ = c.AbortCeremony(ctx, cer.ID, "mismatch")
	state.CeremonyFailures = append(state.CeremonyFailures, now.UnixMilli())
	if err := clearCeremony(dir, state); err != nil {
		return false, err
	}
	tellUser(out, T_E8_MISMATCH)
	return false, &verificationError{err: errors.New("the code did not match")}
}

// proposeEnrollment2 builds the enroll2 text and posts it, then shows the approval link.
func proposeEnrollment2(ctx context.Context, c *client.Client, dir string, ts core.TrustState, device client.Device, state *client.State, out io.Writer, now time.Time, noColor bool) error {
	cer := state.Ceremony
	store := client.NewFileStateStore(dir)
	enc, err := core.DecodeBase64(cer.EncPub)
	if err != nil {
		return err
	}
	sign, err := core.DecodeBase64(cer.SignPub)
	if err != nil {
		return err
	}
	words, err := core.MachineWords(enc, sign)
	if err != nil {
		return err
	}
	values := map[string]string{
		"kind":          "enroll2",
		"vault":         ts.VaultID,
		"rp":            ts.RPID,
		"ceremony":      cer.ID,
		"transport":     cer.Transport,
		"machine":       cer.NewDeviceID,
		"name-sha256":   nameSHA256(cer.Name),
		"enc-pub":       cer.EncPub,
		"sign-pub":      cer.SignPub,
		"machine-words": core.JoinWords(words),
		"commit":        cer.CommitHex,
		"nonce-m":       cer.NonceM,
		"verifier":      device.DeviceID,
		"issued":        strconv.FormatInt(now.UnixMilli(), 10),
		"expires":       strconv.FormatInt(now.UnixMilli()+600000, 10),
	}
	text, err := core.BuildCanonical(core.ApprovalHeader, values)
	if err != nil {
		return err
	}
	cer.Text = text
	if err := store.Save(*state); err != nil {
		return err
	}
	if _, err := c.PostProposal(ctx, cer.ID, text); err != nil {
		return err
	}
	tellUser(out, T_E8_DASH_SCAN)
	printApprovalLink(out, ts.Origin+"/#/c/"+cer.ID, noColor)
	return nil
}

// completeEnrollment2 verifies the owner's passkey approval over preimage(text, sas6) and appends the enroll entry.
func completeEnrollment2(ctx context.Context, c *client.Client, dir string, ts core.TrustState, device client.Device, st client.CeremonyStateV3, state *client.State, p humanPrompter, out io.Writer, now time.Time) (core.TrustState, error) {
	cer := state.Ceremony
	store := client.NewFileStateStore(dir)
	if cer.Text == "" {
		return ts, &verificationError{err: errors.New("no approval text")}
	}
	if cer.Transport != "lan" && !cer.WordsOK {
		return ts, &verificationError{err: errors.New("code not confirmed")}
	}
	if st.Approval == nil {
		return ts, &verificationError{err: errors.New("missing approval")}
	}
	if st.Text != cer.Text {
		return ts, &verificationError{err: errors.New("the server changed the approval text")}
	}
	sas6, confirm6, err := ceremonySAS(cer, device, ts)
	if err != nil {
		return ts, err
	}
	preimage, err := core.EnrollChallengePreimage(cer.Text, sas6)
	if err != nil {
		return ts, err
	}
	a := core.Assertion{CredentialID: st.Approval.CredentialID, AuthenticatorData: st.Approval.AuthenticatorData, ClientDataJSON: st.Approval.ClientDataJSON, Signature: st.Approval.Signature}
	_, f, err := core.VerifyApprovalPreimage(ts, lk3Verifier, cer.Text, preimage, a, now.UnixMilli())
	if err != nil {
		cer.SasAttempts++
		if serr := store.Save(*state); serr != nil {
			return ts, serr
		}
		if rerr := c.RetryCeremony(ctx, cer.ID); rerr != nil {
			return ts, rerr
		}
		tellUser(out, T_E8_PAGE_WRONG_M)
		return ts, nil
	}
	if f["kind"] != "enroll2" || f["ceremony"] != cer.ID || f["machine"] != cer.NewDeviceID || f["commit"] != cer.CommitHex || f["nonce-m"] != cer.NonceM || f["verifier"] != device.DeviceID || f["transport"] != cer.Transport {
		return ts, &verificationError{err: errors.New("the approval does not match this ceremony")}
	}
	issued, ierr := strconv.ParseInt(f["issued"], 10, 64)
	expires, eerr := strconv.ParseInt(f["expires"], 10, 64)
	if ierr != nil || eerr != nil || now.UnixMilli() > expires || expires-issued > 900000 {
		return ts, &verificationError{err: errors.New("the approval does not match this ceremony")}
	}
	spacedConfirm := confirm6[:3] + " " + confirm6[3:]
	if err := saveConfirmCode(dir, spacedConfirm, now); err != nil {
		return ts, err
	}
	next, err := appendSignedEntry(ctx, c, dir, device, ts, "enroll", cer.Text, &a, cer.RN, now)
	if err != nil {
		// A lost response or a local persistence error may follow a successful append.
		var httpErr *client.HTTPError
		if errors.As(err, &httpErr) {
			_ = os.Remove(filepath.Join(dir, "confirm-code.json"))
		}
		return ts, err
	}
	if err := saveConfirmationReminder(dir, cer.NewDeviceID, now); err != nil {
		return next, err
	}
	if err := clearCeremony(dir, state); err != nil {
		return next, err
	}
	msg := fmt.Sprintf(T_E8_M_CONFIRM, spacedConfirm)
	if p != nil && p.HasGUI() {
		go func() {
			dialogCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Minute)
			defer cancel()
			if err := p.Show(dialogCtx, "lionkey 加入新電腦", msg, "好"); err != nil {
				tellUser(out, msg)
				fmt.Fprintf(out, "確認視窗無法顯示：%v\n", err)
			}
		}()
	} else {
		// No GUI: the old computer's own terminal is the trusted display (never the dashboard).
		tellUser(out, msg)
	}
	fmt.Fprintf(out, "記錄：%s\n", client.HeadLabel(next))
	return next, nil
}

// confirmCode is stored only on the old computer and expires after ten minutes.
type confirmCode struct {
	Code    string `json:"code"`
	Expires int64  `json:"expires"`
}

func saveConfirmCode(dir, code string, now time.Time) error {
	data, err := json.Marshal(confirmCode{Code: code, Expires: now.Add(10 * time.Minute).UnixMilli()})
	if err != nil {
		return err
	}
	path := filepath.Join(dir, "confirm-code.json")
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0600)
	if err != nil {
		return err
	}
	defer f.Close()
	if err = f.Chmod(0600); err != nil {
		return err
	}
	_, err = f.Write(data)
	return err
}
func showSavedConfirm(ctx context.Context, dir string, p humanPrompter, out io.Writer, now time.Time) error {
	path := filepath.Join(dir, "confirm-code.json")
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var saved confirmCode
	if json.Unmarshal(data, &saved) != nil || saved.Code == "" || now.UnixMilli() >= saved.Expires {
		_ = os.Remove(path)
		return errors.New("確認碼不存在或已過期")
	}
	msg := fmt.Sprintf(T_E8_M_CONFIRM, saved.Code)
	if p == nil || !p.HasGUI() {
		tellUser(out, msg)
		return errNoHuman
	}
	if err := p.Show(ctx, "lionkey 加入新電腦", msg, "好"); err != nil {
		tellUser(out, msg)
		return err
	}
	return nil
}

// confirmationReminder survives restarts while the new computer completes confirmation.
type confirmationReminder struct {
	DeviceID string `json:"device_id"`
	Due      int64  `json:"due"`
}

func reminderPath(dir, id string) string {
	sum := sha256.Sum256([]byte(id))
	return filepath.Join(dir, fmt.Sprintf("confirmation-reminder-%x.json", sum))
}

func saveConfirmationReminder(dir, id string, now time.Time) error {
	data, err := json.Marshal(confirmationReminder{DeviceID: id, Due: now.Add(3 * time.Minute).UnixMilli()})
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".confirmation-reminder-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if err = f.Chmod(0600); err == nil {
		_, err = f.Write(data)
	}
	if err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	return os.Rename(f.Name(), reminderPath(dir, id))
}

func isTransientReminderError(err error) bool {
	var he *client.HTTPError
	if errors.As(err, &he) {
		return he.StatusCode == 408 || he.StatusCode == 429 || he.StatusCode >= 500
	}
	var ne net.Error
	return errors.As(err, &ne) || errors.Is(err, context.DeadlineExceeded)
}

// checkConfirmationReminder returns true while a reminder remains outstanding.
func checkConfirmationReminder(ctx context.Context, c *client.Client, dir string, device client.Device, p humanPrompter, out io.Writer, now time.Time, noColor bool) (bool, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return true, err
	}
	pending := false
	for _, entry := range entries {
		name := entry.Name()
		if name != "confirmation-reminder.json" && !(strings.HasPrefix(name, "confirmation-reminder-") && strings.HasSuffix(name, ".json")) {
			continue
		}
		outstanding, err := checkOneConfirmationReminder(ctx, c, dir, filepath.Join(dir, name), device, p, out, now, noColor)
		if err != nil {
			return true, err
		}
		pending = pending || outstanding
	}
	return pending, nil
}

func checkOneConfirmationReminder(ctx context.Context, c *client.Client, dir, path string, device client.Device, p humanPrompter, out io.Writer, now time.Time, noColor bool) (bool, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return true, err
	}
	var reminder confirmationReminder
	if err := json.Unmarshal(data, &reminder); err != nil || reminder.DeviceID == "" || reminder.Due <= 0 {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return true, err
		}
		tellUser(out, "新電腦確認提醒檔已損毀並刪除，請檢查電腦清單。")
		return false, nil
	}
	status := func() (string, error) {
		rows, err := c.DeviceStatuses(ctx)
		if err != nil {
			return "", err
		}
		for _, row := range rows {
			if row.ID == reminder.DeviceID {
				return row.Status, nil
			}
		}
		return "missing", nil
	}
	check := func(st string) (bool, error) {
		if st != "active" {
			tellUser(out, "新電腦尚未完成加入或已移除，請檢查電腦清單。")
		}
		err := os.Remove(path)
		if errors.Is(err, os.ErrNotExist) {
			err = nil
		}
		return false, err
	}
	st, err := status()
	if err != nil {
		return true, err
	}
	if st != "active-unconfirmed" {
		return check(st)
	}
	if now.UnixMilli() < reminder.Due {
		return true, nil
	}
	if p == nil {
		return true, errNoHuman
	}
	yes, err := p.YesNo(ctx, "lionkey 加入新電腦", "新電腦加進來了嗎？", "有", "沒有")
	if err != nil {
		return true, err
	}
	if yes {
		st, err = status()
		if err != nil {
			return true, err
		}
		if st != "active-unconfirmed" {
			return check(st)
		}
		tellUser(out, "新電腦還沒完成確認。")
	} else {
		if err := removeComputer(ctx, dir, device, c.BaseURL, reminder.DeviceID, out, now, noColor); err != nil {
			return true, err
		}
	}
	if err := saveConfirmationReminder(dir, reminder.DeviceID, now); err != nil {
		return true, err
	}
	if path != reminderPath(dir, reminder.DeviceID) {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return true, err
		}
	}
	return true, nil
}
