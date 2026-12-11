package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"strings"
	"time"

	core "lionkey.com.tw/core"
	"lionkey.com.tw/core/client"
)

// setupJoin joins this new computer to an existing vault via the SAS ceremony.
func setupJoin(ctx context.Context, dir, base, name string, strict bool, pairCode string, out io.Writer, deps setupDeps, p humanPrompter) error {
	rp, err := client.RPForAPI(base)
	if err != nil {
		return usageError(err)
	}
	if err := client.CheckWritable(dir); err != nil {
		return err
	}
	c0, err := client.NewClient(base, nil)
	if err != nil {
		return err
	}
	start := time.Now()
	told := false
	vaultID := ""
	for {
		vs, err := c0.GetVault(ctx)
		if err != nil {
			return err
		}
		if vs.RPID != rp.ID {
			return &verificationError{err: errors.New("the server's passkey site does not match this lionkey build")}
		}
		if vs.Armed {
			vaultID = vs.VaultID
			break
		}
		if !told {
			tellUser(out, "這個 lionkey 已經有其他電腦了。請到已經設定好 lionkey 的那台電腦，請它的 AI 執行 lionkey add-computer（加入新電腦）。這台電腦會等你 10 分鐘。")
			told = true
		}
		if time.Since(start) >= deps.timeout {
			return errors.New("timed out waiting for lionkey add-computer on the other computer")
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(deps.pollInterval):
		}
	}
	if pairCode == "" {
		codes := browseArm(ctx, vaultID)
		if err := ctx.Err(); err != nil {
			return err
		}
		if len(codes) == 1 {
			pairCode = codes[0]
			tellUser(out, "已在同一個網路找到舊電腦，自動帶入配對碼")
		} else if len(codes) > 1 {
			tellUser(out, "同一網路有多台電腦在配對，請手動輸入舊電腦上的配對碼")
		}
	}
	manual := pairCode == ""
	if pairCode == "" {
		if p == nil {
			return errNoHuman
		}
		typed, err := p.Text(ctx, "lionkey 新電腦", T_E8_N_CEREMONY_ID)
		if err != nil {
			if errors.Is(err, errCancelled) {
				return usageError(errors.New("cancelled"))
			}
			return err
		}
		pairCode = typed
	}
	keys, err := core.GenerateDeviceKeys(rand.Reader)
	if err != nil {
		return err
	}
	defer zeroDeviceKeys(&keys)
	bundle, err := core.PKBundle(keys.EncryptionPublic, keys.SigningPublic)
	if err != nil {
		return err
	}
	enc := core.EncodeBase64(keys.EncryptionPublic)
	sign := core.EncodeBase64(keys.SigningPublic)
	var rN []byte
	defer func() { zeroBytes(rN) }()
	var resp client.EnrollStartResponseV3
	for attempt := 0; ; attempt++ {
		normalized, ok := normalizePairCode(pairCode)
		// A malformed code typed by hand (e.g. one character short) is asked again; it never
		// reaches the worker, so it does not count toward the 5 wrong-code limit.
		for !ok && manual && p != nil {
			tellUser(out, "配對碼格式不對（應該是 8 個英數字，例如 ABCD-EFGH），請再輸入一次。")
			typed, err := p.Text(ctx, "lionkey 新電腦", T_E8_N_CEREMONY_ID)
			if err != nil {
				if errors.Is(err, errCancelled) {
					return usageError(errors.New("cancelled"))
				}
				return err
			}
			normalized, ok = normalizePairCode(typed)
		}
		if !ok {
			return usageError(errors.New("invalid pair code"))
		}
		pairCode = normalized
		zeroBytes(rN)
		rN = make([]byte, 32)
		if _, err := io.ReadFull(rand.Reader, rN); err != nil {
			return err
		}
		commit, err := core.EnrollCommit(bundle, rN)
		if err != nil {
			return err
		}
		sec := lk3Now().Unix()
		commitHex := hex.EncodeToString(commit)
		proof, err := client.SignEnrollmentV3(ed25519.PrivateKey(keys.SigningPrivate), name, enc, sign, sec, pairCode, commitHex)
		if err != nil {
			return err
		}
		resp, err = c0.EnrollStart(ctx, client.EnrollStartRequestV3{PairCode: pairCode, Name: name, Alg: keys.Alg, EncPub: enc, SignPub: sign, Timestamp: sec, Proof: proof, Commit: commitHex})
		if err == nil {
			break
		}
		var he *client.HTTPError
		if !errors.As(err, &he) || he.StatusCode != 409 {
			return err
		}
		const oldMessage = "另一台電腦正在加入，或等待時間已過；請在舊電腦重新執行 lionkey add-computer"
		if he.ServerError != "not_armed" {
			return &verificationError{err: errors.New(oldMessage)}
		}
		if !manual {
			return &verificationError{err: errors.New("配對碼不對；" + oldMessage)}
		}
		if attempt == 4 {
			return &verificationError{err: errors.New("配對碼錯太多次，這次配對已作廢。請在舊電腦重新執行 lionkey add-computer。")}
		}
		vs, err := c0.GetVault(ctx)
		if err != nil {
			return err
		}
		if !vs.Armed {
			return &verificationError{err: errors.New(oldMessage)}
		}
		tellUser(out, "配對碼不對，請再看一次舊電腦上的配對碼。")
		pairCode, err = p.Text(ctx, "lionkey 新電腦", T_E8_N_CEREMONY_ID)
		if err != nil {
			if errors.Is(err, errCancelled) {
				return usageError(errors.New("cancelled"))
			}
			return err
		}
	}
	device, err := client.NewDevice(resp.DeviceID, "machine", name, base, keys)
	if err != nil {
		return err
	}
	if err := saveDevice(dir, device); err != nil {
		return err
	}
	state := client.NewEnrollmentState("", false)
	state.Join = &client.PendingJoin{CeremonyID: resp.CeremonyID, RN: core.EncodeBase64(rN), Strict: strict}
	if err := client.NewFileStateStore(dir).Save(state); err != nil {
		return err
	}
	return continueJoin(ctx, dir, device, out, deps, p)
}

// resumeJoin loads the saved device and resumes a pending join.
func resumeJoin(ctx context.Context, dir string, out io.Writer, deps setupDeps, p humanPrompter) error {
	device, err := client.NewKeyStore(dir).Load()
	if err != nil {
		release, ok, lockErr := acquireNamedLock(dir, "join.lock")
		if lockErr != nil {
			return lockErr
		}
		if !ok {
			return errors.New("另一個 lionkey 正在進行配對確認")
		}
		defer release()
		store := client.NewFileStateStore(dir)
		state, loadErr := store.Load()
		if loadErr == nil && state.Join != nil && state.Join.ConfirmFails >= 3 {
			return abortConfirm(dir, store, &state, out)
		}
		return err
	}
	return continueJoin(ctx, dir, device, out, deps, p)
}

// pollCeremony polls ceremony state until done, abort, or timeout.
func pollCeremony(ctx context.Context, c *client.Client, id string, deps setupDeps, done func(client.CeremonyStateV3) bool) (client.CeremonyStateV3, error) {
	start := time.Now()
	var last client.CeremonyStateV3
	for {
		st, err := c.CeremonyState(ctx, id)
		if err != nil {
			return last, err
		}
		last = st
		if done(st) || st.State == "aborted" {
			return st, nil
		}
		if time.Since(start) >= deps.timeout {
			return last, errors.New("timed out waiting for the other computer; run lionkey setup again to continue")
		}
		select {
		case <-ctx.Done():
			return last, ctx.Err()
		case <-time.After(deps.pollInterval):
		}
	}
}

// normalizePairCode canonicalizes a human-entered Crockford pairing code.
func normalizePairCode(input string) (string, bool) {
	var b strings.Builder
	for _, r := range input {
		if r == '-' || strings.ContainsRune("\t\n\v\f\r \u00a0\u1680\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007\u2008\u2009\u200a\u2028\u2029\u202f\u205f\u3000\ufeff", r) {
			continue
		}
		if r >= 'a' && r <= 'z' {
			r -= 'a' - 'A'
		}
		switch r {
		case 'O':
			r = '0'
		case 'I', 'L':
			r = '1'
		}
		if !strings.ContainsRune("0123456789ABCDEFGHJKMNPQRSTVWXYZ", r) {
			return "", false
		}
		b.WriteRune(r)
	}
	code := b.String()
	return code, len(code) == 8
}
