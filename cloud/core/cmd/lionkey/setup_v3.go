package main

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"

	core "lionkey.com.tw/core"
	"lionkey.com.tw/core/client"
)

// joinV3 joins an existing vault (setup_join.go).
var joinV3 = setupJoin

// resumeJoinV3 resumes a pending join (setup_join.go).
var resumeJoinV3 = resumeJoin

// setupGenesis creates a brand-new vault from this machine via the v3 genesis ceremony.
func setupGenesis(ctx context.Context, dir, base, name string, out io.Writer, deps setupDeps, noBrowser bool, genesisCode string, supplied bool, p humanPrompter) (client.Device, core.TrustState, error) {
	none := core.TrustState{}
	if !supplied {
		if p == nil {
			return client.Device{}, none, errNoHuman
		}
		secret, err := p.Secret(ctx, "開通碼", "請輸入開通碼（購買後寄到你信箱的那一組）：")
		if err != nil {
			if errors.Is(err, errCancelled) {
				return client.Device{}, none, usageError(errors.New("cancelled"))
			}
			return client.Device{}, none, err
		}
		genesisCode = string(secret)
	}
	genesisCode = strings.TrimSpace(genesisCode)
	if genesisCode == "" {
		return client.Device{}, none, usageError(errors.New("cancelled"))
	}
	rp, err := client.RPForAPI(base)
	if err != nil {
		return client.Device{}, none, usageError(err)
	}
	if err := client.CheckWritable(dir); err != nil {
		return client.Device{}, none, err
	}
	keys, err := core.GenerateDeviceKeys(rand.Reader)
	if err != nil {
		return client.Device{}, none, err
	}
	challenge := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, challenge); err != nil {
		return client.Device{}, none, err
	}
	regChal := core.EncodeBase64(challenge)
	enc := core.EncodeBase64(keys.EncryptionPublic)
	sign := core.EncodeBase64(keys.SigningPublic)
	sec := lk3Now().Unix()
	proof, err := client.SignEnrollment(ed25519.PrivateKey(keys.SigningPrivate), "machine", name, enc, sign, sec)
	if err != nil {
		return client.Device{}, none, err
	}
	c0, err := client.NewClient(base, nil)
	if err != nil {
		return client.Device{}, none, err
	}
	resp, err := c0.GenesisStart(ctx, client.GenesisStartRequestV3{Name: name, Alg: keys.Alg, EncPub: enc, SignPub: sign, Timestamp: sec, Proof: proof, RegistrationChallenge: regChal, GenesisCode: genesisCode})
	if err != nil {
		var he *client.HTTPError
		if errors.As(err, &he) && he.StatusCode == 403 {
			return client.Device{}, none, &verificationError{err: errors.New("開通碼不對、已過期或已經用過。開通碼若已過期，請重新申請。")}
		}
		if errors.As(err, &he) && he.StatusCode == 409 && he.ServerError == "already_initialized" {
			return client.Device{}, none, &verificationError{err: errors.New("這個 lionkey 已經建立過了；請再執行一次 lionkey setup 以加入它")}
		}
		if he != nil {
			return client.Device{}, none, &client.HTTPError{StatusCode: he.StatusCode}
		}
		if strings.Contains(err.Error(), genesisCode) {
			return client.Device{}, none, errors.New("genesis start failed")
		}
		return client.Device{}, none, err
	}
	if !validCeremonyID(resp.CeremonyID) {
		return client.Device{}, none, &verificationError{err: errors.New("server returned an invalid ceremony id")}
	}
	device, err := client.NewDevice(resp.DeviceID, "machine", name, base, keys)
	if err != nil {
		return client.Device{}, none, err
	}
	c, err := client.NewClient(base, &device)
	if err != nil {
		return client.Device{}, none, err
	}

	link := rp.Origin + "/#/c/" + resp.CeremonyID
	tellUser(out, T_GENESIS)
	printApprovalLink(out, link, deps.noColor)
	if !noBrowser {
		if err := openBrowser(ctx, runtime.GOOS, deps, link); err != nil {
			fmt.Fprintf(out, "（無法自動打開瀏覽器：%v）\n", err)
		}
	}

	st, err := awaitRegistration(ctx, c, resp.CeremonyID, out, deps)
	if err != nil {
		return client.Device{}, none, err
	}
	att, err := core.DecodeBase64(st.AttestationObject)
	if err != nil {
		return client.Device{}, none, &verificationError{err: errors.New("invalid attestation object from server")}
	}
	cdj, err := core.DecodeBase64(st.ClientDataJSON)
	if err != nil {
		return client.Device{}, none, &verificationError{err: errors.New("invalid client data from server")}
	}
	reg, err := client.ParseRegistration(rp, regChal, att, cdj)
	if err != nil {
		if errors.Is(err, client.ErrPasskeyNotSynced) {
			tellUser(out, T_NOT_SYNCED)
			return client.Device{}, none, &verificationError{err: err}
		}
		return client.Device{}, none, &verificationError{err: err}
	}
	if core.EncodeBase64(reg.CredentialID) != st.CredentialID {
		return client.Device{}, none, &verificationError{err: errors.New("registration credential id mismatch")}
	}
	if !reg.BackedUp {
		fmt.Fprintln(out, "（提醒：這個 passkey 還沒顯示已同步到雲端，通常幾分鐘內會完成。）")
	}

	entry, err := buildGenesisEntry(device, keys, rp, reg, regChal, lk3Now().UnixMilli())
	if err != nil {
		return client.Device{}, none, err
	}
	ts, err := appendEntryAs(ctx, c, dir, core.NewTrustState(), entry, device.DeviceID, ed25519.PrivateKey(keys.SigningPrivate), lk3Now())
	if err != nil {
		return client.Device{}, none, err
	}
	if err := saveDevice(dir, device); err != nil {
		return client.Device{}, none, err
	}
	if err := client.NewFileStateStore(dir).Save(client.NewEnrollmentState("", false)); err != nil {
		return client.Device{}, none, err
	}
	fmt.Fprintf(out, "lionkey 已建立。這台電腦：%s（辨識字 %s）。記錄：%s\n", name, machineWordsText(keys.EncryptionPublic, keys.SigningPublic), client.HeadLabel(ts))
	return device, ts, nil
}

// awaitRegistration polls the ceremony until the passkey registration completes.
func awaitRegistration(ctx context.Context, c *client.Client, ceremonyID string, out io.Writer, deps setupDeps) (client.RegistrationStateV3, error) {
	pctx, cancel := context.WithTimeout(ctx, deps.timeout)
	defer cancel()
	ticker := time.NewTicker(deps.pollInterval)
	defer ticker.Stop()
	notPrinted := true
	for {
		st, err := c.Registration(pctx, ceremonyID)
		if err == nil && (st.State == "registered" || st.State == "done") {
			return st, nil
		}
		if err != nil {
			var he *client.HTTPError
			if errors.As(err, &he) && he.StatusCode == 404 {
				return client.RegistrationStateV3{}, &verificationError{err: errors.New("建立 lionkey 的連結已經過期；請再執行一次 lionkey setup")}
			}
			if notPrinted {
				fmt.Fprintf(out, "(server not reachable yet: %v; still trying)\n", err)
				notPrinted = false
			}
		}
		select {
		case <-pctx.Done():
			return client.RegistrationStateV3{}, errors.New("timed out waiting for the passkey; run lionkey setup again")
		case <-ticker.C:
		}
	}
}

// buildGenesisEntry builds the genesis trust-log entry for a new vault.
func buildGenesisEntry(device client.Device, keys core.DeviceKeys, rp client.RP, reg client.Registration, regChallenge string, created int64) (core.LogEntry, error) {
	_ = keys
	coseSum := sha256.Sum256(reg.COSE)
	text, err := core.BuildCanonical("lionkey-genesis-v1", map[string]string{
		"rp":                     rp.ID,
		"origin":                 rp.Origin,
		"machine":                device.DeviceID,
		"name-sha256":            nameSHA256(device.Name),
		"enc-pub":                device.EncryptionPublic,
		"sign-pub":               device.SigningPublic,
		"passkey-id":             core.EncodeBase64(reg.CredentialID),
		"passkey-cose-sha256":    hex.EncodeToString(coseSum[:]),
		"registration-challenge": regChallenge,
		"created":                strconv.FormatInt(created, 10),
	})
	if err != nil {
		return core.LogEntry{}, err
	}
	return core.LogEntry{Type: "genesis", Text: text, Passkeys: []core.Passkey{{ID: core.EncodeBase64(reg.CredentialID), COSE: core.EncodeBase64(reg.COSE)}}}, nil
}

// validCeremonyID reports whether a ceremony id has an acceptable shape.
func validCeremonyID(id string) bool {
	return regexp.MustCompile(`^[A-Za-z0-9_-]{1,128}$`).MatchString(id)
}

// openBrowser opens the given https link with the platform browser helper.
func openBrowser(ctx context.Context, goos string, deps setupDeps, link string) error {
	if !strings.HasPrefix(link, "https://") {
		return errors.New("refusing to open a non-https link")
	}
	switch goos {
	case "darwin":
		_, err := deps.runCmd(ctx, "open", link)
		return err
	case "windows":
		_, err := deps.runCmd(ctx, "rundll32", "url.dll,FileProtocolHandler", link)
		return err
	default:
		_, err := deps.runCmd(ctx, "xdg-open", link)
		return err
	}
}

// offerRecoveryKit offers to create a recovery kit right after genesis.
func offerRecoveryKit(ctx context.Context, dir string, device client.Device, api string, ts core.TrustState, p humanPrompter, out io.Writer) error {
	later := "加入第二台電腦前要先建立恢復碼：之後在終端機執行 lionkey recovery-kit。"
	if p == nil {
		tellUser(out, later)
		return nil
	}
	// E2E-8 (R1): createRecoveryKit asks T_E8_RECOVERY_CHOICE (later / paper / card) itself.
	_, err := createRecoveryKit(ctx, dir, device, api, ts, p, out, lk3Now())
	if errors.Is(err, errRecoveryLater) || errors.Is(err, errNoHuman) || errors.Is(err, errCancelled) {
		tellUser(out, later)
		return nil
	}
	if err != nil {
		fmt.Fprintf(out, "恢復碼沒有建立：%v\n", err)
		tellUser(out, later)
	}
	return nil
}

// setupExistingV3 handles setup on a machine that is already initialized for v3.
func setupExistingV3(ctx context.Context, dir string, out io.Writer, deps setupDeps, reader *bufio.Reader, yes bool) error {
	state, err := client.NewFileStateStore(dir).Load()
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return err
		}
		state = client.NewEnrollmentState("", false)
	}
	if state.Join != nil && state.Join.CeremonyID != "" {
		p, err := defaultPrompter(reader, out)
		if err != nil {
			return err
		}
		return resumeJoinV3(ctx, dir, out, deps, p)
	}
	ts, _, err := client.LoadTrust(dir, lk3Verifier, lk3Now().UnixMilli())
	if err != nil {
		return err
	}
	device, err := client.NewKeyStore(dir).Load()
	if err != nil {
		return err
	}
	fmt.Fprintf(out, "這台電腦已經設定好 lionkey（%s）。記錄：%s\n", device.Name, client.HeadLabel(ts))
	return registerAITools(ctx, reader, out, deps, yes)
}
