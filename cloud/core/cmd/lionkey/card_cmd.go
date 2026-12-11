package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"strings"

	"lionkey.com.tw/core"
	"lionkey.com.tw/core/client"
)

const (
	T_E8_RECOVERY_CHOICE    = "最後一步：設定救回方式。手機和電腦都不見時，要靠它救回你的金鑰。「稍後」也可以，但加第二台電腦前一定要設定。"
	T_E8_RECOVER_CHOICE     = "要用什麼救回你的金鑰？"
	T_E8_RECOVER_PICK       = "選擇你的恢復卡檔案（檔名結尾是 .lionkey）"
	T_E8_CARD_CREATE_SOURCE = "要用什麼建立新的恢復卡？需要你現有的紙本恢復碼，或另一張恢復卡。"
)

var errRecoveryLater = errors.New("recovery setup postponed")

// cardAPIFor returns the API identity pinned in cards for an API base URL; tests replace it.
var cardAPIFor = func(base string) string { return strings.TrimRight(base, "/") }

// newCardServer returns the card server for a client; tests replace it.
var newCardServer = func(c *client.Client) cardServer { return c }

// chooseRecoveryKind asks the person which recovery method to set up now.
func chooseRecoveryKind(ctx context.Context, p humanPrompter) (string, error) {
	choice, err := p.Choice3(ctx, cardDialogTitle, T_E8_RECOVERY_CHOICE, [3]string{"稍後", "紙本恢復碼", "恢復卡（推薦）"})
	if err != nil {
		if errors.Is(err, errCancelled) {
			return "", errRecoveryLater
		}
		return "", err
	}
	switch choice {
	case "紙本恢復碼":
		return "paper", nil
	case "恢復卡（推薦）":
		return "card", nil
	default:
		return "", errRecoveryLater
	}
}

// codeMatchesVault derives keys from code and reports whether they equal the vault's recovery keys.
func codeMatchesVault(code string, ts core.TrustState) bool {
	keys, err := core.DeriveRecoveryKeys(code, ts.RecoverySalt)
	if err != nil {
		return false
	}
	match := bytes.Equal(keys.EncPub, ts.RecoveryPub) && bytes.Equal(keys.SignPub, ts.RecoverySignPub)
	keys.Zero()
	return match
}

// askPaperCode asks for the paper recovery code up to 3 times and returns it only when it matches the vault.
func askPaperCode(ctx context.Context, p humanPrompter, ts core.TrustState) (string, error) {
	for i := 0; i < 3; i++ {
		b, err := p.Secret(ctx, "lionkey 恢復", "請輸入你的 lionkey 恢復碼（只在這個視窗輸入；不要貼到網頁或 AI 對話）")
		if err != nil {
			return "", usageError(errors.New("cancelled"))
		}
		code := strings.TrimSpace(string(b))
		zeroBytes(b)
		if codeMatchesVault(code, ts) {
			return code, nil
		}
	}
	return "", &verificationError{err: errors.New("恢復碼不對")}
}

// obtainRecoveryCode asks the person for paper code or card file and returns a matching recovery code.
func obtainRecoveryCode(ctx context.Context, p humanPrompter, out io.Writer, srv cardServer, api string, ts core.TrustState, prompt string) (string, error) {
	choice, err := p.Choice3(ctx, cardDialogTitle, prompt, [3]string{"取消", "紙本恢復碼", "恢復卡檔案"})
	if err != nil {
		return "", usageError(errors.New("cancelled"))
	}
	switch choice {
	case "紙本恢復碼":
		return askPaperCode(ctx, p, ts)
	case "恢復卡檔案":
		path, err := p.ChooseFile(ctx, T_E8_RECOVER_PICK)
		if err != nil {
			return "", usageError(errors.New("cancelled"))
		}
		card, err := readCardFile(path, api, ts.VaultID)
		if err != nil {
			return "", err
		}
		code, err := unlockCard(ctx, srv, card, p, out)
		if err != nil {
			return "", err
		}
		if !codeMatchesVault(code, ts) {
			return "", &verificationError{err: errors.New("恢復卡裡的恢復碼和這個 lionkey 不符")}
		}
		return code, nil
	default:
		return "", usageError(errors.New("cancelled"))
	}
}

// obtainRecoveryKeys asks for a recovery code and returns the derived recovery keys.
func obtainRecoveryKeys(ctx context.Context, p humanPrompter, out io.Writer, srv cardServer, api string, ts core.TrustState) (core.RecoveryKeys, error) {
	var keys core.RecoveryKeys
	code, err := obtainRecoveryCode(ctx, p, out, srv, api, ts, T_E8_RECOVER_CHOICE)
	if err != nil {
		return keys, err
	}
	keys, err = core.DeriveRecoveryKeys(code, ts.RecoverySalt)
	if err != nil {
		return core.RecoveryKeys{}, err
	}
	return keys, nil
}

// runRecoveryCard implements `lionkey recovery-card <create|test|revoke> [--api URL]`.
func runRecoveryCard(args []string, in io.Reader, out io.Writer) error {
	ctx := context.Background()
	args = moveKnownFlagsFirst(args, map[string]bool{"--api": true})
	fs := newFlagSet("recovery-card")
	apiFlag := fs.String("api", "", "")
	if err := fs.Parse(args); err != nil {
		return usageError(err)
	}
	if fs.NArg() != 1 {
		return usageError(errors.New("usage: lionkey recovery-card <create|test|revoke>"))
	}
	action := fs.Arg(0)
	if action != "create" && action != "test" && action != "revoke" {
		return usageError(errors.New("usage: lionkey recovery-card <create|test|revoke>"))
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
	c, err := newV3Client(device, *apiFlag)
	if err != nil {
		return err
	}
	ts, err := syncTrustV3(ctx, c, dir, lk3Now())
	if err != nil {
		return err
	}
	ts.RecoverySalt, ts.RecoveryPub, ts.RecoverySignPub = ts.EffectiveRecovery(lk3Now().UnixMilli())
	srv := newCardServer(c)
	base := cardAPIFor(selectAPI(*apiFlag, &device))
	switch action {
	case "create":
		return runCardCreate(ctx, p, out, srv, base, ts, device)
	case "test":
		return runCardTest(ctx, p, out, srv, base, ts)
	default:
		return runCardRevoke(ctx, p, out, srv)
	}
}

// runCardCreate builds and tests a new recovery card using an existing recovery source.
func runCardCreate(ctx context.Context, p humanPrompter, out io.Writer, srv cardServer, base string, ts core.TrustState, device client.Device) error {
	if len(ts.RecoveryPub) == 0 {
		tellUser(out, "還沒有恢復碼：請先執行 lionkey recovery-kit。")
		return usageError(errors.New("no recovery kit"))
	}
	code, err := obtainRecoveryCode(ctx, p, out, srv, base, ts, T_E8_CARD_CREATE_SOURCE)
	if err != nil {
		return err
	}
	path, err := createCardFlow(ctx, cardEnv{srv: srv, vaultID: ts.VaultID, api: base, forbidden: []string{device.Name}}, code, p, out)
	if err != nil {
		return err
	}
	if err := testCardFlow(ctx, srv, path, base, p); err != nil {
		return err
	}
	tellUser(out, "恢復卡已建立並測試成功。")
	return nil
}

// runCardTest verifies that a chosen recovery card file still unlocks against this machine.
func runCardTest(ctx context.Context, p humanPrompter, out io.Writer, srv cardServer, base string, ts core.TrustState) error {
	path, err := p.ChooseFile(ctx, T_E8_RECOVER_PICK)
	if err != nil {
		return usageError(errors.New("cancelled"))
	}
	card, err := readCardFile(path, base, ts.VaultID)
	if err != nil {
		return err
	}
	code, err := unlockCard(ctx, srv, card, p, out)
	if err != nil {
		return err
	}
	if !codeMatchesVault(code, ts) {
		return &verificationError{err: errors.New("恢復卡裡的恢復碼和這個 lionkey 不符")}
	}
	return p.Show(ctx, cardDialogTitle, T_E8_CARD_TEST_OK, "好")
}

// runCardRevoke revokes an active recovery card after asking the person which one.
func runCardRevoke(ctx context.Context, p humanPrompter, out io.Writer, srv cardServer) error {
	cards, err := srv.ListCards(ctx)
	if err != nil {
		return err
	}
	var active []client.CardInfoV3
	for _, ci := range cards {
		if ci.RevokedAt == nil {
			active = append(active, ci)
		}
	}
	if len(active) == 0 {
		tellUser(out, "沒有可以停用的恢復卡。")
		return nil
	}
	chosen := active[0]
	if len(active) > 1 {
		var items []string
		for _, ci := range active {
			id := ci.CardID
			if len(id) > 6 {
				id = id[:6]
			}
			items = append(items, "建立於 "+formatTimeMS(ci.Created)+"（"+id+"）")
		}
		pick, err := p.Choose(ctx, cardDialogTitle, "要停用哪一張恢復卡？", items, "選這張", "取消")
		if err != nil {
			return usageError(errors.New("cancelled"))
		}
		found := false
		for i, s := range items {
			if s == pick {
				chosen = active[i]
				found = true
				break
			}
		}
		if !found {
			return usageError(errors.New("cancelled"))
		}
	}
	ok, err := p.YesNo(ctx, cardDialogTitle, T_E8_CARD_REVOKE, "停用", "取消")
	if err != nil || !ok {
		return usageError(errors.New("cancelled"))
	}
	r, err := srv.RevokeCard(ctx, chosen.CardID)
	if err != nil {
		return err
	}
	if r.OK {
		tellUser(out, "這張恢復卡已經停用。")
		return nil
	}
	tellUser(out, "請用手機打開下面的連結，用 Face ID 同意停用這張恢復卡。")
	printApprovalLink(out, r.URL, false)
	return nil
}
