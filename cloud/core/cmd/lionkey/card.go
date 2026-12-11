package main

import (
	"context"
	crand "crypto/rand"
	"errors"
	"fmt"
	"io"
	"math/big"
	"os"
	"os/exec"
	"runtime"
	"strings"

	core "lionkey.com.tw/core"
	"lionkey.com.tw/core/client"
)

// cardServer is the part of *client.Client the card flows use (tests substitute a fake).
type cardServer interface {
	CreateCard(ctx context.Context, resetPub string) (client.CardCreatedV3, error)
	EvaluateCard(ctx context.Context, id, blinded string, signed bool, unlockToken ...string) (client.CardEvalV3, error)
	CardSuccess(ctx context.Context, id, nonce, sig string) error
	CardUnlockRequest(ctx context.Context, id string) (client.ApprovalLinkV3, error)
	RevokeCard(ctx context.Context, id string) (client.CardRevokeV3, error)
	ListCards(ctx context.Context) ([]client.CardInfoV3, error)
}

// cardEnv is what card creation needs to know about this vault.
type cardEnv struct {
	srv       cardServer
	vaultID   string
	api       string
	forbidden []string
}

var cardRand io.Reader = crand.Reader

var revealCardFile = func(path string) error {
	if runtime.GOOS != "darwin" {
		return nil
	}
	return exec.Command("/usr/bin/open", "-R", "--", path).Run()
}

const cardFileMax = 8 << 10

var errWrongCardPassword = errors.New("wrong card password")

// showCardPassword refuses the terminal fallback, which could be redirected to a file.
func showCardPassword(ctx context.Context, p humanPrompter, text string) error {
	switch v := p.(type) {
	case *serialPrompter:
		v.mu.Lock()
		defer v.mu.Unlock()
		return showCardPassword(ctx, v.p, text)
	case *macPrompter:
		if v.noGUI {
			return errNoHuman
		}
		escaped := strings.ReplaceAll(text, `\`, `\\`)
		escaped = strings.ReplaceAll(escaped, `"`, `\"`)
		escaped = strings.ReplaceAll(escaped, "\n", `" & return & "`)
		script := `display dialog ("` + escaped + `") with title "` + cardDialogTitle + `" buttons {"我已抄下"} default button "我已抄下"` + "\n"
		out, runErr := v.runStdin(ctx, osascriptPath, []byte(script), "-")
		_, err := v.osaResult(out, runErr)
		return err
	default:
		if !p.HasGUI() {
			return errNoHuman
		}
		return p.Show(ctx, cardDialogTitle, text, "我已抄下")
	}
}

// cardPassword generates and confirms a password before any card is created.
func cardPassword(ctx context.Context, p humanPrompter, forbidden []string) ([]byte, error) {
	var words []string
	var password string
	for attempt := 0; attempt < 128; attempt++ {
		words = make([]string, 6)
		for i := range words {
			n, err := crand.Int(cardRand, big.NewInt(core.WordCount))
			if err != nil {
				return nil, err
			}
			words[i] = core.Word(int(n.Int64()))
		}
		password = strings.Join(words, " ")
		if core.PasswordFloor(password, forbidden) == nil {
			break
		}
		password = ""
	}
	if password == "" {
		return nil, &verificationError{err: errors.New("無法產生恢復卡密碼")}
	}
	message := "請把這組密碼存到手機的密碼 App（iPhone「密碼」App），並與卡片檔案分開保管。忘記密碼就無法使用恢復卡。\n\n" + password
	if err := showCardPassword(ctx, p, message); err != nil {
		return nil, usageError(errors.New("cancelled"))
	}
	first, err := crand.Int(cardRand, big.NewInt(6))
	if err != nil {
		return nil, err
	}
	second, err := crand.Int(cardRand, big.NewInt(5))
	if err != nil {
		return nil, err
	}
	i, j := int(first.Int64()), int(second.Int64())
	if j >= i {
		j++
	}
	prompt := fmt.Sprintf("請輸入密碼的第 %d 個和第 %d 個詞，中間空一格。", i+1, j+1)
	for round := 0; round < 3; round++ {
		answer, err := p.Secret(ctx, cardDialogTitle, prompt)
		if err != nil {
			return nil, usageError(errors.New("cancelled"))
		}
		fields := strings.Fields(string(answer))
		ok := len(fields) == 2 && fields[0] == words[i] && fields[1] == words[j]
		zeroBytes(answer)
		if ok {
			return []byte(password), nil
		}
		_ = p.Show(ctx, cardDialogTitle, "輸入的詞不正確，請查看保存的密碼再試一次。", "好")
	}
	return nil, &verificationError{err: errors.New("密碼確認失敗")}
}

// cardDeriveKey runs the OPRF with the server and derives the card key; it returns the key and the evaluation reply.
func cardDeriveKey(ctx context.Context, srv cardServer, card core.Card, pw []byte, signed bool, unlockToken ...string) ([]byte, client.CardEvalV3, error) {
	rawID, err := core.DecodeBase64(card.Card)
	if err != nil || len(rawID) != 16 {
		return nil, client.CardEvalV3{}, &verificationError{err: errors.New("這不是有效的 lionkey 恢復卡檔案")}
	}
	input, err := core.CardOPRFInput(rawID, pw)
	if err != nil {
		return nil, client.CardEvalV3{}, err
	}
	blind, blinded, err := core.OPRFBlindInput(input, cardRand)
	if err != nil {
		zeroBytes(input)
		return nil, client.CardEvalV3{}, err
	}
	ev, err := srv.EvaluateCard(ctx, card.Card, core.EncodeBase64(blinded), signed, unlockToken...)
	if err != nil {
		zeroBytes(input)
		return nil, client.CardEvalV3{}, err
	}
	evaluated, err := core.DecodeBase64(ev.Evaluated)
	if err != nil {
		zeroBytes(input)
		return nil, client.CardEvalV3{}, err
	}
	out, err := blind.Finalize(evaluated)
	zeroBytes(input)
	if err != nil {
		return nil, ev, err
	}
	key, err := core.CardKey(out, card.Salt, card.Params)
	zeroBytes(out)
	if err != nil {
		return nil, ev, err
	}
	return key, ev, nil
}

// createCardFlow creates a card for the recovery code: password, server card, member evaluation, seal, save, reveal.
func createCardFlow(ctx context.Context, ce cardEnv, code string, p humanPrompter, out io.Writer) (string, error) {
	pw, err := cardPassword(ctx, p, ce.forbidden)
	if err != nil {
		return "", err
	}
	defer zeroBytes(pw)
	seed := make([]byte, 32)
	if _, err := io.ReadFull(cardRand, seed); err != nil {
		return "", err
	}
	resetPub, err := core.CardResetPub(seed)
	if err != nil {
		zeroBytes(seed)
		return "", err
	}
	cc, err := ce.srv.CreateCard(ctx, core.EncodeBase64(resetPub))
	if err != nil {
		zeroBytes(seed)
		return "", err
	}
	salt := make([]byte, 16)
	if _, err := io.ReadFull(cardRand, salt); err != nil {
		zeroBytes(seed)
		return "", err
	}
	card := core.Card{V: 1, Vault: ce.vaultID, Card: cc.CardID, API: ce.api, Created: cc.Created, Salt: salt, Params: core.DefaultCardParams}
	key, _, err := cardDeriveKey(ctx, ce.srv, card, pw, true)
	if err != nil {
		zeroBytes(seed)
		return "", err
	}
	err = core.SealCard(key, &card, core.CardPayload{Code: code, ResetSeed: seed}, cardRand)
	zeroBytes(key)
	if err != nil {
		zeroBytes(seed)
		return "", err
	}
	zeroBytes(seed)
	path, err := p.ChooseSaveFile(ctx, T_E8_CARD_SAVE, T_E8_CARD_DEFAULT_NAME)
	if err != nil {
		return "", usageError(errors.New("cancelled"))
	}
	b, err := card.File()
	if err != nil {
		return "", err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return "", err
	}
	if _, err = f.Write(b); err != nil {
		f.Close()
		return "", err
	}
	if err = f.Chmod(0o600); err != nil {
		f.Close()
		return "", err
	}
	if err = f.Close(); err != nil {
		return "", err
	}
	_ = revealCardFile(path)
	return path, nil
}

// readCardFile reads and parses a card file (at most cardFileMax bytes) and checks it is for this API and, when wantVault != "", this vault.
func readCardFile(path, wantAPI, wantVault string) (core.Card, error) {
	f, err := os.Open(path)
	if err != nil {
		return core.Card{}, &verificationError{err: errors.New("這不是有效的 lionkey 恢復卡檔案")}
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, cardFileMax+1))
	if err != nil || len(b) > cardFileMax {
		return core.Card{}, &verificationError{err: errors.New("這不是有效的 lionkey 恢復卡檔案")}
	}
	card, err := core.ParseCardFile(b)
	if err != nil {
		return core.Card{}, &verificationError{err: errors.New("這不是有效的 lionkey 恢復卡檔案")}
	}
	if card.API != wantAPI {
		return core.Card{}, &verificationError{err: errors.New("這張恢復卡不是這個 lionkey 服務的")}
	}
	if wantVault != "" && card.Vault != wantVault {
		return core.Card{}, &verificationError{err: errors.New("這張恢復卡屬於另一個 lionkey")}
	}
	return card, nil
}

// cardTryUnlock does one counted (unsigned) unlock with pw: payload and server nonce on success, attemptsLeft on a wrong password, other errors unchanged.
func cardTryUnlock(ctx context.Context, srv cardServer, card core.Card, pw []byte, unlockToken ...string) (core.CardPayload, string, int, error) {
	key, ev, err := cardDeriveKey(ctx, srv, card, pw, false, unlockToken...)
	if err != nil {
		return core.CardPayload{}, "", 0, err
	}
	payload, err := core.OpenCard(key, card)
	zeroBytes(key)
	if err != nil {
		return core.CardPayload{}, "", ev.AttemptsLeft, errWrongCardPassword
	}
	return payload, ev.Nonce, ev.AttemptsLeft, nil
}

// cardProveSuccess sends the success proof (resets the server counter) and zeroes nothing it does not own.
func cardProveSuccess(ctx context.Context, srv cardServer, card core.Card, payload core.CardPayload, nonce string) error {
	sig := core.CardSuccessSign(payload.ResetSeed, card.Card, nonce)
	return srv.CardSuccess(ctx, card.Card, nonce, core.EncodeBase64(sig))
}

// testCardFlow re-reads the saved file and does a counted test unlock right after creation (up to 3 tries).
func testCardFlow(ctx context.Context, srv cardServer, path, wantAPI string, p humanPrompter) error {
	card, err := readCardFile(path, wantAPI, "")
	if err != nil {
		return err
	}
	for {
		pw, err := p.Secret(ctx, cardDialogTitle, T_E8_CARD_TEST)
		if err != nil {
			return usageError(errors.New("cancelled"))
		}
		payload, nonce, left, err := cardTryUnlock(ctx, srv, card, pw)
		zeroBytes(pw)
		if errors.Is(err, errWrongCardPassword) {
			if left > 0 {
				_ = p.Show(ctx, cardDialogTitle, fmt.Sprintf(T_E8_CARD_TEST_WRONG, left), "好")
				continue
			}
		} else {
			var locked *client.CardLockedError
			if !errors.As(err, &locked) {
				if err == nil {
					if err := cardProveSuccess(ctx, srv, card, payload, nonce); err != nil {
						zeroBytes(payload.ResetSeed)
						return err
					}
					zeroBytes(payload.ResetSeed)
					return p.Show(ctx, cardDialogTitle, T_E8_CARD_TEST_OK, "好")
				}
				return err
			}
		}
		// Self-revoke is allowed for the creating machine during the creation session (W11); otherwise the
		// server answers with an owner approval and the card stays usable until the owner approves.
		_, _ = srv.RevokeCard(ctx, card.Card)
		_ = p.Show(ctx, cardDialogTitle, T_E8_CARD_TEST_FAIL, "好")
		return &verificationError{err: errors.New("card test failed; the card was revoked")}
	}
}

// unlockCard asks for the card password and returns the recovery code (memory only); it handles lock and Face ID unlock.
func unlockCard(ctx context.Context, srv cardServer, card core.Card, p humanPrompter, out io.Writer) (string, error) {
	left := 3
	var unlockToken string
	for round := 0; round < 12; round++ {
		pw, err := p.Secret(ctx, cardDialogTitle, fmt.Sprintf(T_E8_RECOVER_PW, left))
		if err != nil {
			return "", usageError(errors.New("cancelled"))
		}
		payload, nonce, n, err := cardTryUnlock(ctx, srv, card, pw, unlockToken)
		unlockToken = ""
		zeroBytes(pw)
		if err == nil {
			if err := cardProveSuccess(ctx, srv, card, payload, nonce); err != nil {
				zeroBytes(payload.ResetSeed)
				return "", err
			}
			code := payload.Code
			zeroBytes(payload.ResetSeed)
			return code, nil
		}
		if errors.Is(err, errWrongCardPassword) {
			left = n
			continue
		}
		var locked *client.CardLockedError
		if errors.As(err, &locked) {
			link, err := srv.CardUnlockRequest(ctx, card.Card)
			if err != nil {
				return "", err
			}
			fmt.Fprintln(out, fmt.Sprintf(T_E8_CARD_LOCKED, formatTimeMS(locked.Until)))
			fmt.Fprintln(out, link.URL)
			unlockToken, err = awaitCardUnlockToken(ctx, srv, link.ApprovalID)
			if err != nil {
				return "", err
			}
			left = 3
			continue
		}
		if errors.Is(err, client.ErrCardRevoked) {
			return "", &verificationError{err: errors.New("這張恢復卡已經停用")}
		}
		return "", err
	}
	return "", &verificationError{err: errors.New("恢復卡沒有解開")}
}
