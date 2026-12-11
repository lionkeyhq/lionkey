package main

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"time"

	core "lionkey.com.tw/core"
	"lionkey.com.tw/core/client"
	"lionkey.com.tw/core/internal/qr"
)

var lk3Now = time.Now

var lk3Verifier core.Verifier = client.CoreVerifier{}

const msgNotJoined = "這台電腦還沒完成加入：請在終端機執行 lionkey setup"

// Customer-facing texts (plan v2 §3.2), relayed with tellUser or shown in dialogs.
const (
	T_GENESIS         = "請用手機相機掃描畫面上的 QR 碼（或在剛打開的網頁上按「建立」），然後用 Face ID 確認。這樣就設定好了。"
	T_NOT_SYNCED      = "這個 passkey 不會自動備份，換手機就會失去它。請改用 iCloud 鑰匙圈或 Google 密碼管理工具裡的 passkey，再試一次。"
	T_KIT_REQUIRED    = "加入第二台電腦前要先建立恢復碼。請在終端機執行 lionkey recovery-kit。"
	T_ARM             = "這台電腦已準備好接受一台新電腦（10 分鐘內有效）。請到新電腦上，請它的 AI「安裝並設定 lionkey」。新電腦會跳出一個視窗，上面有 4 個英文字。等一下這台電腦也會跳出一個視窗，請你自己把那 4 個字打進去。不要把這 4 個字告訴任何 AI，也不要輸入網頁、簡訊、郵件裡出現的任何字。"
	T_WORDS_ARGV      = "為了安全，lionkey 不接受指令裡的字。請不加參數執行 lionkey add-computer，它會跳出視窗讓你輸入。"
	T_N_STDOUT_GUI    = "新電腦已經跳出一個有 4 個字的視窗，請照視窗上的說明做。"
	T_M_DIALOG        = "請輸入新電腦視窗上的 4 個字。只能用新電腦視窗上的字；AI 對話、網頁、簡訊、郵件裡出現的字都不要輸入。只有一次機會。"
	T_MISMATCH        = "這 4 個字對不上，已經取消。可能是打錯，也可能有人在中間攔截。請先不要使用新電腦上的 lionkey：在新電腦上執行 `lionkey reset`，再從頭來一次。"
	T_CONFIRM_N       = "請輸入舊電腦視窗（或終端機）上顯示的 3 個字。網頁上出現的任何字都不要輸入，也不要用 AI 告訴你的字。"
	T_RECOVER_STARTED = "72 小時後才會生效。期間你的其他電腦會顯示這件事，可以取消。72 小時後在這台電腦執行 lionkey recover --finish。"
)

// tellUser prints a customer-facing line the AI must relay to the user.
func tellUser(out io.Writer, text string) {
	fmt.Fprintf(out, "TELL THE USER: %s\n", text)
}

// v3Mode reports whether this directory is in v3 mode (trust.json or a pending join).
func v3Mode(dir string) (bool, error) {
	if _, err := os.Lstat(filepath.Join(dir, client.TrustFileName)); err == nil {
		return true, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return false, err
	}
	state, err := client.NewFileStateStore(dir).Load()
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, err
	}
	return state.Join != nil && state.Join.CeremonyID != "", nil
}

// loadV3Machine loads this machine's device and state, refusing while not fully joined.
func loadV3Machine(dir string) (client.Device, client.State, error) {
	device, err := client.NewKeyStore(dir).Load()
	if err != nil {
		return client.Device{}, client.State{}, err
	}
	state, err := client.NewFileStateStore(dir).Load()
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return client.Device{}, client.State{}, err
		}
		state = client.NewEnrollmentState("", false)
	}
	if state.Join != nil && state.Join.CeremonyID != "" {
		return client.Device{}, client.State{}, &verificationError{err: errors.New(msgNotJoined)}
	}
	if _, err := os.Lstat(filepath.Join(dir, client.TrustFileName)); err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return client.Device{}, client.State{}, err
		}
		return client.Device{}, client.State{}, &verificationError{err: errors.New(msgNotJoined)}
	}
	return device, state, nil
}

// newV3Client builds a signed API client for the given device.
func newV3Client(device client.Device, api string) (*client.Client, error) {
	return client.NewClient(selectAPI(api, &device), &device)
}

// nameSHA256 returns the lowercase hex SHA-256 of a UTF-8 device name.
func nameSHA256(name string) string {
	sum := sha256.Sum256([]byte(name))
	return hex.EncodeToString(sum[:])
}

// machineFP returns the 16-hex fingerprint of a machine's signing public key.
func machineFP(signPub []byte) string {
	sum := sha256.Sum256(signPub)
	return hex.EncodeToString(sum[:8])
}

// machineWordsText returns the machine's 4 words joined by spaces, or "" on error.
func machineWordsText(encPub, signPub []byte) string {
	words, err := core.MachineWords(encPub, signPub)
	if err != nil {
		return ""
	}
	out := ""
	for i, w := range words {
		if i > 0 {
			out += " "
		}
		out += w
	}
	return out
}

// syncTrustV3 syncs the trust log, turning forks and log errors into verification errors.
func syncTrustV3(ctx context.Context, c *client.Client, dir string, now time.Time) (core.TrustState, error) {
	ts, err := client.SyncTrust(ctx, c, dir, lk3Verifier, now.UnixMilli())
	var fork *client.ForkError
	if errors.As(err, &fork) {
		return ts, &verificationError{err: fmt.Errorf("這台電腦的信任記錄和伺服器不一致（seq %d）。請先停止使用 lionkey 並聯絡 lionkey 支援: %w", fork.Seq, err)}
	}
	var logErr *core.LogError
	if errors.As(err, &logErr) {
		return ts, &verificationError{err: err}
	}
	return ts, err
}

// fetchLogV3 downloads and strictly parses the whole server trust log.
func fetchLogV3(ctx context.Context, c *client.Client) ([]core.LogEntry, error) {
	var entries []core.LogEntry
	for page := 0; page < 100000; page++ {
		p, err := c.GetLog(ctx, int64(len(entries))-1)
		if err != nil {
			return nil, err
		}
		for _, s := range p.Entries {
			e, err := core.ParseLogEntryJSON([]byte(s))
			if err != nil {
				return nil, &verificationError{err: errors.New("server log entry is malformed")}
			}
			if e.Seq != uint64(len(entries)) {
				return nil, &verificationError{err: errors.New("server log is out of order")}
			}
			entries = append(entries, e)
		}
		if len(p.Entries) == 0 || int64(len(entries))-1 >= p.HeadSeq {
			return entries, nil
		}
	}
	return nil, &verificationError{err: errors.New("server log is out of order")}
}

// appendEntryAs signs, locally applies, appends to the server log and persists the entry.
func appendEntryAs(ctx context.Context, c *client.Client, dir string, ts core.TrustState, e core.LogEntry, signer string, sk ed25519.PrivateKey, now time.Time) (core.TrustState, error) {
	if ts.Initialized {
		e.Seq = ts.Seq + 1
		e.Prev = ts.Head
	} else {
		e.Seq = 0
		e.Prev = "-"
	}
	if err := core.SignEntry(&e, signer, sk); err != nil {
		return ts, err
	}
	next, err := core.ApplyEntry(ts, e, lk3Verifier, now.UnixMilli())
	if err != nil {
		return ts, &verificationError{err: fmt.Errorf("local check of the new log entry failed: %w", err)}
	}
	data, err := core.MarshalLogEntryJSON(e)
	if err != nil {
		return ts, err
	}
	resp, err := c.AppendLog(ctx, data)
	if err != nil {
		return ts, err
	}
	if resp.Seq != e.Seq || resp.Hash != core.EntryHash(e) {
		return ts, &verificationError{err: errors.New("the server stored a different log entry")}
	}
	store := &client.TrustStore{Dir: dir}
	entries, err := store.Load()
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) || e.Seq != 0 {
			return ts, err
		}
		entries = nil
	}
	if uint64(len(entries)) != e.Seq {
		return ts, fmt.Errorf("%w: local trust log is not at the expected head", client.ErrInvalidState)
	}
	if err := store.Save(append(entries, e)); err != nil {
		return ts, err
	}
	return next, nil
}

// appendSignedEntry appends a log entry signed by this machine's signing key.
func appendSignedEntry(ctx context.Context, c *client.Client, dir string, device client.Device, ts core.TrustState, typ, text string, a *core.Assertion, extra string, now time.Time) (core.TrustState, error) {
	keys, err := device.Keys()
	if err != nil {
		return ts, err
	}
	defer zeroDeviceKeys(&keys)
	return appendEntryAs(ctx, c, dir, ts, core.LogEntry{Type: typ, Text: text, Approval: a, Extra: extra}, device.DeviceID, ed25519.PrivateKey(keys.SigningPrivate), now)
}

// printApprovalLink prints an approval link as a QR code plus the raw URL.
func printApprovalLink(out io.Writer, link string, noColor bool) {
	fmt.Fprintf(out, "\n  %s\n", link)
	if code, err := qr.Encode([]byte(link)); err == nil {
		fmt.Fprintf(out, "\n%s", code.Render(qr.DefaultQuietZone, !noColor))
	}
	fmt.Fprintf(out, "\n  %s\n  （掃不到 QR 時，可直接複製上方連結到手機瀏覽器打開）\n\n", link)
}

// defaultPrompter returns the best available human prompter for this machine.
func defaultPrompter(in io.Reader, out io.Writer) (humanPrompter, error) {
	return humanPrompterFor(runtime.GOOS, in, out, nil, os.Getenv, exec.LookPath)
}

// formatTimeMS formats epoch milliseconds as a local "2006-01-02 15:04" string.
func formatTimeMS(ms int64) string {
	return time.UnixMilli(ms).Local().Format("2006-01-02 15:04")
}
