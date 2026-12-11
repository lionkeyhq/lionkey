package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	core "lionkey.com.tw/core"
	"lionkey.com.tw/core/client"
)

var errBadAgentExe = errors.New("lionkey: 無法安裝背景程式：執行檔路徑不支援")

// agentService is what installAgentService writes and runs for one OS.
type agentService struct {
	Path     string // file to write ("" when nothing is written, windows)
	Content  string
	Commands [][]string // each: name then args, run in order through deps.runCmd
	Note     string     // one line printed after a successful install
}

// checkAgentExe refuses executable paths we cannot safely put into a service file.
func checkAgentExe(goos, exe string) error {
	abs := filepath.IsAbs(exe)
	if goos == "windows" {
		drive := len(exe) >= 3 && exe[1] == ':' && exe[2] == '\\' &&
			((exe[0] >= 'A' && exe[0] <= 'Z') || (exe[0] >= 'a' && exe[0] <= 'z'))
		abs = abs || drive
	}
	if !abs {
		return errBadAgentExe
	}
	for _, r := range exe {
		if r < 0x20 {
			return errBadAgentExe
		}
		switch r {
		case '"', '%', '$', '<', '>', '&', '\'':
			return errBadAgentExe
		}
		if goos != "windows" && r == '\\' {
			return errBadAgentExe
		}
	}
	return nil
}

// agentServiceFor builds the background-agent service for goos. uid 0 means root.
func agentServiceFor(goos, home, exe string, uid int) (agentService, error) {
	if err := checkAgentExe(goos, exe); err != nil {
		return agentService{}, err
	}
	switch goos {
	case "darwin":
		if uid == 0 {
			return agentService{}, errors.New("lionkey: macOS 的背景程式要裝在你自己的帳號下，請不要用 sudo 執行 lionkey setup")
		}
		path := filepath.Join(home, "Library", "LaunchAgents", "tw.com.lionkey.agent.plist")
		logPath := filepath.Join(home, "Library", "Logs", "lionkey", "agent.log")
		content := `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>tw.com.lionkey.agent</string>
  <key>ProgramArguments</key>
  <array>
    <string>` + exe + `</string>
    <string>agent</string>
  </array>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <true/>
  <key>ThrottleInterval</key>
  <integer>20</integer>
  <key>ProcessType</key>
  <string>Interactive</string>
  <key>LimitLoadToSessionType</key>
  <string>Aqua</string>
  <key>StandardOutPath</key>
  <string>` + logPath + `</string>
  <key>StandardErrorPath</key>
  <string>` + logPath + `</string>
</dict>
</plist>
`
		return agentService{
			Path:    path,
			Content: content,
			Commands: [][]string{
				{"launchctl", "bootout", fmt.Sprintf("gui/%d/tw.com.lionkey.agent", uid)},
				{"launchctl", "bootstrap", fmt.Sprintf("gui/%d", uid), path},
			},
			Note: "背景程式已安裝（登入後自動執行，可以跳出 lionkey 視窗）。",
		}, nil
	case "linux":
		unit := "[Unit]\nDescription=lionkey background agent\nAfter=network-online.target\n\n[Service]\nExecStart=" + systemdExe(exe) + " agent\nRestart=always\nRestartSec=20\n\n[Install]\nWantedBy="
		note := "背景程式已安裝（systemd 使用者服務）。Linux 背景程式不能跳出視窗：加電腦時請讓 lionkey add-computer 在前景跑完。"
		if uid == 0 {
			return agentService{
				Path:     "/etc/systemd/system/lionkey-agent.service",
				Content:  unit + "multi-user.target\n",
				Commands: [][]string{{"systemctl", "daemon-reload"}, {"systemctl", "enable", "--now", "lionkey-agent.service"}},
				Note:     note,
			}, nil
		}
		return agentService{
			Path:     filepath.Join(home, ".config", "systemd", "user", "lionkey-agent.service"),
			Content:  unit + "default.target\n",
			Commands: [][]string{{"systemctl", "--user", "daemon-reload"}, {"systemctl", "--user", "enable", "--now", "lionkey-agent.service"}},
			Note:     note,
		}, nil
	case "windows":
		return agentService{
			Commands: [][]string{{"schtasks", "/Create", "/SC", "ONLOGON", "/TN", "lionkey-agent", "/TR", "\"" + exe + "\" agent", "/F"}},
			Note:     "背景程式已安裝（登入時自動執行）。",
		}, nil
	}
	return agentService{}, errors.New("lionkey: 這個作業系統還不能自動安裝背景程式，請自己執行 lionkey agent")
}

// installAgentService writes the service file (dirs 0700, file 0644; on darwin also creates
// home/Library/Logs/lionkey 0700) and runs its commands through deps.runCmd. The first command
// on darwin (bootout) may fail (not loaded yet); any other failing command returns an error
// that includes the command name and its trimmed output. Prints svc.Note on success.
func installAgentService(ctx context.Context, deps setupDeps, goos, exe string, uid int, out io.Writer) error {
	svc, err := agentServiceFor(goos, deps.home, exe, uid)
	if err != nil {
		return err
	}
	if goos == "darwin" {
		if err := os.MkdirAll(filepath.Join(deps.home, "Library", "Logs", "lionkey"), 0o700); err != nil {
			return err
		}
	}
	if svc.Path != "" {
		if err := os.MkdirAll(filepath.Dir(svc.Path), 0o700); err != nil {
			return err
		}
		if err := os.WriteFile(svc.Path, []byte(svc.Content), 0o644); err != nil {
			return err
		}
	}
	for i, argv := range svc.Commands {
		stdout, err := deps.runCmd(ctx, argv[0], argv[1:]...)
		if err != nil {
			if goos == "darwin" && i == 0 {
				// bootout 失敗通常代表服務還沒載入，可以忽略。
				continue
			}
			return fmt.Errorf("%s: %s: %w", argv[0], strings.TrimSpace(string(stdout)), err)
		}
	}
	tellUser(out, svc.Note)
	return nil
}

func runWhoami(args []string, out io.Writer) error {
	if len(args) != 0 {
		return usageError(errors.New("usage: lionkey whoami"))
	}
	dir, err := stateDir()
	if err != nil {
		return err
	}
	return whoami(dir, out, lk3Now())
}

// whoami prints this computer's identity and the local trust log head.
func whoami(dir string, out io.Writer, now time.Time) error {
	device, _, err := loadV3Machine(dir)
	if err != nil {
		return err
	}
	ts, _, err := client.LoadTrust(dir, lk3Verifier, now.UnixMilli())
	if err != nil {
		return &verificationError{err}
	}
	signPub, err := core.DecodeBase64(device.SigningPublic)
	if err != nil {
		return &verificationError{err}
	}
	encPub, err := core.DecodeBase64(device.EncryptionPublic)
	if err != nil {
		return &verificationError{err}
	}
	fmt.Fprintf(out, "名稱：%s\n", device.Name)
	fmt.Fprintf(out, "電腦 ID：%s\n", device.DeviceID)
	fmt.Fprintf(out, "指紋：%s\n", machineFP(signPub))
	fmt.Fprintf(out, "辨識字：%s\n", machineWordsText(encPub, signPub))
	vault := ts.VaultID
	if len(vault) > 16 {
		vault = vault[:16]
	}
	fmt.Fprintf(out, "保險箱：%s\n", vault)
	fmt.Fprintf(out, "紀錄：%s\n", client.HeadLabel(ts))
	return nil
}

func runStatusV3(args []string, out io.Writer) error {
	fs := newFlagSet("status")
	api := fs.String("api", "", "")
	if err := fs.Parse(args); err != nil {
		return usageError(err)
	}
	if fs.NArg() != 0 {
		return usageError(errors.New("usage: lionkey status"))
	}
	dir, err := stateDir()
	if err != nil {
		return err
	}
	device, _, err := loadV3Machine(dir)
	if err != nil {
		return err
	}
	ctx := context.Background()
	return statusV3(ctx, dir, device, *api, out, lk3Now(), listLabelsV3)
}

// statusV3 prints the v3 status: identity, log head, members, pending recovery, kit reminder,
// keys needing approval.
func statusV3(ctx context.Context, dir string, device client.Device, api string, out io.Writer, now time.Time, labels func(api string) ([]string, []string, error)) error {
	c, err := newV3Client(device, api)
	if err != nil {
		return err
	}
	online := true
	ts, err := syncTrustV3(ctx, c, dir, now)
	var verr *verificationError
	if errors.As(err, &verr) {
		// A fork or an entry this computer refuses is an alarm, not "offline": never fall back to the local log.
		return err
	}
	if err != nil {
		fmt.Fprintf(out, "伺服器：無法連線（%v），以下是這台電腦的紀錄\n", err)
		online = false
		ts, _, err = client.LoadTrust(dir, lk3Verifier, now.UnixMilli())
		if err != nil {
			return &verificationError{err}
		}
	}
	signPub, err := core.DecodeBase64(device.SigningPublic)
	if err != nil {
		return &verificationError{err}
	}
	encPub, err := core.DecodeBase64(device.EncryptionPublic)
	if err != nil {
		return &verificationError{err}
	}
	fmt.Fprintf(out, "這台電腦：%s（%s）\n", device.Name, machineWordsText(encPub, signPub))
	fmt.Fprintf(out, "紀錄：%s\n", client.HeadLabel(ts))
	var cloudStatuses map[string]string
	if online {
		if statuses, statusErr := c.DeviceStatuses(ctx); statusErr == nil {
			cloudStatuses = deviceStatusMap(statuses)
		}
	}
	fmt.Fprintln(out, "電腦：")
	type memberRow struct {
		seq uint64
		id  string
		m   *core.Machine
	}
	rows := make([]memberRow, 0, len(ts.Machines))
	for id, m := range ts.Machines {
		rows = append(rows, memberRow{m.AddedSeq, id, m})
	}
	sort.Slice(rows, func(i, j int) bool {
		if rows[i].seq != rows[j].seq {
			return rows[i].seq < rows[j].seq
		}
		return rows[i].id < rows[j].id
	})
	for _, r := range rows {
		m := r.m
		status := "使用中"
		if _, active := ts.Active(m.ID, now.UnixMilli()); !active {
			switch {
			case m.Revoked:
				status = "已移除"
			case recoveryCancelledFor(ts, m.ID):
				status = "恢復已取消"
			default:
				status = "等待恢復生效"
			}
		}
		status = machineStatusText(status, m.ID, cloudStatuses)
		if m.ID == device.DeviceID {
			status += "（這台）"
		}
		fmt.Fprintf(out, "  - %s  指紋 %s  %s\n", machineWordsText(m.EncPub, m.SignPub), machineFP(m.SignPub), status)
	}
	if r, ok := ts.PendingRecovery(now.UnixMilli()); ok {
		name := r.Machine
		if m := ts.Machines[r.Machine]; m != nil {
			name = machineWordsText(m.EncPub, m.SignPub)
		}
		tellUser(out, fmt.Sprintf("有人在 %s 用恢復碼加入電腦「%s」，將在 %s 生效。如果不是你，你的電腦會跳出視窗可以「凍結 7 天」；要永久取消，請用手機核准。", formatTimeMS(r.Issued), name, formatTimeMS(r.Effective)))
	}
	if len(ts.RecoveryPub) == 0 {
		tellUser(out, "還沒有建立恢復碼。手機和電腦都不見時只有它能救回金鑰；加入第二台電腦前也一定要有。請在終端機執行 lionkey recovery-kit。")
	}
	if online {
		usable, needs, lerr := labels(api)
		if lerr != nil {
			fmt.Fprintf(out, "金鑰：無法讀取（%v）\n", lerr)
		} else {
			if len(usable) == 0 {
				fmt.Fprintln(out, "可以用的金鑰：（沒有）")
			} else {
				fmt.Fprintf(out, "可以用的金鑰：%s\n", strings.Join(usable, ", "))
			}
			if len(needs) > 0 {
				fmt.Fprintf(out, "需要主人核准的金鑰：%s\n", strings.Join(needs, ", "))
				tellUser(out, "有金鑰需要你核准才能在這台電腦使用。請 AI 用 request_key 要求，或執行 lionkey allow。")
			}
		}
	}
	return nil
}

// normalizeWordText lower-cases s and splits on spaces and dashes so that a
// user-typed word list can be compared with machineWordsText output.
func normalizeWordText(s string) string {
	return strings.Join(strings.FieldsFunc(strings.ToLower(s), func(r rune) bool {
		return r == ' ' || r == '-'
	}), " ")
}

func runRemoveComputer(args []string, out io.Writer) error {
	fs := newFlagSet("remove-computer")
	api := fs.String("api", "", "")
	if err := fs.Parse(args); err != nil {
		return usageError(err)
	}
	if fs.NArg() != 1 {
		return usageError(errors.New("usage: lionkey remove-computer <名稱|電腦 ID|指紋|4 個辨識字>"))
	}
	dir, err := stateDir()
	if err != nil {
		return err
	}
	device, _, err := loadV3Machine(dir)
	if err != nil {
		return err
	}
	ctx := context.Background()
	return removeComputer(ctx, dir, device, *api, fs.Arg(0), out, lk3Now(), os.Getenv("NO_COLOR") != "")
}

// removeComputer asks the owner (one Face ID) to remove a member computer.
func removeComputer(ctx context.Context, dir string, device client.Device, api, who string, out io.Writer, now time.Time, noColor bool) error {
	c, err := newV3Client(device, api)
	if err != nil {
		return err
	}
	ts, err := syncTrustV3(ctx, c, dir, now)
	if err != nil {
		return err
	}
	whoWords := normalizeWordText(who)
	var matches []*core.Machine
	for _, m := range ts.Machines {
		if _, ok := ts.Active(m.ID, now.UnixMilli()); !ok {
			continue
		}
		if who == m.ID ||
			strings.ToLower(who) == machineFP(m.SignPub) ||
			whoWords == machineWordsText(m.EncPub, m.SignPub) ||
			nameSHA256(who) == m.NameSHA256 {
			matches = append(matches, m)
		}
	}
	if len(matches) == 0 {
		return usageError(errors.New("找不到這台電腦：" + who + "。請用 lionkey status 查看電腦清單"))
	}
	if len(matches) > 1 {
		return usageError(errors.New("有好幾台電腦符合，請改用指紋或電腦 ID"))
	}
	m := matches[0]
	if m.ID == device.DeviceID {
		return usageError(errors.New("不能在這台電腦移除自己，請到另一台電腦執行"))
	}
	resp, err := c.RequestApproval(ctx, client.ApprovalRequestV3{Kind: "revoke-machine", TargetID: m.ID})
	if err != nil {
		return err
	}
	p, err := defaultPrompter(os.Stdin, out)
	if err != nil {
		return cancelLocalApproval(c, resp.ApprovalID, err)
	}
	targetName := "名稱未知，辨識字：" + machineWordsText(m.EncPub, m.SignPub)
	if nameSHA256(who) == m.NameSHA256 {
		targetName = who + "（辨識字：" + machineWordsText(m.EncPub, m.SignPub) + "）"
	}
	req := localApproval{LocalApprovalRequest: core.LocalApprovalRequest{Kind: "revoke-machine", TargetID: m.ID}, ApprovalID: resp.ApprovalID, TargetName: targetName}
	if err := presentLocalApproval(ctx, dir, p, req, now); err != nil {
		return cancelLocalApproval(c, resp.ApprovalID, err)
	}
	tellUser(out, fmt.Sprintf("請用手機打開下面的連結（或掃 QR 碼），確認要移除電腦（辨識字：%s），再用 Face ID 同意。移除後，請到各服務重新產生那台電腦用過的金鑰。", machineWordsText(m.EncPub, m.SignPub)))
	printApprovalLink(out, resp.URL, noColor)
	fmt.Fprintln(out, resp.URL)
	return nil
}

func runReset(args []string, in io.Reader, out io.Writer) error {
	if len(args) != 0 {
		return usageError(errors.New("lionkey reset 一定要你本人在視窗或終端機確認，不接受參數"))
	}
	dir, err := stateDir()
	if err != nil {
		return err
	}
	p, err := defaultPrompter(in, out)
	if err != nil {
		return err
	}
	return resetLocal(context.Background(), dir, p, out, client.NewKeyStore(dir))
}

// resetLocal deletes this computer's lionkey identity and trust log after a human "yes".
func resetLocal(ctx context.Context, dir string, p humanPrompter, out io.Writer, store client.KeyStore) error {
	yes, err := p.YesNo(ctx, "lionkey 警告", "要清除這台電腦上的 lionkey 嗎？這會刪除這台電腦的身分和信任紀錄（device.json、state.json、trust.json），這台電腦上的金鑰也會無法再使用。其他電腦不受影響。", "清除", "取消")
	if err != nil {
		if errors.Is(err, errNoHuman) {
			return &verificationError{err: errors.New("lionkey reset 需要你本人在視窗或終端機確認")}
		}
		if errors.Is(err, errCancelled) {
			fmt.Fprintln(out, "沒有清除。")
			return nil
		}
		return err
	}
	if !yes {
		fmt.Fprintln(out, "沒有清除。")
		return nil
	}
	for _, name := range []string{client.DeviceFileName, client.StateFileName, client.TrustFileName, "ceremony.lock"} {
		if err := os.Remove(filepath.Join(dir, name)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	if ks, ok := store.(*client.KeychainKeyStore); ok {
		if err := ks.Delete(); err != nil {
			return err
		}
	}
	tellUser(out, "已清除這台電腦的 lionkey。要重新開始請執行 lionkey setup。")
	return nil
}

// recoveryCancelledFor reports whether machine id was added by a recovery that was cancelled.
func recoveryCancelledFor(ts core.TrustState, id string) bool {
	for _, r := range ts.Recoveries {
		if r != nil && r.Machine == id && r.Cancelled {
			return true
		}
	}
	return false
}

// systemdExe quotes an executable path for ExecStart when it contains spaces.
func systemdExe(exe string) string {
	if strings.Contains(exe, " ") {
		return `"` + exe + `"`
	}
	return exe
}

func deviceStatusMap(rows []client.DeviceStatusV3) map[string]string {
	statuses := make(map[string]string, len(rows))
	for _, row := range rows {
		statuses[row.ID] = row.Status
	}
	return statuses
}

func machineStatusText(status, id string, cloudStatuses map[string]string) string {
	// The signed trust log is authoritative; the cloud status is only shown as a hint.
	if status == "使用中" && cloudStatuses != nil && cloudStatuses[id] == "active-unconfirmed" {
		status = "等待新電腦確認"
	}
	if status == "使用中" && cloudStatuses != nil && cloudStatuses[id] == "revoked" {
		status = "使用中（雲端顯示配對確認失敗、已自行退出；建議執行 lionkey remove-computer 正式撤銷）"
	}
	if cloudStatuses == nil {
		status += "（未能向雲端確認狀態）"
	}
	return status
}
