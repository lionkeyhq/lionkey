package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"time"

	"lionkey.com.tw/core/client"
)

const (
	// T_E8_FIRSTRUN is shown when a brand-new install starts genesis setup.
	T_E8_FIRSTRUN = "lionkey 已安裝。接下來會打開網頁，請用手機 Face ID 建立你的 lionkey。"
	// T_E8_FIRSTRUN_JOIN_OR_RECOVER asks how this computer should join.
	T_E8_FIRSTRUN_JOIN_OR_RECOVER = "你的 lionkey 已經有其他電腦。這台電腦要怎麼加入？"
	// T_E8_N_WAIT tells the user to go approve on the old computer.
	T_E8_N_WAIT = "這台新電腦正在等舊電腦。請到已經裝好 lionkey 的那台電腦，點選單列的獅子圖示，選「新增電腦」。"
	// T_E8_BG_NOTICE explains the macOS background-item notification.
	T_E8_BG_NOTICE = "macOS 會通知「已加入背景項目：lionkey」，這是正常的，請不要關掉它。"
	// T_E8_FIRSTRUN_LATER tells the user how to open the dashboard later.
	T_E8_FIRSTRUN_LATER = "之後可以執行 lionkey dashboard 打開儀表板。"
	// T_E8_FIRSTRUN_TIMEOUT reports that waiting for the old computer timed out.
	T_E8_FIRSTRUN_TIMEOUT = "等太久了。請在舊電腦按「新增電腦」之後，再執行一次 lionkey。"
)

// firstRunAction decides what a bare `lionkey` does: "genesis" | "join" | "choose" | "usage".
func firstRunAction(hasDevice bool, args []string, gui, tty bool, vault client.VaultStatusV3) string {
	if len(args) > 0 || hasDevice || (!gui && !tty) {
		return "usage"
	}
	if !vault.Initialized {
		return "genesis"
	}
	if vault.Armed {
		return "join"
	}
	return "choose"
}

// firstRunDeps bundles everything the first-run flow needs.
type firstRunDeps struct {
	HasDevice func() (bool, error)
	GUI, TTY  bool
	Vault     func(ctx context.Context) (client.VaultStatusV3, error)
	Setup     func(ctx context.Context, out io.Writer) error
	Recover   func(ctx context.Context, out io.Writer) error
	Prompter  humanPrompter
	Ask       ipcAsk
	Poll      time.Duration
	Timeout   time.Duration
}

// firstRunWith runs the first-run flow; handled is false when the caller should print the usual usage text.
func firstRunWith(ctx context.Context, d firstRunDeps, out io.Writer) (handled bool, err error) {
	hasDev, err := d.HasDevice()
	if err != nil {
		return true, err
	}
	if firstRunAction(hasDev, nil, d.GUI, d.TTY, client.VaultStatusV3{Initialized: true}) == "usage" {
		return false, nil
	}
	vs, err := d.Vault(ctx)
	if err != nil {
		return true, err
	}
	switch firstRunAction(false, nil, d.GUI, d.TTY, vs) {
	case "genesis":
		tellUser(out, T_E8_FIRSTRUN)
		if err := d.Setup(ctx, out); err != nil {
			return true, err
		}
		return true, afterSetup(ctx, d, out)
	case "join":
		if err := d.Setup(ctx, out); err != nil {
			return true, err
		}
		return true, afterSetup(ctx, d, out)
	case "choose":
		if d.Prompter == nil {
			return true, errNoHuman
		}
		btn, err := d.Prompter.Choice3(ctx, "lionkey", T_E8_FIRSTRUN_JOIN_OR_RECOVER, [3]string{"取消", "用恢復卡或恢復碼救回", "加入（我還有舊電腦）"})
		if err != nil {
			return true, err
		}
		switch btn {
		case "取消":
			return true, errCancelled
		case "用恢復卡或恢復碼救回":
			return true, d.Recover(ctx, out)
		}
		tellUser(out, T_E8_N_WAIT)
		return true, waitForArm(ctx, d, out)
	}
	return false, nil
}

// waitForArm polls the vault until the old computer arms this one.
func waitForArm(ctx context.Context, d firstRunDeps, out io.Writer) error {
	deadline := time.Now().Add(d.Timeout)
	for {
		vs, err := d.Vault(ctx)
		if err == nil && vs.Armed {
			if err := d.Setup(ctx, out); err != nil {
				return err
			}
			return afterSetup(ctx, d, out)
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if time.Now().After(deadline) {
			tellUser(out, T_E8_FIRSTRUN_TIMEOUT)
			return errors.New("first run: the old computer did not start adding a computer")
		}
		t := time.NewTimer(d.Poll)
		select {
		case <-ctx.Done():
			t.Stop()
			return ctx.Err()
		case <-t.C:
		}
	}
}

// afterSetup opens the dashboard after setup; on failure it just tells the user how to open it later.
func afterSetup(ctx context.Context, d firstRunDeps, out io.Writer) error {
	for i := 0; i < 5; i++ {
		if i > 0 {
			t := time.NewTimer(d.Poll)
			select {
			case <-ctx.Done():
				t.Stop()
			case <-t.C:
			}
		}
		if _, err := d.Ask(ctx, "open-dashboard", nil); err == nil {
			fmt.Fprintln(out, T_E8_DASH_OPENED)
			return nil
		}
	}
	fmt.Fprintln(out, T_E8_FIRSTRUN_LATER)
	return nil
}

// installServicesFor installs the stable copy (darwin, when the npm shim
// verified this binary) and both LaunchAgents; other systems get only the
// agent service.
func installServicesFor(ctx context.Context, deps setupDeps, goos, exe string, uid int, getenv func(string) string, out io.Writer) error {
	if goos == "darwin" {
		tellUser(out, T_E8_BG_NOTICE)
		if sha := getenv("LIONKEY_SHIM_VERIFIED"); sha != "" {
			link, err := installStableCopy(exe, deps.home, version, sha)
			if err != nil {
				return err
			}
			exe = link
		}
		if err := installAgentService(ctx, deps, goos, exe, uid, out); err != nil {
			return err
		}
		return installMenubarService(ctx, deps, goos, exe, uid, out)
	}
	return installAgentService(ctx, deps, goos, exe, uid, out)
}
