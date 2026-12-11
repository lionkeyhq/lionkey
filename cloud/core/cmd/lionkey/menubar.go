package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"runtime"
	"syscall"
	"time"
)

const (
	T_E8_DASH_OPENED      = "已在瀏覽器打開 lionkey 儀表板。"
	T_E8_NO_AGENT         = "lionkey 的背景程式沒有在執行。請執行 lionkey setup 重新安裝背景程式。"
	T_E8_OPEN_FAIL        = "打不開瀏覽器。請點選單列的獅子圖示，選「打開儀表板」。"
	T_E8_DASH_UNSUPPORTED = "儀表板目前只支援 macOS"
	menubarPoll           = 30 * time.Second
)

// menubarTitles are the clickable menu entries, in order; the status line and 「結束」 are added by the UI.
var menubarTitles = []string{"打開儀表板", "新增金鑰", "新增電腦", "更新 lionkey"}

// statusUI is the native status-bar item. Run shows it and blocks until the user picks 「結束」 (returns nil) or ctx ends (returns ctx.Err()); onClick(i) is called with the index into titles, possibly on another goroutine. SetStatus may be called from any goroutine.
type statusUI interface {
	Run(ctx context.Context, icon []byte, titles []string, onClick func(i int)) error
	SetStatus(text string)
}

// newStatusUI is set by menubar_darwin.go; nil on other systems.
var newStatusUI func() (statusUI, error)

// ipcAsk is askAgent bound to the state directory.
type ipcAsk func(ctx context.Context, op string, body any) (map[string]any, error)

// menubarDeps carries the collaborators of runMenubarWith.
type menubarDeps struct {
	UI   statusUI
	Ask  ipcAsk
	Poll time.Duration
	Icon []byte
}

// runMenubarWith runs the status item UI, polls status, and services clicks until Run returns.
func runMenubarWith(ctx context.Context, d menubarDeps) error {
	cctx, cancel := context.WithCancel(ctx)
	pollDone := make(chan struct{})
	go func() {
		defer close(pollDone)
		for {
			m, err := d.Ask(cctx, "status", nil)
			if cctx.Err() != nil {
				return
			}
			d.UI.SetStatus(menubarStatusText(m, err))
			select {
			case <-cctx.Done():
				return
			case <-time.After(d.Poll):
			}
		}
	}()
	onClick := func(i int) {
		go func() {
			var op string
			switch i {
			case 0, 1:
				op = "open-dashboard"
			case 2:
				op = "pair-start"
			case 3:
				exe, err := os.Executable()
				if err == nil {
					_ = exec.Command(exe, "update").Start()
				}
				return
			default:
				return
			}
			_, err := d.Ask(cctx, op, nil)
			if err != nil {
				d.UI.SetStatus(menubarStatusText(nil, err))
			}
		}()
	}
	err := d.UI.Run(ctx, d.Icon, menubarTitles, onClick)
	cancel()
	<-pollDone
	return err
}

// menubarStatusText renders the menu-bar status line from a status reply or error.
func menubarStatusText(m map[string]any, err error) string {
	if err != nil {
		var ie *ipcError
		if errors.Is(err, errNoAgent) {
			return "背景程式沒有在執行"
		}
		if errors.As(err, &ie) && ie.Code == "already_pairing" {
			return "正在加入新電腦"
		}
		return "lionkey 暫時無法使用"
	}
	items, waiting, alarms := menubarNumber(m["items"]), menubarNumber(m["waiting"]), menubarNumber(m["alarms"])
	s := fmt.Sprintf("%d 把金鑰", items)
	if waiting > 0 {
		s += fmt.Sprintf(" · %d 件等你處理", waiting)
	}
	if alarms > 0 {
		s += " · 有警告"
	}
	if up, ok := m["update"].(string); ok && up != "" {
		if urgent, _ := m["update_urgent"].(bool); urgent {
			s += " · ⚠️ 緊急安全更新"
		} else {
			s += " · 有新版本"
		}
	}
	if rec, ok := m["recovery"].(string); ok && rec != "" {
		// Neutral wording: a pending recovery may well be the owner's own.
		s = "⚠︎ 有恢復申請待處理：" + rec + "（電腦會跳出視窗，可凍結 7 天）· " + s
	}
	return s
}

// menubarNumber reads a JSON number field, treating missing or non-number values as zero.
func menubarNumber(v any) int64 {
	f, ok := v.(float64)
	if !ok {
		return 0
	}
	return int64(f)
}

// runMenubar is the "lionkey menubar" subcommand: shows the macOS status item.
func runMenubar(args []string, out, errOut io.Writer) error {
	fs := newFlagSet("menubar")
	if err := fs.Parse(args); err != nil {
		return usageError(err)
	}
	if fs.NArg() > 0 {
		return usageError(errors.New("menubar: unexpected argument"))
	}
	if runtime.GOOS != "darwin" || newStatusUI == nil {
		return usageError(errors.New("menubar: 只支援 macOS"))
	}
	dir, err := stateDir()
	if err != nil {
		return err
	}
	ui, err := newStatusUI()
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	ask := func(c context.Context, op string, body any) (map[string]any, error) {
		return askAgent(c, dir, op, body)
	}
	return runMenubarWith(ctx, menubarDeps{UI: ui, Ask: ask, Poll: menubarPoll, Icon: menubarIcon})
}
