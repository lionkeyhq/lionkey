package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// menubarPlist is the menu-bar LaunchAgent plist template; EXE and LOG are substituted.
const menubarPlist = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>tw.com.lionkey.menubar</string>
  <key>ProgramArguments</key>
  <array>
    <string>EXE</string>
    <string>menubar</string>
  </array>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <dict>
    <key>SuccessfulExit</key>
    <false/>
  </dict>
  <key>ThrottleInterval</key>
  <integer>20</integer>
  <key>ProcessType</key>
  <string>Interactive</string>
  <key>LimitLoadToSessionType</key>
  <string>Aqua</string>
  <key>StandardOutPath</key>
  <string>LOG</string>
  <key>StandardErrorPath</key>
  <string>LOG</string>
</dict>
</plist>
`

// menubarServiceFor builds the menu-bar LaunchAgent for macOS (Label tw.com.lionkey.menubar).
func menubarServiceFor(goos, home, exe string, uid int) (agentService, error) {
	if err := checkAgentExe(goos, exe); err != nil {
		return agentService{}, err
	}
	if goos != "darwin" {
		return agentService{}, errors.New("menubar: 只支援 macOS")
	}
	if uid == 0 {
		return agentService{}, errors.New("macOS 的選單列程式要裝在你自己的帳號下，請不要用 sudo")
	}
	path := filepath.Join(home, "Library", "LaunchAgents", "tw.com.lionkey.menubar.plist")
	log := filepath.Join(home, "Library", "Logs", "lionkey", "menubar.log")
	content := strings.ReplaceAll(menubarPlist, "EXE", exe)
	content = strings.ReplaceAll(content, "LOG", log)
	gui := fmt.Sprintf("gui/%d", uid)
	return agentService{
		Path:    path,
		Content: content,
		Commands: [][]string{
			{"launchctl", "bootout", gui + "/tw.com.lionkey.menubar"},
			{"launchctl", "bootstrap", gui, path},
		},
		Note: "選單列的獅子圖示已安裝（登入後自動出現）。",
	}, nil
}

// installMenubarService writes and loads the menu-bar LaunchAgent on darwin; a no-op elsewhere.
func installMenubarService(ctx context.Context, deps setupDeps, goos, exe string, uid int, out io.Writer) error {
	if goos != "darwin" {
		return nil
	}
	svc, err := menubarServiceFor(goos, deps.home, exe, uid)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Join(deps.home, "Library", "Logs", "lionkey"), 0o700); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(svc.Path), 0o700); err != nil {
		return err
	}
	if err := os.WriteFile(svc.Path, []byte(svc.Content), 0o644); err != nil {
		return err
	}
	for i, c := range svc.Commands {
		b, err := deps.runCmd(ctx, c[0], c[1:]...)
		if err != nil && i > 0 {
			return fmt.Errorf("%s: %s: %w", c[0], strings.TrimSpace(string(b)), err)
		}
	}
	tellUser(out, svc.Note)
	return nil
}
