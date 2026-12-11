package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"time"

	"lionkey.com.tw/core/client"
)

// agentStatusFunc reads the last verified background result from the state directory.
func agentStatusFunc(dir string, _ func(context.Context) string) func(context.Context) (map[string]any, error) {
	return func(ctx context.Context) (map[string]any, error) {
		st, err := client.NewFileStateStore(dir).Load()
		if err != nil {
			return nil, err
		}
		waiting := 0
		if st.Ceremony != nil && st.Ceremony.ID != "" {
			waiting = 1
		}
		result := readAvailableRelease(dir)
		return map[string]any{"items": len(st.ItemAuthors), "waiting": waiting, "alarms": 0, "update": result.Version, "update_urgent": result.Urgent, "recovery": st.PendingRecovery}, nil
	}
}

func readAvailableRelease(dir string) availableRelease {
	var result availableRelease
	raw, err := os.ReadFile(filepath.Join(dir, "available-update.json"))
	if err == nil {
		_ = json.Unmarshal(raw, &result)
	}
	return result
}

// backgroundReleaseCheck saves only verified, eligible releases and alerts once per change.
func backgroundReleaseCheck(ctx context.Context, dir string, d updateDeps, notify func(context.Context, availableRelease)) {
	result, err := checkAvailableRelease(ctx, d)
	if err != nil {
		return
	}
	previous := readAvailableRelease(dir)
	raw, err := json.Marshal(result)
	if err != nil {
		return
	}
	tmp, err := os.CreateTemp(dir, ".available-update-*")
	if err != nil {
		return
	}
	name := tmp.Name()
	defer os.Remove(name)
	if _, err = tmp.Write(raw); err == nil {
		err = tmp.Close()
	} else {
		_ = tmp.Close()
	}
	if err != nil {
		return
	}
	if err = os.Rename(name, filepath.Join(dir, "available-update.json")); err != nil {
		return
	}
	if result.Version != "" && result != previous && notify != nil {
		notify(ctx, result)
	}
}

// startAgentServices starts the agent's IPC socket and dashboard (macOS and Linux); a failure only logs.
func startAgentServices(ctx context.Context, dir string, device client.Device, api string, p humanPrompter, kick chan struct{}, errOut io.Writer) (stop func()) {
	if runtime.GOOS != "darwin" && runtime.GOOS != "linux" {
		return func() {}
	}
	updateCtx, cancelUpdate := context.WithCancel(ctx)
	go func() {
		defer cancelUpdate()
		d := updateDeps{GOOS: runtime.GOOS, GOARCH: runtime.GOARCH, Version: version}
		for {
			backgroundReleaseCheck(updateCtx, dir, d, func(ctx context.Context, r availableRelease) {
				if p == nil || !p.HasGUI() {
					return
				}
				text := fmt.Sprintf("lionkey %s 已可更新。請從選單列選擇更新。", r.Version)
				if r.Urgent {
					text = "⚠️ 緊急安全更新！" + text
				}
				_ = p.Show(ctx, "lionkey", text, "知道了")
			})
			select {
			case <-updateCtx.Done():
				return
			case <-time.After(time.Hour):
			}
		}
	}()
	stop, err := startAgentIPC(ctx, dir, device, api, version, p, agentStatusFunc(dir, nil), func() {
		select {
		case kick <- struct{}{}:
		default:
		}
	})
	if err != nil {
		cancelUpdate()
		fmt.Fprintf(errOut, "agent: ipc: %v\n", err)
		return func() {}
	}
	return func() { cancelUpdate(); stop() }
}

// askAgentForAddComputer is askAgent for the add-computer hand-off: an agent that cannot show dialogs
// (no_human) or predates pair-start (unknown_op) counts as "no agent", so the foreground path runs.
func askAgentForAddComputer(dir string) ipcAsk {
	return func(ctx context.Context, op string, body any) (map[string]any, error) {
		m, err := askAgent(ctx, dir, op, body)
		var ie *ipcError
		if op == "pair-start" && errors.As(err, &ie) && (ie.Code == "no_human" || ie.Code == "unknown_op") {
			return nil, fmt.Errorf("%w: %s", errNoAgent, ie.Code)
		}
		return m, err
	}
}
