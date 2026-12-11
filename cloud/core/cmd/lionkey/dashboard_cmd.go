package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"runtime"
	"time"
)

// runDashboard is the "lionkey dashboard" subcommand: opens the dashboard via the agent.
func runDashboard(args []string, out io.Writer) error {
	fs := newFlagSet("dashboard")
	if err := fs.Parse(args); err != nil {
		return usageError(err)
	}
	if fs.NArg() > 0 {
		return usageError(errors.New("dashboard: unexpected argument"))
	}
	dir, err := stateDir()
	if err != nil {
		return err
	}
	ask := func(c context.Context, op string, body any) (map[string]any, error) {
		return askAgent(c, dir, op, body)
	}
	return dashboardWith(context.Background(), runtime.GOOS, ask, out)
}

// dashboardWith asks the agent to open the dashboard in a browser.
func dashboardWith(ctx context.Context, goos string, ask ipcAsk, out io.Writer) error {
	if goos != "darwin" {
		fmt.Fprintln(out, T_E8_DASH_UNSUPPORTED)
		return usageError(errors.New("dashboard is macOS only"))
	}
	_, err := ask(ctx, "open-dashboard", nil)
	if err != nil {
		if errors.Is(err, errNoAgent) {
			tellUser(out, T_E8_NO_AGENT)
			return &cliError{code: exitLocal, err: err}
		}
		return err
	}
	fmt.Fprintln(out, T_E8_DASH_OPENED)
	return nil
}

// addComputerViaAgent hands add-computer to a running agent and follows its status; handled is false when no agent runs (the caller then runs the foreground path).
func addComputerViaAgent(ctx context.Context, ask ipcAsk, out io.Writer, poll, timeout time.Duration) (handled bool, err error) {
	_, err = ask(ctx, "pair-start", nil)
	if err != nil {
		if errors.Is(err, errNoAgent) {
			return false, nil
		}
		var ie *ipcError
		if errors.As(err, &ie) && ie.Code == "already_pairing" {
			tellUser(out, "這台電腦已經在等新電腦了，請照舊電腦螢幕上的視窗做。")
			return true, nil
		}
		return true, err
	}
	tellUser(out, "請看這台電腦螢幕上跳出的視窗，按「加入新電腦」。")
	deadline := time.Now().Add(timeout)
	var saidPending, saidCode, saidLan, saidRelay, wasPending bool
	for {
		m, aerr := ask(ctx, "pair-status", nil)
		if aerr == nil {
			state, _ := m["state"].(string)
			transport, _ := m["transport"].(string)
			result, _ := m["result"].(string)
			switch result {
			case "cancelled":
				fmt.Fprintln(out, "已取消。")
				return true, errCancelled
			case "error":
				return true, errors.New("add-computer: the agent could not start pairing")
			}
			if state == "pending" {
				wasPending = true
				if !saidPending {
					saidPending = true
					tellUser(out, T_E8_DASH_WAITING)
				}
				if code, _ := m["pair_code"].(string); code != "" && !saidCode {
					saidCode = true
					fmt.Fprintf(out, "配對碼：%s\n", code)
					tellUser(out, armHint)
				}
			} else if wasPending {
				fmt.Fprintln(out, "這次加入新電腦已經結束。請在儀表板的「電腦」頁確認結果。")
				return true, nil
			}
			if transport == "lan" && !saidLan {
				saidLan = true
				tellUser(out, "找到同一個網路上的新電腦，直接連線。")
			}
			if transport == "relay" && !saidRelay {
				saidRelay = true
				tellUser(out, "沒找到同一個網路上的新電腦，改走雲端。等一下這台電腦會跳出一個視窗，請輸入新電腦螢幕上的代碼。")
			}
		}
		if cerr := ctx.Err(); cerr != nil {
			return true, cerr
		}
		if time.Now().After(deadline) {
			return true, errors.New("add-computer: timed out")
		}
		select {
		case <-ctx.Done():
			return true, ctx.Err()
		case <-time.After(poll):
		}
	}
}
