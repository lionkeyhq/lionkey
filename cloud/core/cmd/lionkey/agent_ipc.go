package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"sync"
	"time"
	"unicode"

	"lionkey.com.tw/core/client"
)

const (
	notifyShowTimeout     = 2 * time.Minute
	notifyMaxSummaryRunes = 300
	notifySeenCap         = 4096
)

// agentIPCDeps are what the agent's IPC handler needs; production wires real functions, tests fakes.
type agentIPCDeps struct {
	GOOS      string
	Version   string
	Prompter  humanPrompter
	Dash      *dashServer
	OpenURL   func(ctx context.Context, url string) error
	Status    func(ctx context.Context) (map[string]any, error)
	PairStart func(ctx context.Context) error
	Ceremony  func() (*client.PendingCeremony, error)
	Kick      func()
}

// agentIPC is the agent-side IPC handler with pair-start bookkeeping.
type agentIPC struct {
	d          agentIPCDeps
	mu         sync.Mutex
	pairResult string
	pairBusy   bool

	notifyStarted bool
	notifyWake    chan struct{}
	notifyCancel  context.CancelFunc
	notifyDone    chan struct{}
	notifyActive  bool
	notifyPending string
	notifyQueued  int
	notifySeen    map[string]struct{}
	notifyOrder   []string
}

type notifyApprovalReq struct {
	ID      string `json:"id"`
	Summary string `json:"summary"`
}

// newAgentIPC returns a handler built from deps.
func newAgentIPC(d agentIPCDeps) *agentIPC { return &agentIPC{d: d} }

// handle serves one IPC operation; it is an ipcHandler.
func (a *agentIPC) handle(ctx context.Context, op string, body json.RawMessage) (any, error) {
	if op == "notify-approval" {
		return a.notifyApproval(body)
	}
	if len(body) != 0 && string(body) != "null" {
		return nil, &ipcError{"bad_request"}
	}
	switch op {
	case "ping":
		return map[string]any{"version": a.d.Version}, nil
	case "status":
		return a.status(ctx)
	case "open-dashboard":
		return a.openDashboard(ctx)
	case "pair-start":
		return a.pairStart()
	case "pair-status":
		return a.pairStatus()
	}
	return nil, &ipcError{"unknown_op"}
}

// notifyApproval queues a single non-stacking phone-approval reminder window.
func (a *agentIPC) notifyApproval(body json.RawMessage) (any, error) {
	if len(body) == 0 || string(body) == "null" {
		return nil, &ipcError{"bad_request"}
	}
	var req notifyApprovalReq
	if err := json.Unmarshal(body, &req); err != nil || !validApprovalID(req.ID) {
		return nil, &ipcError{"bad_request"}
	}
	if a.d.Prompter == nil || !a.d.Prompter.HasGUI() {
		return nil, &ipcError{"no_gui"}
	}

	text := formatApprovalNotice(cleanApprovalSummary(req.Summary))

	a.mu.Lock()
	if !a.notifyStarted {
		a.notifyStarted = true
		a.notifyWake = make(chan struct{}, 1)
		a.notifyDone = make(chan struct{})
		lctx, cancel := context.WithCancel(context.Background())
		a.notifyCancel = cancel
		go a.notifyLoop(lctx, a.notifyWake, a.notifyDone)
	}
	if _, dup := a.notifySeen[req.ID]; dup {
		a.mu.Unlock()
		return map[string]any{"ok": true}, nil
	}
	if a.notifySeen == nil {
		a.notifySeen = make(map[string]struct{})
	}
	if len(a.notifyOrder) >= notifySeenCap {
		evict := a.notifyOrder[0]
		a.notifyOrder = a.notifyOrder[1:]
		delete(a.notifySeen, evict)
	}
	a.notifySeen[req.ID] = struct{}{}
	a.notifyOrder = append(a.notifyOrder, req.ID)

	if !a.notifyActive {
		a.notifyActive = true
		a.notifyPending = text
		select {
		case a.notifyWake <- struct{}{}:
		default:
		}
	} else {
		a.notifyQueued++
	}
	a.mu.Unlock()
	return map[string]any{"ok": true}, nil
}

// notifyLoop serializes reminder dialogs on a single goroutine and coalesces concurrent arrivals.
func (a *agentIPC) notifyLoop(ctx context.Context, wake <-chan struct{}, done chan<- struct{}) {
	defer close(done)
	for {
		a.mu.Lock()
		var text string
		if a.notifyPending != "" {
			text = a.notifyPending
			a.notifyPending = ""
		} else if a.notifyQueued > 0 {
			n := a.notifyQueued
			a.notifyQueued = 0
			text = fmt.Sprintf("還有 %d 件等你在手機上核准", n)
		} else {
			a.notifyActive = false
		}
		a.mu.Unlock()

		if text == "" {
			select {
			case <-ctx.Done():
				return
			case <-wake:
				continue
			}
		}

		showCtx, cancel := context.WithTimeout(ctx, notifyShowTimeout)
		_ = a.d.Prompter.Show(showCtx, "lionkey", text, "知道了")
		cancel()
	}
}

func (a *agentIPC) stopNotify() {
	a.mu.Lock()
	started := a.notifyStarted
	cancel := a.notifyCancel
	done := a.notifyDone
	a.mu.Unlock()
	if !started {
		return
	}
	cancel()
	<-done
}

func validApprovalID(id string) bool {
	if len(id) < 1 || len(id) > 128 {
		return false
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		isAlphaNum := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
		if !isAlphaNum && c != '_' && c != '-' {
			return false
		}
	}
	return true
}

func cleanApprovalSummary(s string) string {
	s = strings.ToValidUTF8(s, "")
	var b strings.Builder
	b.Grow(len(s))
	runes := 0
	for _, r := range s {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == '\u2028' || r == '\u2029' {
			continue
		}
		if runes >= notifyMaxSummaryRunes {
			break
		}
		b.WriteRune(r)
		runes++
	}
	return b.String()
}

func formatApprovalNotice(summary string) string {
	s := strings.TrimPrefix(summary, "AI 想")
	if s == "" {
		s = "執行操作"
	}
	return fmt.Sprintf("AI 想%s，請打開手機上的 lionkey 核准", s)
}

// notifyApprovalViaAgent asks the local agent to show the phone-approval reminder window.
func notifyApprovalViaAgent(ctx context.Context, id, summary string) error {
	dir, err := stateDir()
	if err != nil {
		return err
	}
	_, err = askAgent(ctx, dir, "notify-approval", map[string]string{
		"id":      id,
		"summary": summary,
	})
	return err
}

// status copies only the public status keys from the machine status.
func (a *agentIPC) status(ctx context.Context) (any, error) {
	m, err := a.d.Status(ctx)
	if err != nil {
		return nil, &ipcError{"unavailable"}
	}
	out := map[string]any{}
	for _, k := range []string{"items", "waiting", "alarms", "update", "update_urgent", "recovery"} {
		if v, ok := m[k]; ok {
			out[k] = v
		}
	}
	return out, nil
}

// openDashboard opens the dashboard login URL locally and never echoes it back.
func (a *agentIPC) openDashboard(ctx context.Context) (any, error) {
	if a.d.GOOS != "darwin" {
		return nil, &ipcError{"unsupported"}
	}
	url, err := a.d.Dash.LoginURL()
	if err != nil {
		return nil, &ipcError{"unavailable"}
	}
	if err := a.d.OpenURL(ctx, url); err != nil {
		if a.d.Prompter != nil {
			_ = a.d.Prompter.Show(ctx, "lionkey", T_E8_OPEN_FAIL, "知道了")
		}
		return nil, &ipcError{"open_failed"}
	}
	return map[string]any{"ok": true}, nil
}

// pairStart arms an add-computer ceremony after a human confirmation dialog.
func (a *agentIPC) pairStart() (any, error) {
	if a.d.Prompter == nil {
		return nil, &ipcError{"no_human"}
	}
	a.mu.Lock()
	if a.pairBusy {
		a.mu.Unlock()
		return nil, &ipcError{"already_pairing"}
	}
	cer, err := a.d.Ceremony()
	if err == nil && cer != nil && cer.ID != "" {
		a.mu.Unlock()
		return nil, &ipcError{"already_pairing"}
	}
	a.pairBusy = true
	a.pairResult = ""
	a.mu.Unlock()
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
		defer cancel()
		a.d.Dash.dialogMu.Lock()
		yes := false
		if a.d.Prompter != nil {
			v, err := a.d.Prompter.YesNo(ctx, "lionkey", T_E8_ARM_CONFIRM, "加入新電腦", "取消")
			yes = err == nil && v
		}
		a.d.Dash.dialogMu.Unlock()
		res := "cancelled"
		if yes {
			if err := a.d.PairStart(ctx); err != nil {
				res = "error"
			} else {
				res = "armed"
				if a.d.Kick != nil {
					a.d.Kick()
				}
			}
		}
		a.mu.Lock()
		a.pairResult = res
		a.pairBusy = false
		a.mu.Unlock()
	}()
	return map[string]any{"ok": true}, nil
}

// pairStatus reports the current ceremony and the last pair-start outcome.
func (a *agentIPC) pairStatus() (any, error) {
	cer, err := a.d.Ceremony()
	if err != nil {
		return nil, &ipcError{"unavailable"}
	}
	state, transport, pairCode := "", "", ""
	if cer != nil && cer.ID != "" {
		state = "pending"
		pairCode = cer.PairCode
		if cer.Transport == "lan" || cer.Transport == "relay" {
			transport = cer.Transport
		}
	}
	a.mu.Lock()
	res := a.pairResult
	a.mu.Unlock()
	switch res {
	case "", "armed", "cancelled", "error":
	default:
		res = ""
	}
	return map[string]any{"state": state, "transport": transport, "result": res, "pair_code": pairCode}, nil
}

// startAgentIPC listens on the agent socket and serves the handler until ctx ends; returns a stop func.
func startAgentIPC(ctx context.Context, dir string, device client.Device, api, version string, p humanPrompter, status func(ctx context.Context) (map[string]any, error), kick func()) (stop func(), err error) {
	l, err := listenAgentSocket(dir, os.Getuid())
	if err != nil {
		return nil, err
	}
	dash := newDashServer(dashDeps{Static: dashUIFS()})
	dd := dashDepsForMachine(dir, device, api, p)
	state := dd.State
	dd.State = func(ctx context.Context) (any, error) {
		v, err := state(ctx)
		if err != nil {
			return nil, err
		}
		if m, ok := v.(map[string]any); ok {
			if st, err := status(ctx); err == nil {
				if update, ok := st["update"].(string); ok && update != "" {
					m["update"] = update
				}
			}
		}
		return v, nil
	}
	arm := dd.PairStart
	// The dashboard's own 「新增電腦」 also wakes the agent loop so the ceremony starts at once.
	dd.PairStart = func(ctx context.Context) error {
		if err := arm(ctx); err != nil {
			return err
		}
		if kick != nil {
			kick()
		}
		return nil
	}
	registerDashAPI(dash, dd)
	a := newAgentIPC(agentIPCDeps{
		GOOS:     runtime.GOOS,
		Version:  version,
		Prompter: p,
		Dash:     dash,
		OpenURL: func(ctx context.Context, url string) error {
			return exec.CommandContext(ctx, "/usr/bin/open", url).Run()
		},
		Status:    status,
		PairStart: arm,
		Ceremony: func() (*client.PendingCeremony, error) {
			st, err := client.NewFileStateStore(dir).Load()
			if err != nil {
				return nil, err
			}
			return st.Ceremony, nil
		},
		Kick: kick,
	})
	cctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() { serveIPC(cctx, l, a.handle); close(done) }()
	return func() {
		cancel()
		<-done
		a.stopNotify()
		_ = dash.Stop()
	}, nil
}
