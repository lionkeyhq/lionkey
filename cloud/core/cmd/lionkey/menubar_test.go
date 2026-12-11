package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"lionkey.com.tw/core/client"
)

// fakeStatusUI is a scripted statusUI that records titles, clicks and status lines.
type fakeStatusUI struct {
	mu       sync.Mutex
	titles   []string
	onClick  func(int)
	statuses []string
	started  chan struct{}
	quit     chan struct{}
}

// newFakeStatusUI returns a ready fakeStatusUI.
func newFakeStatusUI() *fakeStatusUI {
	return &fakeStatusUI{started: make(chan struct{}), quit: make(chan struct{})}
}

// Run records the titles and blocks until quit is closed or ctx ends.
func (f *fakeStatusUI) Run(ctx context.Context, _ []byte, titles []string, onClick func(int)) error {
	f.mu.Lock()
	f.titles = append([]string(nil), titles...)
	f.onClick = onClick
	f.mu.Unlock()
	close(f.started)
	select {
	case <-f.quit:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// SetStatus records one status line.
func (f *fakeStatusUI) SetStatus(text string) {
	f.mu.Lock()
	f.statuses = append(f.statuses, text)
	f.mu.Unlock()
}

// click triggers the recorded click handler for entry i.
func (f *fakeStatusUI) click(i int) {
	f.mu.Lock()
	onClick := f.onClick
	f.mu.Unlock()
	onClick(i)
}

// recAsk is a scripted ipcAsk that records the requested ops.
type recAsk struct {
	mu  sync.Mutex
	ops []string
	fn  func(op string) (map[string]any, error)
}

// ask implements ipcAsk.
func (r *recAsk) ask(_ context.Context, op string, _ any) (map[string]any, error) {
	r.mu.Lock()
	r.ops = append(r.ops, op)
	fn := r.fn
	r.mu.Unlock()
	return fn(op)
}

// snapshot returns the recorded ops so far.
func (r *recAsk) snapshot() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.ops...)
}

func TestMenubarClicksMapToOps(t *testing.T) {
	ui := newFakeStatusUI()
	clicks := make(chan string, 3)
	r := &recAsk{fn: func(op string) (map[string]any, error) {
		if op == "status" {
			return map[string]any{"items": 2.0}, nil
		}
		clicks <- op
		return map[string]any{"ok": true}, nil
	}}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- runMenubarWith(ctx, menubarDeps{UI: ui, Ask: r.ask, Poll: time.Hour}) }()
	<-ui.started
	ui.click(0)
	ui.click(1)
	ui.click(2)
	for i := 0; i < 3; i++ {
		<-clicks
	}
	close(ui.quit)
	if err := <-done; err != nil {
		t.Fatalf("runMenubarWith: %v", err)
	}
	var od, ps, st int
	for _, op := range r.snapshot() {
		switch op {
		case "open-dashboard":
			od++
		case "pair-start":
			ps++
		case "status":
			st++
		}
	}
	if od != 2 || ps != 1 || st < 1 {
		t.Errorf("ops = %v (open=%d pair=%d status=%d)", r.snapshot(), od, ps, st)
	}
}

func TestMenubarStatusText(t *testing.T) {
	cases := []struct {
		name string
		m    map[string]any
		err  error
		want string
		not  string
	}{
		{"items", map[string]any{"items": 3.0}, nil, "3 把金鑰", ""},
		{"waiting", map[string]any{"items": 1.0, "waiting": 2.0}, nil, "2 件等你處理", ""},
		{"alarms", map[string]any{"alarms": 1.0}, nil, "有警告", ""},
		{"update", map[string]any{"update": "1.2.0"}, nil, "有新版本", ""},
		{"urgent update", map[string]any{"update": "1.2.0", "update_urgent": true}, nil, "⚠️ 緊急安全更新", ""},
		{"noagent", nil, fmt.Errorf("dial: %w", errNoAgent), "背景程式沒有在執行", ""},
		{"pairing", nil, &ipcError{"already_pairing"}, "正在加入新電腦", ""},
		{"secret", map[string]any{"items": 1.0, "secret": "abc123"}, nil, "1 把金鑰", "abc123"},
	}
	for _, c := range cases {
		got := menubarStatusText(c.m, c.err)
		if !strings.Contains(got, c.want) {
			t.Errorf("%s: got %q, want contains %q", c.name, got, c.want)
		}
		if c.not != "" && strings.Contains(got, c.not) {
			t.Errorf("%s: got %q must not contain %q", c.name, got, c.not)
		}
	}
}

func TestMenubarStopsWithRun(t *testing.T) {
	ui := newFakeStatusUI()
	var n atomic.Int64
	r := &recAsk{fn: func(string) (map[string]any, error) {
		n.Add(1)
		return map[string]any{"items": 1.0}, nil
	}}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- runMenubarWith(ctx, menubarDeps{UI: ui, Ask: r.ask, Poll: 10 * time.Millisecond}) }()
	<-ui.started
	close(ui.quit)
	if err := <-done; err != nil {
		t.Fatalf("runMenubarWith: %v", err)
	}
	after := n.Load()
	time.Sleep(50 * time.Millisecond)
	if n.Load() != after {
		t.Errorf("poll goroutine still running: %d -> %d", after, n.Load())
	}
}

func TestMenubarNonDarwinUsage(t *testing.T) {
	if runtime.GOOS == "darwin" {
		t.Skip("darwin has a real status UI")
	}
	err := runMenubar(nil, new(bytes.Buffer), new(bytes.Buffer))
	var ce *cliError
	if !errors.As(err, &ce) || ce.code != exitUsage {
		t.Fatalf("err = %v, want a usage cliError", err)
	}
}

func TestMenubarPlist(t *testing.T) {
	exe := "/Users/a/Library/Application Support/lionkey/bin/lionkey"
	svc, err := menubarServiceFor("darwin", "/Users/a", exe, 501)
	if err != nil {
		t.Fatal(err)
	}
	if svc.Path != "/Users/a/Library/LaunchAgents/tw.com.lionkey.menubar.plist" {
		t.Errorf("Path = %q", svc.Path)
	}
	want := strings.ReplaceAll(menubarPlist, "EXE", exe)
	want = strings.ReplaceAll(want, "LOG", "/Users/a/Library/Logs/lionkey/menubar.log")
	if svc.Content != want {
		t.Errorf("Content =\n%s\nwant\n%s", svc.Content, want)
	}
	wantCmds := [][]string{
		{"launchctl", "bootout", "gui/501/tw.com.lionkey.menubar"},
		{"launchctl", "bootstrap", "gui/501", svc.Path},
	}
	if !reflect.DeepEqual(svc.Commands, wantCmds) {
		t.Errorf("Commands = %v", svc.Commands)
	}
	if !strings.Contains(svc.Note, "選單列") {
		t.Errorf("Note = %q", svc.Note)
	}
	if _, err := menubarServiceFor("darwin", "/Users/a", exe, 0); err == nil || !strings.Contains(err.Error(), "sudo") {
		t.Errorf("uid 0 err = %v", err)
	}
	if _, err := menubarServiceFor("linux", "/home/a", "/home/a/bin/lionkey", 1000); err == nil {
		t.Errorf("linux err = nil")
	}
	if _, err := menubarServiceFor("darwin", "/Users/a", "relative/lionkey", 501); err == nil {
		t.Errorf("relative exe err = nil")
	}
}

func TestDashboardCmdOpens(t *testing.T) {
	var out bytes.Buffer
	var gotOp string
	ask := func(_ context.Context, op string, _ any) (map[string]any, error) {
		gotOp = op
		return map[string]any{"ok": true}, nil
	}
	if err := dashboardWith(context.Background(), "darwin", ask, &out); err != nil {
		t.Fatal(err)
	}
	if out.String() != T_E8_DASH_OPENED+"\n" {
		t.Errorf("out = %q", out.String())
	}
	if gotOp != "open-dashboard" {
		t.Errorf("op = %q", gotOp)
	}
}

func TestDashboardCmdNoAgent(t *testing.T) {
	var out bytes.Buffer
	ask := func(context.Context, string, any) (map[string]any, error) {
		return nil, fmt.Errorf("dial: %w", errNoAgent)
	}
	err := dashboardWith(context.Background(), "darwin", ask, &out)
	var ce *cliError
	if !errors.As(err, &ce) || ce.code != exitLocal {
		t.Fatalf("err = %v (%T)", err, err)
	}
	if !strings.Contains(out.String(), T_E8_NO_AGENT) {
		t.Errorf("out = %q", out.String())
	}
}

func TestDashboardCmdNonDarwin(t *testing.T) {
	var out bytes.Buffer
	called := false
	ask := func(context.Context, string, any) (map[string]any, error) {
		called = true
		return nil, nil
	}
	err := dashboardWith(context.Background(), "linux", ask, &out)
	var ce *cliError
	if !errors.As(err, &ce) || ce.code != exitUsage {
		t.Fatalf("err = %v, want a usage cliError", err)
	}
	if !strings.Contains(out.String(), T_E8_DASH_UNSUPPORTED) {
		t.Errorf("out = %q", out.String())
	}
	if called {
		t.Errorf("ask was called on a non-darwin system")
	}
}

func TestDashboardCmdAddComputerViaAgent(t *testing.T) {
	var out bytes.Buffer
	// (a) no agent running.
	noAgent := func(context.Context, string, any) (map[string]any, error) {
		return nil, fmt.Errorf("dial: %w", errNoAgent)
	}
	handled, err := addComputerViaAgent(context.Background(), noAgent, &out, time.Millisecond, time.Second)
	if handled || err != nil {
		t.Fatalf("(a) handled=%v err=%v", handled, err)
	}
	// (b) full happy path.
	statuses := []map[string]any{
		{"state": "", "result": ""},
		{"state": "pending", "transport": ""},
		{"state": "pending", "transport": "lan", "pair_code": "ABCD-EFGH"},
		{"state": "", "transport": ""},
	}
	out.Reset()
	i := 0
	happy := func(_ context.Context, op string, _ any) (map[string]any, error) {
		if op == "pair-start" {
			return map[string]any{"ok": true}, nil
		}
		if i >= len(statuses) {
			return nil, errors.New("too many polls")
		}
		m := statuses[i]
		i++
		return m, nil
	}
	handled, err = addComputerViaAgent(context.Background(), happy, &out, time.Millisecond, 5*time.Second)
	if !handled || err != nil {
		t.Fatalf("(b) handled=%v err=%v", handled, err)
	}
	got := out.String()
	if !strings.Contains(got, "配對碼：ABCD-EFGH") {
		t.Fatalf("missing pair code: %q", got)
	}
	if strings.Count(got, T_E8_DASH_WAITING) != 1 {
		t.Errorf("(b) waiting line not exactly once in %q", got)
	}
	if strings.Count(got, "找到同一個網路上的新電腦，直接連線。") != 1 {
		t.Errorf("(b) lan line not exactly once in %q", got)
	}
	if !strings.Contains(got, "這次加入新電腦已經結束。請在儀表板的「電腦」頁確認結果。") {
		t.Errorf("(b) missing final line in %q", got)
	}
	// (c) the human cancelled.
	out.Reset()
	cancelled := func(_ context.Context, op string, _ any) (map[string]any, error) {
		if op == "pair-start" {
			return map[string]any{"ok": true}, nil
		}
		return map[string]any{"state": "", "result": "cancelled"}, nil
	}
	handled, err = addComputerViaAgent(context.Background(), cancelled, &out, time.Millisecond, time.Second)
	if !handled || !errors.Is(err, errCancelled) {
		t.Fatalf("(c) handled=%v err=%v", handled, err)
	}
	if !strings.Contains(out.String(), "已取消。") {
		t.Errorf("(c) out = %q", out.String())
	}
	// (d) already pairing.
	already := func(context.Context, string, any) (map[string]any, error) {
		return nil, &ipcError{"already_pairing"}
	}
	handled, err = addComputerViaAgent(context.Background(), already, &out, time.Millisecond, time.Second)
	if !handled || err != nil {
		t.Fatalf("(d) handled=%v err=%v", handled, err)
	}
	if !strings.Contains(out.String(), "已經在等新電腦了") {
		t.Errorf("(d) out = %q", out.String())
	}
}

// ipcTestPrompter is a scripted humanPrompter for agent-IPC tests: only YesNo and Show are real.
type ipcTestPrompter struct {
	mu     sync.Mutex
	yes    bool
	prompt string
	shown  []string
}

// Secret returns errCancelled; the dialog tests never use it.
func (p *ipcTestPrompter) Secret(context.Context, string, string) ([]byte, error) {
	return nil, errCancelled
}

// Text returns errCancelled; the dialog tests never use it.
func (p *ipcTestPrompter) Text(context.Context, string, string) (string, error) {
	return "", errCancelled
}

// YesNo returns the scripted answer and records the prompt.
func (p *ipcTestPrompter) YesNo(_ context.Context, _ string, prompt, _, _ string) (bool, error) {
	p.mu.Lock()
	p.prompt = prompt
	p.mu.Unlock()
	return p.yes, nil
}

// Show records a shown message.
func (p *ipcTestPrompter) Show(_ context.Context, _, text, _ string) error {
	p.mu.Lock()
	p.shown = append(p.shown, text)
	p.mu.Unlock()
	return nil
}

// HasGUI reports true: the test prompter can show dialogs.
func (p *ipcTestPrompter) HasGUI() bool { return true }

// SecretChoice returns errCancelled; the dialog tests never use it.
func (p *ipcTestPrompter) SecretChoice(context.Context, string, string, []string) ([]byte, string, error) {
	return nil, "", errCancelled
}

// Choose returns errCancelled; the dialog tests never use it.
func (p *ipcTestPrompter) Choose(context.Context, string, string, []string, string, string) (string, error) {
	return "", errCancelled
}

// ChooseFile returns errCancelled; the dialog tests never use it.
func (p *ipcTestPrompter) ChooseFile(context.Context, string) (string, error) {
	return "", errCancelled
}

// ChooseSaveFile returns errCancelled; the dialog tests never use it.
func (p *ipcTestPrompter) ChooseSaveFile(context.Context, string, string) (string, error) {
	return "", errCancelled
}

// Choice3 returns errCancelled; the dialog tests never use it.
func (p *ipcTestPrompter) Choice3(context.Context, string, string, [3]string) (string, error) {
	return "", errCancelled
}

// waitPairResult polls pair-status until result equals want or the deadline passes.
func waitPairResult(t *testing.T, a *agentIPC, want string) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		m, err := a.handle(context.Background(), "pair-status", nil)
		if err != nil {
			t.Fatalf("pair-status: %v", err)
		}
		if m.(map[string]any)["result"] == want {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("pair-status never reported result %q", want)
}

func TestAgentIPCOps(t *testing.T) {
	dash := newDashServer(dashDeps{Static: dashUIFS()})
	t.Cleanup(func() { _ = dash.Stop() })
	var pairCalls, kicks int
	var openURL string
	var openErr error
	cer := (*client.PendingCeremony)(nil)
	p := &ipcTestPrompter{}
	a := newAgentIPC(agentIPCDeps{
		GOOS:     "darwin",
		Version:  "9.9-test",
		Prompter: p,
		Dash:     dash,
		OpenURL: func(_ context.Context, url string) error {
			openURL = url
			return openErr
		},
		Status: func(context.Context) (map[string]any, error) {
			return map[string]any{"items": 2.0, "waiting": 0.0, "alarms": 0.0, "update": "", "recovery": "m3，明天生效", "secret": "zzz"}, nil
		},
		PairStart: func(context.Context) error {
			pairCalls++
			return nil
		},
		Ceremony: func() (*client.PendingCeremony, error) { return cer, nil },
		Kick:     func() { kicks++ },
	})

	// ping reports the version.
	v, err := a.handle(context.Background(), "ping", nil)
	if err != nil || v.(map[string]any)["version"] != "9.9-test" {
		t.Fatalf("ping = %v, %v", v, err)
	}
	// status copies only public keys.
	s, err := a.handle(context.Background(), "status", nil)
	if err != nil {
		t.Fatal(err)
	}
	sm := s.(map[string]any)
	if sm["items"] != 2.0 {
		t.Errorf("items = %v", sm["items"])
	}
	if _, ok := sm["secret"]; ok {
		t.Errorf("status leaked a key: %v", sm)
	}
	if sm["recovery"] != "m3，明天生效" {
		t.Errorf("pending recovery line not passed to the menu bar: %v", sm["recovery"])
	}

	// open-dashboard opens the login URL but never echoes it back.
	r, err := a.handle(context.Background(), "open-dashboard", nil)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(openURL, "http://127.0.0.1:") || !strings.Contains(openURL, "/login?t=") {
		t.Errorf("openURL = %q", openURL)
	}
	blob, _ := json.Marshal(r)
	for _, bad := range []string{"login", "t=", openURL[strings.Index(openURL, "t=")+2:]} {
		if strings.Contains(string(blob), bad) {
			t.Errorf("open-dashboard reply %s contains %q", blob, bad)
		}
	}
	// open failure shows a dialog and returns open_failed.
	openErr = errors.New("no browser")
	r, err = a.handle(context.Background(), "open-dashboard", nil)
	var ie *ipcError
	if !errors.As(err, &ie) || ie.Code != "open_failed" {
		t.Fatalf("open fail err = %v", err)
	}
	p.mu.Lock()
	shown := append([]string(nil), p.shown...)
	p.mu.Unlock()
	if len(shown) != 1 || !strings.Contains(shown[0], T_E8_OPEN_FAIL) {
		t.Errorf("shown = %q", shown)
	}
	openErr = nil
	// non-darwin refuses the dashboard.
	if _, err := newAgentIPC(agentIPCDeps{GOOS: "linux", Dash: dash}).handle(context.Background(), "open-dashboard", nil); !errors.As(err, &ie) || ie.Code != "unsupported" {
		t.Errorf("linux err = %v", err)
	}

	// pair-start refused when no human is attached.
	_, err = newAgentIPC(agentIPCDeps{GOOS: "darwin", Dash: dash}).handle(context.Background(), "pair-start", nil)
	if !errors.As(err, &ie) || ie.Code != "no_human" {
		t.Fatalf("no_human err = %v", err)
	}

	// pair-start with the human saying no.
	p.yes = false
	if _, err := a.handle(context.Background(), "pair-start", nil); err != nil {
		t.Fatal(err)
	}
	waitPairResult(t, a, "cancelled")
	if pairCalls != 0 {
		t.Errorf("PairStart called %d times on cancel", pairCalls)
	}
	p.mu.Lock()
	if p.prompt != T_E8_ARM_CONFIRM {
		t.Errorf("YesNo prompt = %q", p.prompt)
	}
	p.mu.Unlock()

	// pair-start with the human saying yes.
	p.yes = true
	if _, err := a.handle(context.Background(), "pair-start", nil); err != nil {
		t.Fatal(err)
	}
	waitPairResult(t, a, "armed")
	if pairCalls != 1 || kicks != 1 {
		t.Errorf("PairStart=%d Kick=%d, want 1/1", pairCalls, kicks)
	}

	// pair-start blocked by an existing ceremony; pair-status never leaks the id.
	cer = &client.PendingCeremony{ID: "c1", Transport: "lan", PairCode: "ABCD-EFGH"}
	if _, err := a.handle(context.Background(), "pair-start", nil); !errors.As(err, &ie) || ie.Code != "already_pairing" {
		t.Fatalf("already_pairing err = %v", err)
	}
	st, err := a.handle(context.Background(), "pair-status", nil)
	if err != nil {
		t.Fatal(err)
	}
	stm := st.(map[string]any)
	if stm["state"] != "pending" || stm["transport"] != "lan" || stm["pair_code"] != "ABCD-EFGH" {
		t.Errorf("pair-status = %v", stm)
	}
	sblob, _ := json.Marshal(stm)
	if strings.Contains(string(sblob), "c1") {
		t.Errorf("pair-status leaked the ceremony id: %s", sblob)
	}

	// body validation and unknown ops.
	if _, err := a.handle(context.Background(), "ping", json.RawMessage(`{"x":1}`)); !errors.As(err, &ie) || ie.Code != "bad_request" {
		t.Fatalf("bad body err = %v", err)
	}
	if _, err := a.handle(context.Background(), "nope", nil); !errors.As(err, &ie) || ie.Code != "unknown_op" {
		t.Fatalf("unknown op err = %v", err)
	}
}

func TestPendingRecoveryBanner(t *testing.T) {
	got := menubarStatusText(map[string]any{"items": float64(2), "recovery": "辨識字 a b c，2026-11-26 10:00 生效"}, nil)
	if !strings.HasPrefix(got, "⚠︎ 有恢復申請待處理：辨識字 a b c") || !strings.Contains(got, "凍結 7 天") {
		t.Fatalf("banner missing: %q", got)
	}
	if strings.Contains(got, "入侵") {
		t.Fatalf("banner must not claim a break-in: %q", got)
	}
	if got := menubarStatusText(map[string]any{"items": float64(2), "recovery": ""}, nil); strings.Contains(got, "⚠︎") {
		t.Fatalf("banner shown without a pending recovery: %q", got)
	}
}
