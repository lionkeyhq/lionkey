package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	core "lionkey.com.tw/core"
	"lionkey.com.tw/core/client"
)

type showCall struct {
	title  string
	text   string
	button string
}

type fakeNotifyPrompter struct {
	hasGUI bool

	mu     sync.Mutex
	shows  []showCall
	yesNos int

	onShow   func(ctx context.Context, callIdx int, text string) error
	showDone chan showCall
}

func (f *fakeNotifyPrompter) Secret(context.Context, string, string) ([]byte, error) {
	return nil, errors.New("unused")
}

func (f *fakeNotifyPrompter) Text(context.Context, string, string) (string, error) {
	return "", errors.New("unused")
}

func (f *fakeNotifyPrompter) YesNo(context.Context, string, string, string, string) (bool, error) {
	f.mu.Lock()
	f.yesNos++
	f.mu.Unlock()
	return false, errors.New("unexpected YesNo")
}

func (f *fakeNotifyPrompter) Show(ctx context.Context, title, text, button string) error {
	c := showCall{title: title, text: text, button: button}
	f.mu.Lock()
	idx := len(f.shows)
	f.shows = append(f.shows, c)
	onShow := f.onShow
	doneCh := f.showDone
	f.mu.Unlock()

	var err error
	if onShow != nil {
		err = onShow(ctx, idx, text)
	}
	if doneCh != nil {
		doneCh <- c
	}
	return err
}

func (f *fakeNotifyPrompter) HasGUI() bool {
	return f.hasGUI
}

func (f *fakeNotifyPrompter) SecretChoice(context.Context, string, string, []string) ([]byte, string, error) {
	return nil, "", errors.New("unused")
}

func (f *fakeNotifyPrompter) Choose(context.Context, string, string, []string, string, string) (string, error) {
	return "", errors.New("unused")
}

func (f *fakeNotifyPrompter) ChooseFile(context.Context, string) (string, error) {
	return "", errors.New("unused")
}

func (f *fakeNotifyPrompter) ChooseSaveFile(context.Context, string, string) (string, error) {
	return "", errors.New("unused")
}

func (f *fakeNotifyPrompter) Choice3(context.Context, string, string, [3]string) (string, error) {
	return "", errors.New("unused")
}

func (f *fakeNotifyPrompter) snapshot() (shows []showCall, yesNos int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]showCall, len(f.shows))
	copy(out, f.shows)
	return out, f.yesNos
}

func callNotifyOp(t *testing.T, a *agentIPC, id, summary string) error {
	t.Helper()
	raw, err := json.Marshal(map[string]string{"id": id, "summary": summary})
	if err != nil {
		t.Fatal(err)
	}
	_, err = a.handle(context.Background(), "notify-approval", raw)
	return err
}

func TestNotifyApprovalSingleShow(t *testing.T) {
	done := make(chan showCall, 4)
	p := &fakeNotifyPrompter{hasGUI: true, showDone: done}
	a := newAgentIPC(agentIPCDeps{GOOS: "darwin", Version: "test", Prompter: p})
	t.Cleanup(a.stopNotify)

	if err := callNotifyOp(t, a, "req_1-A", "透過代理讀取 api.example.com"); err != nil {
		t.Fatalf("notify-approval failed: %v", err)
	}

	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for Show")
	}

	shows, yesNos := p.snapshot()
	if yesNos != 0 {
		t.Fatalf("YesNo calls = %d, want 0", yesNos)
	}
	if len(shows) != 1 {
		t.Fatalf("Show calls = %d, want 1", len(shows))
	}
	if shows[0].title != "lionkey" {
		t.Errorf("title = %q, want %q", shows[0].title, "lionkey")
	}
	if shows[0].button != "知道了" {
		t.Errorf("button = %q, want %q", shows[0].button, "知道了")
	}
	if !strings.Contains(shows[0].text, "AI 想透過代理讀取 api.example.com") {
		t.Errorf("text %q missing summary", shows[0].text)
	}
	if !strings.Contains(shows[0].text, "請打開手機上的 lionkey 核准") {
		t.Errorf("text %q missing phone approval prompt", shows[0].text)
	}

	for _, badID := range []string{"", "bad/id", "bad space", strings.Repeat("a", 129)} {
		err := callNotifyOp(t, a, badID, "ok")
		var ie *ipcError
		if !errors.As(err, &ie) || ie.Code != "bad_request" {
			t.Errorf("bad id %q: err = %v, want bad_request", badID, err)
		}
	}
}

func TestNotifyApprovalDedupByID(t *testing.T) {
	done := make(chan showCall, 4)
	p := &fakeNotifyPrompter{hasGUI: true, showDone: done}
	a := newAgentIPC(agentIPCDeps{GOOS: "darwin", Version: "test", Prompter: p})
	t.Cleanup(a.stopNotify)

	if err := callNotifyOp(t, a, "dup-id-1", "讀取設定"); err != nil {
		t.Fatalf("first notify failed: %v", err)
	}
	if err := callNotifyOp(t, a, "dup-id-1", "讀取設定"); err != nil {
		t.Fatalf("second notify failed: %v", err)
	}

	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for Show")
	}

	if err := callNotifyOp(t, a, "dup-id-1", "讀取設定"); err != nil {
		t.Fatalf("third notify failed: %v", err)
	}
	select {
	case c := <-done:
		t.Fatalf("unexpected duplicate Show: %+v", c)
	case <-time.After(30 * time.Millisecond):
	}

	shows, _ := p.snapshot()
	if len(shows) != 1 {
		t.Fatalf("Show calls = %d, want 1", len(shows))
	}
}

func TestNotifyApprovalCoalescePending(t *testing.T) {
	entered := make(chan struct{})
	release := make(chan struct{})
	done := make(chan showCall, 4)
	p := &fakeNotifyPrompter{
		hasGUI:   true,
		showDone: done,
		onShow: func(_ context.Context, idx int, _ string) error {
			if idx == 0 {
				close(entered)
				<-release
			}
			return nil
		},
	}
	a := newAgentIPC(agentIPCDeps{GOOS: "darwin", Version: "test", Prompter: p})
	t.Cleanup(a.stopNotify)

	if err := callNotifyOp(t, a, "id-1", "第一件操作"); err != nil {
		t.Fatalf("id-1 failed: %v", err)
	}
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for first window to open")
	}

	if err := callNotifyOp(t, a, "id-2", "第二件操作"); err != nil {
		t.Fatalf("id-2 failed: %v", err)
	}
	if err := callNotifyOp(t, a, "id-3", "第三件操作"); err != nil {
		t.Fatalf("id-3 failed: %v", err)
	}

	close(release)

	for i := 0; i < 2; i++ {
		select {
		case <-done:
		case <-time.After(time.Second):
			t.Fatalf("timed out waiting for Show #%d", i+1)
		}
	}
	select {
	case c := <-done:
		t.Fatalf("unexpected extra Show: %+v", c)
	case <-time.After(30 * time.Millisecond):
	}

	shows, _ := p.snapshot()
	if len(shows) != 2 {
		t.Fatalf("Show calls = %d, want 2", len(shows))
	}
	if shows[1].button != "知道了" {
		t.Errorf("follow-up button = %q, want %q", shows[1].button, "知道了")
	}
	if !strings.Contains(shows[1].text, "還有 2 件") {
		t.Errorf("follow-up text = %q, want substring %q", shows[1].text, "還有 2 件")
	}
}

func TestNotifyApprovalNoGUI(t *testing.T) {
	done := make(chan showCall, 2)
	p := &fakeNotifyPrompter{hasGUI: false, showDone: done}
	a := newAgentIPC(agentIPCDeps{GOOS: "darwin", Version: "test", Prompter: p})
	t.Cleanup(a.stopNotify)

	err := callNotifyOp(t, a, "id-nogui", "讀取檔案")
	var ie *ipcError
	if !errors.As(err, &ie) || ie.Code != "no_gui" {
		t.Fatalf("err = %v, want ipcError{no_gui}", err)
	}
	shows, _ := p.snapshot()
	if len(shows) != 0 {
		t.Fatalf("Show calls = %d, want 0", len(shows))
	}
}

func TestNotifyApprovalCleansSummary(t *testing.T) {
	done := make(chan showCall, 4)
	p := &fakeNotifyPrompter{hasGUI: true, showDone: done}
	a := newAgentIPC(agentIPCDeps{GOOS: "darwin", Version: "test", Prompter: p})
	t.Cleanup(a.stopNotify)

	dirty := "讀取\u202e\x00\x07\n\r\x1b秘密"
	if err := callNotifyOp(t, a, "id-clean", dirty); err != nil {
		t.Fatalf("notify clean failed: %v", err)
	}
	var got showCall
	select {
	case got = <-done:
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for cleaned Show")
	}

	for _, forbidden := range []string{"\u202e", "\x00", "\x07", "\n", "\r", "\x1b"} {
		if strings.Contains(got.text, forbidden) {
			t.Errorf("cleaned text %q still contains %q", got.text, forbidden)
		}
	}
	if !strings.Contains(got.text, "讀取秘密") {
		t.Errorf("cleaned text %q missing expected content", got.text)
	}

	longSummary := strings.Repeat("字", 350)
	if err := callNotifyOp(t, a, "id-long", longSummary); err != nil {
		t.Fatalf("notify long failed: %v", err)
	}
	var gotLong showCall
	select {
	case gotLong = <-done:
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for long Show")
	}
	wantPrefix := "AI 想" + strings.Repeat("字", 300) + "，"
	if !strings.HasPrefix(gotLong.text, wantPrefix) {
		t.Errorf("long summary rune count / truncation wrong: got %d runes in %q", utf8.RuneCountInString(gotLong.text), gotLong.text)
	}
}

func TestNotifyApprovalSlowShowDoesNotBlockHandler(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{})
	done := make(chan showCall, 2)
	var releaseOnce sync.Once
	unlock := func() { releaseOnce.Do(func() { close(release) }) }
	t.Cleanup(unlock)

	p := &fakeNotifyPrompter{
		hasGUI:   true,
		showDone: done,
		onShow: func(ctx context.Context, _ int, _ string) error {
			close(started)
			select {
			case <-release:
			case <-ctx.Done():
			}
			return nil
		},
	}
	a := newAgentIPC(agentIPCDeps{GOOS: "darwin", Version: "test", Prompter: p})
	t.Cleanup(a.stopNotify)

	start := time.Now()
	err := callNotifyOp(t, a, "id-slow", "慢視窗")
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("notify-approval failed: %v", err)
	}
	if elapsed >= 100*time.Millisecond {
		t.Fatalf("handler took %v, want < 100ms", elapsed)
	}

	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("Show was never started")
	}
	unlock()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("Show did not finish after release")
	}
}

func TestPhoneApproverNotifiesAndWritesStderr(t *testing.T) {
	var provider string
	for name := range proxyProviders {
		provider = name
		break
	}
	if provider == "" {
		t.Fatal("proxyProviders is empty")
	}

	type notifyCall struct {
		id      string
		summary string
	}

	for _, tc := range []struct {
		name      string
		notifyErr error
	}{
		{name: "notifier_succeeds", notifyErr: nil},
		{name: "notifier_fails", notifyErr: errors.New("no agent")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			notifyCh := make(chan notifyCall, 1)
			var tellBuf bytes.Buffer
			const wantID = "appr-test-123"
			const wantURL = "https://lionkey.example/approve/" + wantID

			approver := newPhoneApprover(phoneApproverDeps{
				Trust:     core.TrustState{VaultID: strings.Repeat("a", 64), RPID: "app.example.com"},
				MachineID: "mach-1",
				ItemIDs:   map[string]string{provider: "item-1"},
				Labels:    map[string]string{provider: "key-label"},
				RequestUse: func(context.Context, string) (client.ApprovalRequestResponseV3, error) {
					return client.ApprovalRequestResponseV3{
						ApprovalID: wantID,
						URL:        wantURL,
					}, nil
				},
				UseStatus: func(context.Context, string) (client.UseStatusV3, error) {
					return client.UseStatusV3{State: "expired"}, nil
				},
				ClaimUse: func(context.Context, string) error {
					return nil
				},
				Notify: func(_ context.Context, id, summary string) error {
					notifyCh <- notifyCall{id: id, summary: summary}
					return tc.notifyErr
				},
				Now:  func() time.Time { return time.Unix(1700000000, 0) },
				Tell: &tellBuf,
			})

			err := approver(context.Background(), proxyWrite{
				Provider: provider,
				Method:   "GET",
				Path:     "/v1/test",
			}, false)
			if err == nil {
				t.Fatal("expected error from expired status, got nil")
			}

			select {
			case got := <-notifyCh:
				if got.id != wantID {
					t.Errorf("notified id = %q, want %q", got.id, wantID)
				}
				if got.summary == "" {
					t.Error("notified summary is empty")
				}
			case <-time.After(time.Second):
				t.Fatal("timed out waiting for notifier call")
			}

			if !strings.Contains(tellBuf.String(), wantURL) {
				t.Errorf("stderr %q does not contain link %q", tellBuf.String(), wantURL)
			}
		})
	}
}
