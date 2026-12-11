package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"strings"
	"testing"
)

type hpCall struct {
	name string
	args []string
}

type hpRunner struct {
	calls []hpCall
	outs  [][]byte
	errs  []error
}

func (r *hpRunner) run(ctx context.Context, name string, args ...string) ([]byte, error) {
	i := len(r.calls)
	r.calls = append(r.calls, hpCall{name: name, args: args})
	var out []byte
	var err error
	if i < len(r.outs) {
		out = r.outs[i]
	}
	if i < len(r.errs) {
		err = r.errs[i]
	}
	return out, err
}

func (r *hpRunner) runStdin(ctx context.Context, name string, _ []byte, args ...string) ([]byte, error) {
	return r.run(ctx, name, args...)
}

func hpDevNull(t *testing.T) *os.File {
	t.Helper()
	f, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.Close() })
	return f
}

func hpPipe(t *testing.T) *os.File {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { r.Close(); w.Close() })
	return r
}

func TestMacArgsTextOnlyInArgv(t *testing.T) {
	evil := `x" & (do shell script "id") & "`
	check := func(args []string, after []string) {
		t.Helper()
		sep := -1
		for i, a := range args {
			if a == "--" {
				sep = i
				break
			}
		}
		if sep < 0 {
			t.Fatalf("no -- separator in %v", args)
		}
		for i := 0; i < sep; i++ {
			if i%2 == 0 && args[i] != "-e" {
				t.Errorf("args[%d] = %q, want -e", i, args[i])
			}
			if strings.Contains(args[i], "do shell script") || strings.Contains(args[i], `x"`) {
				t.Errorf("untrusted text leaked into source args[%d] = %q", i, args[i])
			}
		}
		rest := args[sep+1:]
		if len(rest) != len(after) {
			t.Fatalf("after --: %q, want %q", rest, after)
		}
		for i := range rest {
			if rest[i] != after[i] {
				t.Errorf("after -- [%d] = %q, want %q", i, rest[i], after[i])
			}
		}
	}
	check(macSecretArgs(evil, evil), []string{evil, evil})
	check(macSecretArgs("T", "P"), []string{"P", "T"})
	check(macTextArgs(evil, evil), []string{evil, evil})
	check(macTextArgs("T", "P"), []string{"P", "T"})
	check(macYesNoArgs(evil, evil, evil, evil), []string{evil, evil, evil, evil})
	check(macYesNoArgs("T", "P", "Y", "N"), []string{"P", "T", "Y", "N"})
	check(macShowArgs(evil, evil, evil), []string{evil, evil, evil})
	check(macShowArgs("T", "P", "B"), []string{"P", "T", "B"})
}

func TestMacTextNotHidden(t *testing.T) {
	for _, a := range macTextArgs("t", "p") {
		if strings.Contains(a, "hidden answer") {
			t.Errorf("text input must be visible, got %q", a)
		}
	}
	hidden := false
	for _, a := range macSecretArgs("t", "p") {
		if strings.Contains(a, "with hidden answer") {
			hidden = true
		}
	}
	if !hidden {
		t.Error("secret input must hide the answer")
	}
}

func TestMacCancel(t *testing.T) {
	cOut := []byte("execution error: User canceled. (-128)\n")
	cErr := errors.New("exit status 1")
	r := &hpRunner{
		outs: [][]byte{cOut, cOut, cOut, cOut},
		errs: []error{cErr, cErr, cErr, cErr},
	}
	m := &macPrompter{run: r.run, runStdin: r.runStdin}
	ctx := context.Background()
	if _, err := m.Text(ctx, "t", "p"); !errors.Is(err, errCancelled) {
		t.Errorf("Text err = %v, want errCancelled", err)
	}
	if _, err := m.Secret(ctx, "t", "p"); !errors.Is(err, errCancelled) {
		t.Errorf("Secret err = %v, want errCancelled", err)
	}
	if _, err := m.YesNo(ctx, "t", "p", "Y", "N"); !errors.Is(err, errCancelled) {
		t.Errorf("YesNo err = %v, want errCancelled", err)
	}
	if err := m.Show(ctx, "t", "x", "B"); !errors.Is(err, errCancelled) {
		t.Errorf("Show err = %v, want errCancelled", err)
	}
	if !m.HasGUI() {
		t.Error("cancel must not clear HasGUI")
	}
	if len(r.calls) != 4 {
		t.Fatalf("runner calls = %d, want 4", len(r.calls))
	}
	for i, c := range r.calls {
		if c.name != osascriptPath {
			t.Errorf("call %d name = %q, want %q", i, c.name, osascriptPath)
		}
	}
}

func TestTrailingNewlineStripped(t *testing.T) {
	ctx := context.Background()
	for _, c := range []struct{ out, want string }{
		{"abc\n\n", "abc\n"},
		{"abc\n", "abc"},
		{"abc", "abc"},
	} {
		r := &hpRunner{outs: [][]byte{[]byte(c.out)}}
		m := &macPrompter{run: r.run, runStdin: r.runStdin}
		got, err := m.Text(ctx, "t", "p")
		if err != nil || got != c.want {
			t.Errorf("Text out %q = %q, %v; want %q", c.out, got, err, c.want)
		}
	}
	rs := &hpRunner{outs: [][]byte{[]byte("s3cret\n")}}
	ms := &macPrompter{run: rs.run, runStdin: rs.runStdin}
	got, err := ms.Secret(ctx, "t", "p")
	if err != nil || string(got) != "s3cret" {
		t.Errorf("Secret = %q, %v; want s3cret", got, err)
	}
	for _, c := range []struct {
		out  string
		want bool
		fail bool
	}{
		{"Allow\n", true, false},
		{"Deny\n", false, false},
		{"Other\n", false, true},
	} {
		r := &hpRunner{outs: [][]byte{[]byte(c.out)}}
		m := &macPrompter{run: r.run, runStdin: r.runStdin}
		got, err := m.YesNo(ctx, "t", "p", "Allow", "Deny")
		if c.fail {
			if err == nil {
				t.Errorf("YesNo out %q: expected error", c.out)
			}
			continue
		}
		if err != nil || got != c.want {
			t.Errorf("YesNo out %q = %v, %v; want %v", c.out, got, err, c.want)
		}
	}
	tp := &ttyPrompter{in: bufio.NewReader(strings.NewReader("hello\r\n")), out: &bytes.Buffer{}}
	line, err := tp.Text(ctx, "t", "p")
	if err != nil || line != "hello" {
		t.Errorf("tty Text = %q, %v; want hello", line, err)
	}
	te := &ttyPrompter{in: bufio.NewReader(strings.NewReader("")), out: &bytes.Buffer{}}
	if _, err := te.Text(ctx, "t", "p"); !errors.Is(err, errCancelled) {
		t.Errorf("tty Text empty err = %v, want errCancelled", err)
	}
}

func TestMacNoGUIFallsBackToTTY(t *testing.T) {
	ctx := context.Background()
	noGUI := []byte("execution error: No user interaction allowed. (-1713)\n")
	r := &hpRunner{outs: [][]byte{noGUI}, errs: []error{errors.New("exit status 1")}}
	var buf bytes.Buffer
	tty := &ttyPrompter{in: bufio.NewReader(strings.NewReader("typed one\ntyped two\n")), out: &buf}
	m := &macPrompter{run: r.run, runStdin: r.runStdin, tty: tty}
	got, err := m.Text(ctx, "The Title", "say it")
	if err != nil || got != "typed one" {
		t.Fatalf("Text = %q, %v; want typed one", got, err)
	}
	if m.HasGUI() {
		t.Error("HasGUI must be false after no-GUI report")
	}
	got, err = m.Text(ctx, "The Title", "say it")
	if err != nil || got != "typed two" {
		t.Errorf("second Text = %q, %v; want typed two", got, err)
	}
	if len(r.calls) != 1 {
		t.Errorf("runner calls = %d, want 1", len(r.calls))
	}
	if strings.Count(buf.String(), ttyNotice) != 1 {
		t.Errorf("tty notice count = %d, want 1", strings.Count(buf.String(), ttyNotice))
	}
	if !strings.Contains(buf.String(), "The Title") {
		t.Error("tty output missing title")
	}

	r2 := &hpRunner{outs: [][]byte{noGUI}, errs: []error{errors.New("exit status 1")}}
	m2 := &macPrompter{run: r2.run, runStdin: r2.runStdin}
	if _, err := m2.Text(ctx, "t", "p"); !errors.Is(err, errNoHuman) {
		t.Errorf("no tty, no GUI: err = %v, want errNoHuman", err)
	}

	if !macNoGUIOutput("oops WindowServer down") {
		t.Error("WindowServer output must count as no GUI")
	}
	if macNoGUIOutput("execution error: (-1700)") {
		t.Error("(-1700) must not count as no GUI")
	}
	r3 := &hpRunner{outs: [][]byte{[]byte("execution error: (-1700)")}, errs: []error{errors.New("exit status 1")}}
	m3 := &macPrompter{run: r3.run, runStdin: r3.runStdin}
	_, err = m3.Text(ctx, "t", "p")
	if err == nil || errors.Is(err, errNoHuman) || errors.Is(err, errCancelled) {
		t.Errorf("(-1700) Text err = %v, want a non-fallback error", err)
	}
}

func TestSelectPrompter(t *testing.T) {
	lookOK := func(string) (string, error) { return "/usr/bin/osascript", nil }
	lookFail := func(string) (string, error) { return "", errors.New("not found") }
	envNone := func(string) string { return "" }
	envSSH := func(k string) string {
		if k == "SSH_CONNECTION" {
			return "1.2.3.4 1 5.6.7.8 22"
		}
		return ""
	}
	noop := (&hpRunner{}).run
	out := io.Discard

	p, err := selectHumanPrompter("darwin", hpPipe(t), out, noop, envNone, lookOK)
	if err != nil {
		t.Fatalf("darwin pipe: %v", err)
	}
	mp, ok := p.(*macPrompter)
	if !ok {
		t.Fatalf("darwin pipe: got %T, want *macPrompter", p)
	}
	if !mp.HasGUI() || mp.tty != nil {
		t.Error("darwin pipe: want macPrompter with nil tty")
	}

	p, err = selectHumanPrompter("darwin", hpDevNull(t), out, noop, envNone, lookOK)
	mp, ok = p.(*macPrompter)
	if err != nil || !ok {
		t.Fatalf("darwin devnull: %T, %v", p, err)
	}
	if mp.tty == nil {
		t.Error("darwin devnull: want non-nil tty fallback")
	}

	p, err = selectHumanPrompter("darwin", hpDevNull(t), out, noop, envSSH, lookOK)
	if _, ok := p.(*ttyPrompter); err != nil || !ok {
		t.Errorf("darwin devnull ssh: got %T, %v; want *ttyPrompter", p, err)
	}

	p, err = selectHumanPrompter("darwin", hpPipe(t), out, noop, envSSH, lookOK)
	if !errors.Is(err, errNoHuman) || p != nil {
		t.Errorf("darwin pipe ssh: got %T, %v; want errNoHuman", p, err)
	}

	p, err = selectHumanPrompter("darwin", hpDevNull(t), out, noop, envNone, lookFail)
	if _, ok := p.(*ttyPrompter); err != nil || !ok {
		t.Errorf("darwin lookPath fail: got %T, %v; want *ttyPrompter", p, err)
	}

	p, err = selectHumanPrompter("linux", hpDevNull(t), out, noop, envNone, lookOK)
	tp, ok := p.(*ttyPrompter)
	if err != nil || !ok {
		t.Fatalf("linux devnull: %T, %v", p, err)
	}
	if tp.goos != "linux" {
		t.Errorf("linux devnull goos = %q", tp.goos)
	}
	if _, err := selectHumanPrompter("linux", hpPipe(t), out, noop, envNone, lookOK); !errors.Is(err, errNoHuman) {
		t.Errorf("linux pipe err = %v, want errNoHuman", err)
	}

	p, err = selectHumanPrompter("windows", hpDevNull(t), out, noop, envNone, lookOK)
	tp, ok = p.(*ttyPrompter)
	if err != nil || !ok {
		t.Fatalf("windows devnull: %T, %v", p, err)
	}
	if tp.goos != "windows" {
		t.Errorf("windows devnull goos = %q", tp.goos)
	}
	if _, err := selectHumanPrompter("windows", hpPipe(t), out, noop, envNone, lookOK); !errors.Is(err, errNoHuman) {
		t.Errorf("windows pipe err = %v, want errNoHuman", err)
	}

	if _, err := selectHumanPrompter("linux", strings.NewReader("x"), out, noop, envNone, lookOK); !errors.Is(err, errNoHuman) {
		t.Error("non-file reader: want errNoHuman")
	}

	if _, err := selectHumanPrompter("linux", hpDevNull(t), out, nil, envNone, lookOK); err != nil {
		t.Errorf("nil run: %v, want accepted", err)
	}
}

func TestWindowsSecretRefused(t *testing.T) {
	ctx := context.Background()
	r := &hpRunner{}
	var buf bytes.Buffer
	tp := &ttyPrompter{in: bufio.NewReader(strings.NewReader("secret\n")), out: &buf, run: r.run, goos: "windows"}
	got, err := tp.Secret(ctx, "T", "P")
	if !errors.Is(err, errNoHuman) || got != nil {
		t.Errorf("windows Secret = %q, %v; want errNoHuman", got, err)
	}
	if len(r.calls) != 0 {
		t.Errorf("windows Secret runner calls = %d, want 0", len(r.calls))
	}
	if buf.Len() != 0 {
		t.Errorf("windows Secret wrote %q, want nothing", buf.String())
	}

	r2 := &hpRunner{errs: []error{nil, nil}}
	var buf2 bytes.Buffer
	tp2 := &ttyPrompter{in: bufio.NewReader(strings.NewReader("pw\n")), out: &buf2, run: r2.run, goos: "linux"}
	got, err = tp2.Secret(ctx, "T", "P")
	if err != nil || string(got) != "pw" {
		t.Errorf("linux Secret = %q, %v; want pw", got, err)
	}
	if len(r2.calls) != 2 {
		t.Fatalf("linux Secret runner calls = %d, want 2", len(r2.calls))
	}
	stty := []string{"stty -echo < /dev/tty", "stty echo < /dev/tty"}
	for i, c := range r2.calls {
		if c.name != "/bin/sh" {
			t.Errorf("call %d name = %q, want /bin/sh", i, c.name)
		}
		if len(c.args) != 2 || c.args[0] != "-c" || c.args[1] != stty[i] {
			t.Errorf("call %d args = %q, want [-c %q]", i, c.args, stty[i])
		}
	}
	if strings.Contains(buf2.String(), "pw") {
		t.Error("secret leaked to tty output")
	}

	r3 := &hpRunner{errs: []error{errors.New("stty unavailable")}}
	var buf3 bytes.Buffer
	tp3 := &ttyPrompter{in: bufio.NewReader(strings.NewReader("pw\n")), out: &buf3, run: r3.run, goos: "linux"}
	if got, err := tp3.Secret(ctx, "T", "P"); !errors.Is(err, errNoHuman) || got != nil {
		t.Errorf("stty failure: %q, %v; want errNoHuman", got, err)
	}
	if len(r3.calls) != 1 {
		t.Errorf("stty failure calls = %d, want 1", len(r3.calls))
	}

	yn := func(input string) (bool, error) {
		tp := &ttyPrompter{in: bufio.NewReader(strings.NewReader(input)), out: &bytes.Buffer{}}
		return tp.YesNo(ctx, "T", "P", "yes", "no")
	}
	if got, err := yn("yes\n"); err != nil || !got {
		t.Errorf("YesNo yes = %v, %v; want true", got, err)
	}
	if got, err := yn("no\n"); err != nil || got {
		t.Errorf("YesNo no = %v, %v; want false", got, err)
	}
	if got, err := yn("maybe\n"); err != nil || got {
		t.Errorf("YesNo maybe = %v, %v; want false", got, err)
	}
}

func TestMacShowKeepsMessageOutOfArgv(t *testing.T) {
	const message = "確認碼 123 456"
	p := &macPrompter{runStdin: func(_ context.Context, _ string, input []byte, args ...string) ([]byte, error) {
		if strings.Contains(strings.Join(args, " "), message) || !strings.Contains(string(input), message) {
			t.Fatalf("message was not confined to stdin: args=%q script=%q", args, input)
		}
		return []byte("ok\n"), nil
	}}
	if err := p.Show(context.Background(), "title", message, "好"); err != nil {
		t.Fatal(err)
	}
}
