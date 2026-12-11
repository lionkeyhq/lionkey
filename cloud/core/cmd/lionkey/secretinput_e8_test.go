package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// newMac returns a macPrompter running scripted responses via an hpRunner.
func newMac(r *hpRunner) *macPrompter { return &macPrompter{run: r.run, runStdin: r.runStdin} }

// newTTY returns a ttyPrompter reading input and writing to a buffer.
func newTTY(input string, r *hpRunner, goos string) (*ttyPrompter, *bytes.Buffer) {
	var out bytes.Buffer
	if r == nil {
		r = &hpRunner{}
	}
	t := &ttyPrompter{in: bufioNewReader(input), out: &out, run: r.run, goos: goos}
	return t, &out
}

// bufioNewReader wraps a string in a bufio.Reader.
func bufioNewReader(s string) *bufio.Reader { return bufio.NewReader(strings.NewReader(s)) }

// evilArg is a shell-injection attempt used for source-scan tests.
const evilArg = "x\" & (do shell script \"id\") & \""

// okRun is a dialogRunner that succeeds (for stty in tty SecretChoice).
func okRun(ctx context.Context, name string, args ...string) ([]byte, error) { return nil, nil }

// TestMacSecretChoiceArgvGolden checks the exact osascript argv for SecretChoice.
func TestMacSecretChoiceArgvGolden(t *testing.T) {
	got := macSecretChoiceArgs("T", "P", []string{"取消", "儲存（AI 不能用）", "儲存並允許 AI 使用"})
	want := []string{
		"-e", "on run argv",
		"-e", "set b to items 3 thru -1 of argv",
		"-e", `set r to display dialog (item 1 of argv) with title (item 2 of argv) default answer "" with hidden answer buttons b default button (count of b) cancel button 1`,
		"-e", "return (button returned of r) & linefeed & (text returned of r)",
		"-e", "end run",
		"--", "P", "T",
		"取消", "儲存（AI 不能用）", "儲存並允許 AI 使用",
	}
	if !equalStrings(got, want) {
		t.Fatalf("argv mismatch\n got %q\nwant %q", got, want)
	}
}

// TestMacChooseArgvGolden checks the exact osascript argv for Choose.
func TestMacChooseArgvGolden(t *testing.T) {
	got := macChooseArgs("T", "P", []string{"a", "b"}, "確定", "取消")
	want := []string{
		"-e", "on run argv",
		"-e", `set r to choose from list (items 5 thru -1 of argv) with title (item 2 of argv) with prompt (item 1 of argv) OK button name (item 3 of argv) cancel button name (item 4 of argv)`,
		"-e", "if r is false then error number -128",
		"-e", "return item 1 of r",
		"-e", "end run",
		"--", "P", "T", "確定", "取消",
		"a", "b",
	}
	if !equalStrings(got, want) {
		t.Fatalf("argv mismatch\n got %q\nwant %q", got, want)
	}
}

// TestMacFileArgvGolden checks the exact osascript argv for both file builders.
func TestMacFileArgvGolden(t *testing.T) {
	got := macChooseFileArgs("挑檔案")
	want := []string{
		"-e", "on run argv",
		"-e", "return POSIX path of (choose file with prompt (item 1 of argv) with invisibles)",
		"-e", "end run",
		"--", "挑檔案",
	}
	if !equalStrings(got, want) {
		t.Fatalf("ChooseFile argv mismatch\n got %q\nwant %q", got, want)
	}
	gotS := macChooseSaveFileArgs("存哪裡", "key.bin")
	wantS := []string{
		"-e", "on run argv",
		"-e", "return POSIX path of (choose file name with prompt (item 1 of argv) default name (item 2 of argv))",
		"-e", "end run",
		"--", "存哪裡", "key.bin",
	}
	if !equalStrings(gotS, wantS) {
		t.Fatalf("ChooseSaveFile argv mismatch\n got %q\nwant %q", gotS, wantS)
	}
}

// TestMacChoice3ArgvGolden checks the exact osascript argv for Choice3.
func TestMacChoice3ArgvGolden(t *testing.T) {
	got := macChoice3Args("T", "P", [3]string{"一", "二", "三"})
	want := []string{
		"-e", "on run argv",
		"-e", `set r to display dialog (item 1 of argv) with title (item 2 of argv) buttons {(item 3 of argv), (item 4 of argv), (item 5 of argv)} default button (item 5 of argv)`,
		"-e", "return button returned of r",
		"-e", "end run",
		"--", "P", "T", "一", "二", "三",
	}
	if !equalStrings(got, want) {
		t.Fatalf("argv mismatch\n got %q\nwant %q", got, want)
	}
}

// equalStrings reports equality of two string slices.
func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// TestMacSecretChoiceSourceScan checks evil text never reaches AppleScript source.
func TestMacSecretChoiceSourceScan(t *testing.T) {
	cases := [][]string{
		macSecretChoiceArgs(evilArg, evilArg, []string{evilArg, evilArg, evilArg}),
		macChooseArgs(evilArg, evilArg, []string{evilArg, evilArg}, evilArg, evilArg),
		macChooseFileArgs(evilArg),
		macChooseSaveFileArgs(evilArg, evilArg),
		macChoice3Args(evilArg, evilArg, [3]string{evilArg, evilArg, evilArg}),
	}
	for ci, argv := range cases {
		sep := -1
		for i, a := range argv {
			if a == "--" {
				sep = i
				break
			}
		}
		if sep < 0 || sep%2 != 0 {
			t.Fatalf("case %d: bad -- separator position %d", ci, sep)
		}
		for i := 0; i < sep; i++ {
			if i%2 == 0 {
				if argv[i] != "-e" {
					t.Fatalf("case %d: element %d = %q, want -e", ci, i, argv[i])
				}
			} else if strings.Contains(argv[i], "do shell script") || strings.Contains(argv[i], "x\"") {
				t.Fatalf("case %d: source element %d contains evil text %q", ci, i, argv[i])
			}
		}
		for _, a := range argv[sep:] {
			if strings.Contains(a, evilArg) && a != evilArg {
				t.Fatalf("case %d: evil text mangled: %q", ci, a)
			}
		}
		foundEvil := false
		for _, a := range argv[sep+1:] {
			if a == evilArg {
				foundEvil = true
			}
		}
		if !foundEvil {
			t.Fatalf("case %d: evil strings must appear after --", ci)
		}
	}
}

// cannedRunner returns an hpRunner with the given outputs and errors.
func cannedRunner(outs []string, errs []error) *hpRunner {
	r := &hpRunner{}
	for _, o := range outs {
		r.outs = append(r.outs, []byte(o))
	}
	r.errs = append(r.errs, errs...)
	for len(r.errs) < len(r.outs) {
		r.errs = append(r.errs, nil)
	}
	return r
}

// err128 simulates an osascript cancel failure.
func err128() error { return errors.New("exit status 1") }

// TestMacSecretChoiceParse covers the parsing rules of SecretChoice.
func TestMacSecretChoiceParse(t *testing.T) {
	buttons := []string{"取消", "儲存（AI 不能用）", "儲存並允許 AI 使用"}
	r := cannedRunner([]string{
		"儲存並允許 AI 使用\nsk-123\n",
		"儲存（AI 不能用）\nline1\nline2\n",
		"取消\nx\n",
		"取消",
		"execution error: User canceled. (-128)\n",
	}, []error{nil, nil, nil, nil, err128()})
	m := newMac(r)
	ctx := context.Background()
	sec, btn, err := m.SecretChoice(ctx, "t", "p", buttons)
	if err != nil || string(sec) != "sk-123" || btn != "儲存並允許 AI 使用" {
		t.Fatalf("case 1: sec=%q btn=%q err=%v", sec, btn, err)
	}
	sec, btn, err = m.SecretChoice(ctx, "t", "p", buttons)
	if err != nil || string(sec) != "line1\nline2" || btn != "儲存（AI 不能用）" {
		t.Fatalf("case 2: sec=%q btn=%q err=%v", sec, btn, err)
	}
	_, _, err = m.SecretChoice(ctx, "t", "p", buttons)
	if err == nil || err.Error() != "unexpected dialog answer" || errors.Is(err, errCancelled) {
		t.Fatalf("case 3 cancel button: err=%v", err)
	}
	_, _, err = m.SecretChoice(ctx, "t", "p", buttons)
	if err == nil || err.Error() != "unexpected dialog answer" {
		t.Fatalf("case 4 no newline: err=%v", err)
	}
	_, _, err = m.SecretChoice(ctx, "t", "p", buttons)
	if !errors.Is(err, errCancelled) {
		t.Fatalf("case 5: want errCancelled, got %v", err)
	}
	// invalid button sets must never invoke osascript
	r2 := &hpRunner{}
	m2 := newMac(r2)
	for _, bad := range [][]string{
		{"取消"},
		{"a", "b", "c", "d"},
		{"a", "a", "b"},
	} {
		_, _, err = m2.SecretChoice(ctx, "t", "p", bad)
		if err == nil || err.Error() != "invalid dialog arguments" {
			t.Fatalf("bad buttons %q: err=%v", bad, err)
		}
	}
	if len(r2.calls) != 0 {
		t.Fatalf("runner was called %d times for invalid buttons", len(r2.calls))
	}
}

// TestMacSecretChoiceNoGUIFallsBackToTTY checks the tty fallback after a no-GUI failure.
func TestMacSecretChoiceNoGUIFallsBackToTTY(t *testing.T) {
	r := &hpRunner{outs: [][]byte{[]byte("No user interaction allowed. (-1713)\n")}, errs: []error{errors.New("exit status 1")}}
	tty := &ttyPrompter{in: bufioNewReader("s3cret\n2\n"), out: &bytes.Buffer{}, run: okRun, goos: "darwin"}
	m := &macPrompter{run: r.run, runStdin: r.runStdin, tty: tty}
	sec, btn, err := m.SecretChoice(context.Background(), "t", "p", []string{"取消", "A", "B"})
	if err != nil || string(sec) != "s3cret" || btn != "B" {
		t.Fatalf("fallback: sec=%q btn=%q err=%v", sec, btn, err)
	}
	if !m.noGUI {
		t.Fatal("noGUI flag should be set after no-GUI failure")
	}
	r2 := &hpRunner{outs: [][]byte{[]byte("No user interaction allowed. (-1713)\n")}, errs: []error{errors.New("exit status 1")}}
	m2 := &macPrompter{run: r2.run, runStdin: r2.runStdin}
	_, _, err = m2.SecretChoice(context.Background(), "t", "p", []string{"取消", "A", "B"})
	if !errors.Is(err, errNoHuman) {
		t.Fatalf("nil tty: want errNoHuman, got %v", err)
	}
}

// TestMacChooseParse covers the parsing rules of Choose.
func TestMacChooseParse(t *testing.T) {
	items := []string{"a", "b", "c"}
	r := cannedRunner([]string{"b\n", "zz\n", "execution error: User canceled. (-128)\n"}, []error{nil, nil, err128()})
	m := newMac(r)
	ctx := context.Background()
	got, err := m.Choose(ctx, "t", "p", items, "ok", "cancel")
	if err != nil || got != "b" {
		t.Fatalf("item answer: got=%q err=%v", got, err)
	}
	_, err = m.Choose(ctx, "t", "p", items, "ok", "cancel")
	if err == nil || err.Error() != "unexpected dialog answer" {
		t.Fatalf("unknown answer: err=%v", err)
	}
	_, err = m.Choose(ctx, "t", "p", items, "ok", "cancel")
	if !errors.Is(err, errCancelled) {
		t.Fatalf("cancel: want errCancelled, got %v", err)
	}
	r2 := &hpRunner{}
	m2 := newMac(r2)
	many := make([]string, 51)
	for i := range many {
		many[i] = fmt.Sprintf("i%d", i)
	}
	badCases := [][]string{
		nil, {""}, {"a\nb"}, {"a", "a"}, many,
	}
	for _, bad := range badCases {
		_, err = m2.Choose(ctx, "t", "p", bad, "ok", "cancel")
		if err == nil || err.Error() != "invalid dialog arguments" {
			t.Fatalf("bad items %q: err=%v", bad, err)
		}
	}
	for _, pair := range [][2]string{{"", "cancel"}, {"ok", ""}} {
		_, err = m2.Choose(ctx, "t", "p", items, pair[0], pair[1])
		if err == nil || err.Error() != "invalid dialog arguments" {
			t.Fatalf("bad buttons %q: err=%v", pair, err)
		}
	}
	if len(r2.calls) != 0 {
		t.Fatalf("runner was called %d times for invalid args", len(r2.calls))
	}
}

// TestMacFileParse covers ChooseFile and ChooseSaveFile result validation.
func TestMacFileParse(t *testing.T) {
	dir := t.TempDir()
	fpath := filepath.Join(dir, "data.bin")
	if err := os.WriteFile(fpath, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	osascript := func(o string) *hpRunner {
		return &hpRunner{outs: [][]byte{[]byte(o)}, errs: []error{nil}}
	}
	ctx := context.Background()
	got, err := newMac(osascript(fpath+"\n")).ChooseFile(ctx, "p")
	if err != nil || got != filepath.Clean(fpath) {
		t.Fatalf("regular file: got=%q err=%v", got, err)
	}
	_, err = newMac(osascript("data.bin\n")).ChooseFile(ctx, "p")
	if err == nil || err.Error() != "unexpected dialog answer" {
		t.Fatalf("relative: err=%v", err)
	}
	_, err = newMac(osascript(dir+"\n")).ChooseFile(ctx, "p")
	if err == nil || err.Error() != "chosen file is not a regular file" {
		t.Fatalf("directory: err=%v", err)
	}
	_, err = newMac(osascript(filepath.Join(dir, "missing")+"\n")).ChooseFile(ctx, "p")
	if err == nil || err.Error() != "chosen file is not a regular file" {
		t.Fatalf("missing: err=%v", err)
	}
	_, err = newMac(cannedRunner([]string{"execution error: User canceled. (-128)\n"}, []error{err128()})).ChooseFile(ctx, "p")
	if !errors.Is(err, errCancelled) {
		t.Fatalf("cancel: want errCancelled, got %v", err)
	}
	newPath := filepath.Join(dir, "out.bin")
	got, err = newMac(osascript(newPath+"\n")).ChooseSaveFile(ctx, "p", "out.bin")
	if err != nil || got != filepath.Clean(newPath) {
		t.Fatalf("save file: got=%q err=%v", got, err)
	}
	_, err = newMac(osascript("out.bin\n")).ChooseSaveFile(ctx, "p", "out.bin")
	if err == nil || err.Error() != "unexpected dialog answer" {
		t.Fatalf("save relative: err=%v", err)
	}
}

// TestMacChoice3Parse covers the parsing rules of Choice3.
func TestMacChoice3Parse(t *testing.T) {
	buttons := [3]string{"一", "二", "三"}
	r := cannedRunner([]string{"一\n", "二\n", "三\n", "nope\n", "execution error: User canceled. (-128)\n"}, []error{nil, nil, nil, nil, err128()})
	m := newMac(r)
	ctx := context.Background()
	for i, want := range buttons {
		got, err := m.Choice3(ctx, "t", "p", buttons)
		if err != nil || got != want {
			t.Fatalf("button %d: got=%q err=%v", i, got, err)
		}
	}
	_, err := m.Choice3(ctx, "t", "p", buttons)
	if err == nil || err.Error() != "unexpected dialog answer" {
		t.Fatalf("unknown button: err=%v", err)
	}
	_, err = m.Choice3(ctx, "t", "p", buttons)
	if !errors.Is(err, errCancelled) {
		t.Fatalf("cancel: want errCancelled, got %v", err)
	}
	r2 := &hpRunner{}
	m2 := newMac(r2)
	_, err = m2.Choice3(ctx, "t", "p", [3]string{"a", "a", "b"})
	if err == nil || err.Error() != "invalid dialog arguments" {
		t.Fatalf("duplicates: err=%v", err)
	}
	if len(r2.calls) != 0 {
		t.Fatalf("runner was called %d times for invalid buttons", len(r2.calls))
	}
}

// TestTTYChoose covers tty Choose, Choice3 and SecretChoice.
func TestTTYChoose(t *testing.T) {
	ctx := context.Background()
	tty, out := newTTY("2\n", &hpRunner{}, "darwin")
	tty.run = okRun
	got, err := tty.Choose(ctx, "t", "p", []string{"a", "b", "c"}, "ok", "cancel")
	if err != nil || got != "b" {
		t.Fatalf("choose: got=%q err=%v", got, err)
	}
	s := out.String()
	for _, want := range []string{"  1) a\n", "  2) b\n", "  3) c\n"} {
		if !strings.Contains(s, want) {
			t.Fatalf("output %q missing %q", s, want)
		}
	}
	for _, in := range []string{"\n", "0\n", "4\n", "x\n"} {
		tty, _ := newTTY(in, nil, "darwin")
		tty.run = okRun
		_, err := tty.Choose(ctx, "t", "p", []string{"a", "b", "c"}, "ok", "cancel")
		if !errors.Is(err, errCancelled) {
			t.Fatalf("input %q: want errCancelled, got %v", in, err)
		}
	}
	// EOF cancels
	tty, _ = newTTY("", nil, "darwin")
	tty.run = okRun
	_, err = tty.Choose(ctx, "t", "p", []string{"a", "b"}, "ok", "cancel")
	if !errors.Is(err, errCancelled) {
		t.Fatalf("EOF: want errCancelled, got %v", err)
	}
	// Choice3
	tty, _ = newTTY("3\n", nil, "darwin")
	tty.run = okRun
	buttons := [3]string{"一", "二", "三"}
	got, err = tty.Choice3(ctx, "t", "p", buttons)
	if err != nil || got != buttons[2] {
		t.Fatalf("choice3: got=%q err=%v", got, err)
	}
	// SecretChoice success
	tty, _ = newTTY("pw\n1\n", nil, "darwin")
	tty.run = okRun
	sec, btn, err := tty.SecretChoice(ctx, "t", "p", []string{"取消", "A", "B"})
	if err != nil || string(sec) != "pw" || btn != "A" {
		t.Fatalf("secretchoice: sec=%q btn=%q err=%v", sec, btn, err)
	}
	// SecretChoice menu failure cancels
	tty, _ = newTTY("pw\n9\n", nil, "darwin")
	tty.run = okRun
	_, _, err = tty.SecretChoice(ctx, "t", "p", []string{"取消", "A", "B"})
	if !errors.Is(err, errCancelled) {
		t.Fatalf("secretchoice bad menu: want errCancelled, got %v", err)
	}
}

// TestTTYFile covers tty ChooseFile and ChooseSaveFile.
func TestTTYFile(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	fpath := filepath.Join(dir, "data.bin")
	if err := os.WriteFile(fpath, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	tty, _ := newTTY(fpath+"\n", nil, "darwin")
	tty.run = okRun
	got, err := tty.ChooseFile(ctx, "挑檔案")
	if err != nil || got != filepath.Clean(fpath) {
		t.Fatalf("choosefile: got=%q err=%v", got, err)
	}
	tty, _ = newTTY("\n", nil, "darwin")
	tty.run = okRun
	_, err = tty.ChooseFile(ctx, "挑檔案")
	if !errors.Is(err, errCancelled) {
		t.Fatalf("choosefile enter: want errCancelled, got %v", err)
	}
	tty, _ = newTTY("a.txt\n", nil, "darwin")
	tty.run = okRun
	_, err = tty.ChooseFile(ctx, "挑檔案")
	if err == nil || err.Error() != "please type an absolute path" {
		t.Fatalf("choosefile relative: err=%v", err)
	}
	tty, _ = newTTY(dir+"\n", nil, "darwin")
	tty.run = okRun
	_, err = tty.ChooseFile(ctx, "挑檔案")
	if err == nil || err.Error() != "chosen file is not a regular file" {
		t.Fatalf("choosefile dir: err=%v", err)
	}
	// ChooseSaveFile: new path, no leftovers
	savePath := filepath.Join(dir, "new.bin")
	tty, _ = newTTY(savePath+"\n", nil, "darwin")
	tty.run = okRun
	got, err = tty.ChooseSaveFile(ctx, "存哪裡", "new.bin")
	if err != nil || got != filepath.Clean(savePath) {
		t.Fatalf("savefile: got=%q err=%v", got, err)
	}
	entries, err2 := os.ReadDir(dir)
	if err2 != nil {
		t.Fatal(err2)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".lionkey-write-test-") {
			t.Fatalf("leftover temp file %q", e.Name())
		}
	}
	// existing file
	tty, _ = newTTY(fpath+"\n", nil, "darwin")
	tty.run = okRun
	_, err = tty.ChooseSaveFile(ctx, "存哪裡", "x")
	if err == nil || err.Error() != "file already exists" {
		t.Fatalf("savefile exists: err=%v", err)
	}
	// parent does not exist
	missing := filepath.Join(dir, "nodir", "x.bin")
	tty, _ = newTTY(missing+"\n", nil, "darwin")
	tty.run = okRun
	_, err = tty.ChooseSaveFile(ctx, "存哪裡", "x")
	if err == nil || err.Error() != "folder is not writable" {
		t.Fatalf("savefile missing parent: err=%v", err)
	}
	// Enter cancels
	tty, _ = newTTY("\n", nil, "darwin")
	tty.run = okRun
	_, err = tty.ChooseSaveFile(ctx, "存哪裡", "x")
	if !errors.Is(err, errCancelled) {
		t.Fatalf("savefile enter: want errCancelled, got %v", err)
	}
}

// dummy import placeholders satisfied below
var _ = context.Background
