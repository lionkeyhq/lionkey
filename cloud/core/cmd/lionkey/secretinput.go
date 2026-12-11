package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
)

// humanPrompter collects all human-only inputs. Secrets and ceremony words must
// come from a person through a native dialog, never from an AI agent that may
// be running on the same computer.
type humanPrompter interface {
	Secret(ctx context.Context, title, prompt string) ([]byte, error) // hidden input
	Text(ctx context.Context, title, prompt string) (string, error)   // visible input (ceremony words)
	YesNo(ctx context.Context, title, prompt, yes, no string) (bool, error)
	Show(ctx context.Context, title, text, button string) error
	HasGUI() bool
	SecretChoice(ctx context.Context, title, prompt string, buttons []string) ([]byte, string, error)    // hidden input + 2..3 buttons; buttons[0] is the cancel button, the last is the default
	Choose(ctx context.Context, title, prompt string, items []string, ok, cancel string) (string, error) // choose one item from a list
	ChooseFile(ctx context.Context, prompt string) (string, error)                                       // pick an existing file, absolute path
	ChooseSaveFile(ctx context.Context, prompt, defaultName string) (string, error)                      // pick a new file path to save to
	Choice3(ctx context.Context, title, prompt string, buttons [3]string) (string, error)                // three buttons, returns the clicked name; the last is the default
}

var errNoHuman = errors.New("lionkey needs a person here: open a Terminal window and run this command yourself")
var errCancelled = errors.New("cancelled")

// errMacNoGUI is internal: osascript reported that no window server / user
// interaction is available.
var errMacNoGUI = errors.New("no GUI session for dialogs")

var humanPrompterFor = selectHumanPrompter

const osascriptPath = "/usr/bin/osascript"
const ttyNotice = "（這台電腦沒有視窗環境，改在終端機輸入。請確定是你本人在打字。）"

// Argument builders describe scripts and their dialog values for osa.

func macSecretArgs(title, prompt string) []string {
	return []string{
		"-e", "on run argv",
		"-e", `set r to display dialog (item 1 of argv) with title (item 2 of argv) default answer "" with hidden answer`,
		"-e", "return text returned of r",
		"-e", "end run",
		"--", prompt, title,
	}
}

func macTextArgs(title, prompt string) []string {
	return []string{
		"-e", "on run argv",
		"-e", `set r to display dialog (item 1 of argv) with title (item 2 of argv) default answer ""`,
		"-e", "return text returned of r",
		"-e", "end run",
		"--", prompt, title,
	}
}

func macYesNoArgs(title, prompt, yes, no string) []string {
	return []string{
		"-e", "on run argv",
		"-e", `set r to display dialog (item 1 of argv) with title (item 2 of argv) buttons {(item 4 of argv), (item 3 of argv)} default button (item 4 of argv)`,
		"-e", "return button returned of r",
		"-e", "end run",
		"--", prompt, title, yes, no,
	}
}

func macShowArgs(title, text, button string) []string {
	return []string{
		"-e", "on run argv",
		"-e", `display dialog (item 1 of argv) with title (item 2 of argv) buttons {(item 3 of argv)} default button (item 3 of argv)`,
		"-e", `return "ok"`,
		"-e", "end run",
		"--", text, title, button,
	}
}

func macNoGUIOutput(out string) bool {
	return strings.Contains(out, "No user interaction allowed") ||
		strings.Contains(out, "(-1713)") ||
		strings.Contains(out, "WindowServer")
}

type macPrompter struct {
	run      dialogRunner
	runStdin func(ctx context.Context, name string, stdin []byte, args ...string) ([]byte, error)
	tty      *ttyPrompter // fallback when osascript reports no GUI; may be nil
	noGUI    bool
}

// osa runs osascript and strips exactly one trailing newline from the output.
func (m *macPrompter) osa(ctx context.Context, args []string) (string, error) {
	var lines, values []string
	for i := 0; i < len(args); i++ {
		if args[i] == "--" {
			values = args[i+1:]
			break
		}
		if args[i] == "-e" && i+1 < len(args) {
			i++
			lines = append(lines, args[i])
		}
	}
	quoted := make([]string, len(values))
	for i, value := range values {
		value = strings.ReplaceAll(value, `\`, `\\`)
		value = strings.ReplaceAll(value, `"`, `\"`)
		value = strings.ReplaceAll(value, "\r", `" & return & "`)
		value = strings.ReplaceAll(value, "\n", `" & linefeed & "`)
		quoted[i] = `"` + value + `"`
	}
	lines[0] = "on run\nset argv to {" + strings.Join(quoted, ", ") + "}"
	runner := m.runStdin
	if runner == nil {
		runner = runDialogCommandStdin
	}
	out, err := runner(ctx, osascriptPath, []byte(strings.Join(lines, "\n")), "-")
	return m.osaResult(out, err)
}

func (m *macPrompter) osaResult(out []byte, err error) (string, error) {
	if err != nil {
		s := string(out)
		if strings.Contains(s, "(-128)") {
			return "", errCancelled
		}
		if macNoGUIOutput(s) {
			m.noGUI = true
			return "", errMacNoGUI
		}
		return "", fmt.Errorf("dialog failed: %w", err)
	}
	return strings.TrimSuffix(string(out), "\n"), nil
}

func (m *macPrompter) Text(ctx context.Context, title, prompt string) (string, error) {
	if !m.noGUI {
		r, err := m.osa(ctx, macTextArgs(title, prompt))
		if err == nil {
			return r, nil
		}
		if !errors.Is(err, errMacNoGUI) {
			return "", err
		}
	}
	if m.tty == nil {
		return "", errNoHuman
	}
	return m.tty.Text(ctx, title, prompt)
}

func (m *macPrompter) Secret(ctx context.Context, title, prompt string) ([]byte, error) {
	if !m.noGUI {
		r, err := m.osa(ctx, macSecretArgs(title, prompt))
		if err == nil {
			return []byte(r), nil
		}
		if !errors.Is(err, errMacNoGUI) {
			return nil, err
		}
	}
	if m.tty == nil {
		return nil, errNoHuman
	}
	return m.tty.Secret(ctx, title, prompt)
}

func (m *macPrompter) YesNo(ctx context.Context, title, prompt, yes, no string) (bool, error) {
	if !m.noGUI {
		r, err := m.osa(ctx, macYesNoArgs(title, prompt, yes, no))
		if err == nil {
			switch r {
			case yes:
				return true, nil
			case no:
				return false, nil
			default:
				return false, errors.New("unexpected dialog answer")
			}
		}
		if !errors.Is(err, errMacNoGUI) {
			return false, err
		}
	}
	if m.tty == nil {
		return false, errNoHuman
	}
	return m.tty.YesNo(ctx, title, prompt, yes, no)
}

func (m *macPrompter) Show(ctx context.Context, title, text, button string) error {
	if !m.noGUI {
		_, err := m.osa(ctx, macShowArgs(title, text, button))
		if err == nil {
			return nil
		}
		if !errors.Is(err, errMacNoGUI) {
			return err
		}
	}
	if m.tty == nil {
		return errNoHuman
	}
	return m.tty.Show(ctx, title, text, button)
}

func (m *macPrompter) HasGUI() bool { return !m.noGUI }

// ttyPrompter is only a weak fallback: an AI agent running as the same user
// can allocate a pty and fake a TTY, so terminal input alone does not prove
// that a human is typing.
type ttyPrompter struct {
	in      *bufio.Reader
	out     io.Writer
	run     dialogRunner // used only for stty
	goos    string
	noticed bool
}

func (t *ttyPrompter) notice() {
	if t.noticed {
		return
	}
	t.noticed = true
	io.WriteString(t.out, ttyNotice+"\n")
}

func (t *ttyPrompter) header(title, prompt string) {
	io.WriteString(t.out, "\n== "+title+" ==\n"+prompt+"\n")
}

func (t *ttyPrompter) readLine() (string, error) {
	line, err := t.in.ReadString('\n')
	if err != nil && err != io.EOF {
		return "", err
	}
	if err == io.EOF && line == "" {
		return "", errCancelled
	}
	line = strings.TrimSuffix(line, "\n")
	return strings.TrimSuffix(line, "\r"), nil
}

func (t *ttyPrompter) Text(ctx context.Context, title, prompt string) (string, error) {
	t.notice()
	t.header(title, prompt)
	io.WriteString(t.out, "> ")
	return t.readLine()
}

func (t *ttyPrompter) Secret(ctx context.Context, title, prompt string) ([]byte, error) {
	if t.goos == "windows" {
		// v1 has no hidden console input; refuse rather than echo a secret.
		return nil, errNoHuman
	}
	t.notice()
	t.header(title, prompt)
	if _, err := t.run(ctx, "/bin/sh", "-c", "stty -echo < /dev/tty"); err != nil {
		return nil, errNoHuman
	}
	defer t.run(context.Background(), "/bin/sh", "-c", "stty echo < /dev/tty")
	io.WriteString(t.out, "> ")
	line, err := t.readLine()
	io.WriteString(t.out, "\n")
	if err != nil {
		return nil, err
	}
	return []byte(line), nil
}

func (t *ttyPrompter) YesNo(ctx context.Context, title, prompt, yes, no string) (bool, error) {
	t.notice()
	t.header(title, prompt)
	io.WriteString(t.out, "輸入 "+yes+" 或 "+no+": ")
	line, err := t.readLine()
	if err != nil {
		return false, err
	}
	return strings.TrimSpace(line) == yes, nil
}

func (t *ttyPrompter) Show(ctx context.Context, title, text, button string) error {
	t.notice()
	t.header(title, text)
	io.WriteString(t.out, "["+button+"] 按 Enter 繼續\n")
	if _, err := t.readLine(); err != nil && err != io.EOF && err != errCancelled {
		return err
	}
	return nil
}

func (t *ttyPrompter) HasGUI() bool { return false }

func isCharDevice(in io.Reader) bool {
	f, ok := in.(*os.File)
	if !ok {
		return false
	}
	st, err := f.Stat()
	if err != nil {
		return false
	}
	return st.Mode()&os.ModeCharDevice != 0
}

func selectHumanPrompter(goos string, in io.Reader, out io.Writer, run dialogRunner, getenv func(string) string, lookPath func(string) (string, error)) (humanPrompter, error) {
	if run == nil {
		run = runDialogCommand
	}
	var tty *ttyPrompter
	if isCharDevice(in) {
		tty = &ttyPrompter{in: bufio.NewReader(in), out: out, run: run, goos: goos}
	}
	if goos == "darwin" {
		if _, err := lookPath(osascriptPath); err == nil &&
			getenv("SSH_CONNECTION") == "" && getenv("SSH_TTY") == "" {
			return &macPrompter{run: run, runStdin: runDialogCommandStdin, tty: tty}, nil
		}
	}
	if tty != nil {
		return tty, nil
	}
	return nil, errNoHuman
}

// dialogRunner runs an external dialog program (osascript); tests replace it.
type dialogRunner func(ctx context.Context, name string, args ...string) ([]byte, error)

// runDialogCommand runs a dialog program and returns its combined output.
func runDialogCommand(ctx context.Context, name string, args ...string) ([]byte, error) {
	return exec.CommandContext(ctx, name, args...).CombinedOutput()
}

// runDialogCommandStdin supplies a script without exposing it in argv.
func runDialogCommandStdin(ctx context.Context, name string, stdin []byte, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Stdin = bytes.NewReader(stdin)
	return cmd.CombinedOutput()
}
