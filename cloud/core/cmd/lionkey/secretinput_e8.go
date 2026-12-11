package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// errInvalidDialog reports dialog arguments that do not meet the required shape.
var errInvalidDialog = errors.New("invalid dialog arguments")

// validList reports whether names are non-empty, newline-free and pairwise distinct.
func validList(names []string) bool {
	seen := make(map[string]bool, len(names))
	for _, n := range names {
		if n == "" || strings.Contains(n, "\n") || seen[n] {
			return false
		}
		seen[n] = true
	}
	return true
}

// validateSecretChoiceButtons checks the 2..3 button rule for SecretChoice.
func validateSecretChoiceButtons(buttons []string) error {
	if len(buttons) < 2 || len(buttons) > 3 || !validList(buttons) {
		return errInvalidDialog
	}
	return nil
}

// validateChooseItems checks the 1..50 item rule plus button names for Choose.
func validateChooseItems(items []string, ok, cancel string) error {
	if len(items) < 1 || len(items) > 50 || !validList(items) || ok == "" || cancel == "" {
		return errInvalidDialog
	}
	return nil
}

// validateChoice3Buttons checks the three button names for Choice3.
func validateChoice3Buttons(buttons [3]string) error {
	if !validList(buttons[:]) {
		return errInvalidDialog
	}
	return nil
}

// macSecretChoiceArgs builds the osascript argv for a hidden-input dialog with 2..3 buttons.
func macSecretChoiceArgs(title, prompt string, buttons []string) []string {
	args := []string{
		"-e", "on run argv",
		"-e", "set b to items 3 thru -1 of argv",
		"-e", `set r to display dialog (item 1 of argv) with title (item 2 of argv) default answer "" with hidden answer buttons b default button (count of b) cancel button 1`,
		"-e", "return (button returned of r) & linefeed & (text returned of r)",
		"-e", "end run",
		"--", prompt, title,
	}
	return append(args, buttons...)
}

// macChooseArgs builds the osascript argv for choosing one item from a list.
func macChooseArgs(title, prompt string, items []string, ok, cancel string) []string {
	args := []string{
		"-e", "on run argv",
		"-e", `set r to choose from list (items 5 thru -1 of argv) with title (item 2 of argv) with prompt (item 1 of argv) OK button name (item 3 of argv) cancel button name (item 4 of argv)`,
		"-e", "if r is false then error number -128",
		"-e", "return item 1 of r",
		"-e", "end run",
		"--", prompt, title, ok, cancel,
	}
	return append(args, items...)
}

// macChooseFileArgs builds the osascript argv for picking an existing file.
func macChooseFileArgs(prompt string) []string {
	return []string{
		"-e", "on run argv",
		"-e", "return POSIX path of (choose file with prompt (item 1 of argv) with invisibles)",
		"-e", "end run",
		"--", prompt,
	}
}

// macChooseSaveFileArgs builds the osascript argv for picking a save path.
func macChooseSaveFileArgs(prompt, defaultName string) []string {
	return []string{
		"-e", "on run argv",
		"-e", "return POSIX path of (choose file name with prompt (item 1 of argv) default name (item 2 of argv))",
		"-e", "end run",
		"--", prompt, defaultName,
	}
}

// macChoice3Args builds the osascript argv for a three-button dialog.
func macChoice3Args(title, prompt string, buttons [3]string) []string {
	return []string{
		"-e", "on run argv",
		"-e", "set r to display dialog (item 1 of argv) with title (item 2 of argv) buttons {(item 3 of argv), (item 4 of argv), (item 5 of argv)} default button (item 5 of argv)",
		"-e", "return button returned of r",
		"-e", "end run",
		"--", prompt, title, buttons[0], buttons[1], buttons[2],
	}
}

// ttyMenu prints a numbered menu and returns the chosen item; empty or invalid input cancels.
func (t *ttyPrompter) ttyMenu(items []string) (string, error) {
	for i, it := range items {
		fmt.Fprintf(t.out, "  %d) %s\n", i+1, it)
	}
	io.WriteString(t.out, "輸入編號（Enter 取消）: ")
	line, err := t.readLine()
	if err != nil {
		return "", err
	}
	n, err := strconv.Atoi(strings.TrimSpace(line))
	if err != nil || n < 1 || n > len(items) {
		return "", errCancelled
	}
	return items[n-1], nil
}

// SecretChoice asks for hidden input plus a button choice on macOS, falling back to the tty.
func (m *macPrompter) SecretChoice(ctx context.Context, title, prompt string, buttons []string) ([]byte, string, error) {
	if err := validateSecretChoiceButtons(buttons); err != nil {
		return nil, "", err
	}
	if !m.noGUI {
		r, err := m.osa(ctx, macSecretChoiceArgs(title, prompt, buttons))
		if err == nil {
			parts := strings.SplitN(r, "\n", 2)
			if len(parts) != 2 {
				return nil, "", errors.New("unexpected dialog answer")
			}
			button, secret := parts[0], parts[1]
			for _, b := range buttons[1:] {
				if button == b {
					return []byte(secret), button, nil
				}
			}
			return nil, "", errors.New("unexpected dialog answer")
		}
		if !errors.Is(err, errMacNoGUI) {
			return nil, "", err
		}
	}
	if m.tty == nil {
		return nil, "", errNoHuman
	}
	return m.tty.SecretChoice(ctx, title, prompt, buttons)
}

// Choose asks the user to pick one item from a list on macOS, falling back to the tty.
func (m *macPrompter) Choose(ctx context.Context, title, prompt string, items []string, ok, cancel string) (string, error) {
	if err := validateChooseItems(items, ok, cancel); err != nil {
		return "", err
	}
	if !m.noGUI {
		r, err := m.osa(ctx, macChooseArgs(title, prompt, items, ok, cancel))
		if err == nil {
			for _, it := range items {
				if r == it {
					return r, nil
				}
			}
			return "", errors.New("unexpected dialog answer")
		}
		if !errors.Is(err, errMacNoGUI) {
			return "", err
		}
	}
	if m.tty == nil {
		return "", errNoHuman
	}
	return m.tty.Choose(ctx, title, prompt, items, ok, cancel)
}

// ChooseFile asks the user to pick an existing file on macOS, falling back to the tty.
func (m *macPrompter) ChooseFile(ctx context.Context, prompt string) (string, error) {
	if !m.noGUI {
		r, err := m.osa(ctx, macChooseFileArgs(prompt))
		if err == nil {
			if !filepath.IsAbs(r) || strings.Contains(r, "\n") {
				return "", errors.New("unexpected dialog answer")
			}
			info, statErr := os.Stat(r)
			if statErr != nil || !info.Mode().IsRegular() {
				return "", errors.New("chosen file is not a regular file")
			}
			return filepath.Clean(r), nil
		}
		if !errors.Is(err, errMacNoGUI) {
			return "", err
		}
	}
	if m.tty == nil {
		return "", errNoHuman
	}
	return m.tty.ChooseFile(ctx, prompt)
}

// ChooseSaveFile asks the user for a new save path on macOS, falling back to the tty.
func (m *macPrompter) ChooseSaveFile(ctx context.Context, prompt, defaultName string) (string, error) {
	if !m.noGUI {
		r, err := m.osa(ctx, macChooseSaveFileArgs(prompt, defaultName))
		if err == nil {
			if !filepath.IsAbs(r) || strings.Contains(r, "\n") {
				return "", errors.New("unexpected dialog answer")
			}
			return filepath.Clean(r), nil
		}
		if !errors.Is(err, errMacNoGUI) {
			return "", err
		}
	}
	if m.tty == nil {
		return "", errNoHuman
	}
	return m.tty.ChooseSaveFile(ctx, prompt, defaultName)
}

// Choice3 shows a three-button dialog on macOS, falling back to the tty.
func (m *macPrompter) Choice3(ctx context.Context, title, prompt string, buttons [3]string) (string, error) {
	if err := validateChoice3Buttons(buttons); err != nil {
		return "", err
	}
	if !m.noGUI {
		r, err := m.osa(ctx, macChoice3Args(title, prompt, buttons))
		if err == nil {
			for _, b := range buttons {
				if r == b {
					return r, nil
				}
			}
			return "", errors.New("unexpected dialog answer")
		}
		if !errors.Is(err, errMacNoGUI) {
			return "", err
		}
	}
	if m.tty == nil {
		return "", errNoHuman
	}
	return m.tty.Choice3(ctx, title, prompt, buttons)
}

// SecretChoice asks for hidden input and then a numbered button choice on the tty.
func (t *ttyPrompter) SecretChoice(ctx context.Context, title, prompt string, buttons []string) ([]byte, string, error) {
	if err := validateSecretChoiceButtons(buttons); err != nil {
		return nil, "", err
	}
	secret, err := t.Secret(ctx, title, prompt)
	if err != nil {
		return nil, "", err
	}
	t.notice()
	t.header(title, prompt)
	button, err := t.ttyMenu(buttons[1:])
	if err != nil {
		for i := range secret {
			secret[i] = 0
		}
		return nil, "", errCancelled
	}
	return secret, button, nil
}

// Choose prints a numbered list on the tty and returns the chosen item.
func (t *ttyPrompter) Choose(ctx context.Context, title, prompt string, items []string, ok, cancel string) (string, error) {
	if err := validateChooseItems(items, ok, cancel); err != nil {
		return "", err
	}
	t.notice()
	t.header(title, prompt)
	return t.ttyMenu(items)
}

// ChooseFile asks for an absolute path to an existing file on the tty.
func (t *ttyPrompter) ChooseFile(ctx context.Context, prompt string) (string, error) {
	t.notice()
	t.header("lionkey", prompt)
	io.WriteString(t.out, "輸入檔案的完整路徑（Enter 取消）: ")
	line, err := t.readLine()
	if err != nil {
		return "", err
	}
	line = strings.TrimSpace(line)
	if line == "" {
		return "", errCancelled
	}
	if !filepath.IsAbs(line) {
		return "", errors.New("please type an absolute path")
	}
	info, statErr := os.Stat(line)
	if statErr != nil || !info.Mode().IsRegular() {
		return "", errors.New("chosen file is not a regular file")
	}
	return filepath.Clean(line), nil
}

// ChooseSaveFile asks for a new absolute save path on the tty and checks its folder.
func (t *ttyPrompter) ChooseSaveFile(ctx context.Context, prompt, defaultName string) (string, error) {
	t.notice()
	t.header("lionkey", prompt)
	fmt.Fprintf(t.out, "輸入要儲存的完整路徑（Enter 取消，建議檔名 %s）: ", defaultName)
	line, err := t.readLine()
	if err != nil {
		return "", err
	}
	line = strings.TrimSpace(line)
	if line == "" {
		return "", errCancelled
	}
	if !filepath.IsAbs(line) {
		return "", errors.New("please type an absolute path")
	}
	if _, statErr := os.Lstat(line); !os.IsNotExist(statErr) {
		return "", errors.New("file already exists")
	}
	parent := filepath.Dir(line)
	f, tmpErr := os.CreateTemp(parent, ".lionkey-write-test-*")
	if tmpErr != nil {
		return "", errors.New("folder is not writable")
	}
	f.Close()
	os.Remove(f.Name())
	return filepath.Clean(line), nil
}

// Choice3 prints a numbered menu of the three buttons on the tty and returns the choice.
func (t *ttyPrompter) Choice3(ctx context.Context, title, prompt string, buttons [3]string) (string, error) {
	if err := validateChoice3Buttons(buttons); err != nil {
		return "", err
	}
	t.notice()
	t.header(title, prompt)
	return t.ttyMenu(buttons[:])
}
