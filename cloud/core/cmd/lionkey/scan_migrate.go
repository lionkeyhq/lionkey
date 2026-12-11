package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
)

// scanGitTracked reports whether git tracks path. A tracked .env may be deployed with the code,
// so replacing its values could break a production host; tests replace this.
var scanGitTracked = func(path string) bool {
	cmd := exec.Command("git", "-C", filepath.Dir(path), "ls-files", "--error-unmatch", "--", filepath.Base(path))
	cmd.Stdout, cmd.Stderr = io.Discard, io.Discard
	return cmd.Run() == nil
}

var errScanComplexCommand = errors.New("complex dev command")
var scanAfterUndoRecord = func() {}

func scanSimpleCommand(command string) bool {
	fields := strings.Fields(command)
	if len(fields) == 0 || fields[0] == "cd" || strings.Contains(fields[0], "=") {
		return false
	}
	// Shell expansion, quoting and metacharacters require a shell parser; fail closed.
	for _, r := range command {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune(" _-./:=,@%+", r)) {
			return false
		}
	}
	return true
}

func scanPackageRoot(path, root string) string {
	dir, err := filepath.Abs(filepath.Dir(path))
	if err != nil {
		return ""
	}
	root, err = filepath.Abs(root)
	if err != nil {
		return ""
	}
	rel, err := filepath.Rel(root, dir)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return ""
	}
	for {
		if info, err := os.Lstat(filepath.Join(dir, "package.json")); err == nil && info.Mode().IsRegular() {
			return dir
		}
		if _, err := os.Lstat(filepath.Join(dir, ".git")); err == nil {
			return ""
		}
		if dir == root {
			return ""
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return ""
		}
		dir = parent
	}
}

func scanPackageSnapshot(path string) ([]byte, os.FileInfo, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, nil, err
	}
	defer f.Close()
	before, err := f.Stat()
	if err != nil || !before.Mode().IsRegular() {
		return nil, nil, errors.New("invalid package.json")
	}
	data, err := io.ReadAll(f)
	if err != nil {
		return nil, nil, err
	}
	after, err := f.Stat()
	if err != nil || !os.SameFile(before, after) || !before.ModTime().Equal(after.ModTime()) {
		return nil, nil, errors.New("package.json changed")
	}
	return data, after, nil
}

// migrateScanProjects keeps each project's edits and undo record together.
func migrateScanProjects(ctx context.Context, findings []scanFinding, api string, report *scanReport, scanRoots ...string) error {
	groups := map[string][]scanFinding{}
	providers := proxyEnvProviders()
	scanRoot := ""
	if len(scanRoots) > 0 {
		scanRoot = scanRoots[0]
	}
	for _, f := range findings {
		if !f.Verified {
			continue
		}
		if !f.IsDotenv {
			report.keep(f, "不是 .env 檔")
			continue
		}
		switch filepath.Base(f.Path) {
		case ".env", ".env.local", ".env.development", ".env.development.local":
		default:
			report.keep(f, "這是正式／測試環境用的設定檔，沒有改")
			continue
		}
		if providers[f.Name] == "" {
			report.keep(f, "代理尚未支援此服務")
			continue
		}
		root := scanRoot
		if root == "" {
			root = filepath.Dir(f.Path)
		}
		dir := scanPackageRoot(f.Path, root)
		if dir == "" {
			report.keep(f, "認不出啟動方式")
			continue
		}
		if scanGitTracked(f.Path) {
			report.keep(f, ".env 被 git 追蹤")
			continue
		}
		groups[dir] = append(groups[dir], f)
	}
	roots := make([]string, 0, len(groups))
	for root := range groups {
		roots = append(roots, root)
	}
	sort.Strings(roots)
	for _, root := range roots {
		fs := groups[root]
		var bindings []proxyBinding
		// One proxy binding per provider. The same key in several files (.env and .env.local) shares
		// one label and is fine; two different keys for one provider cannot both be proxied.
		seen := map[string]string{}
		conflict := false
		for _, f := range fs {
			provider := providers[f.Name]
			if label, ok := seen[provider]; ok {
				if label != f.Label {
					conflict = true
					break
				}
				continue
			}
			seen[provider] = f.Label
			bindings = append(bindings, proxyBinding{Provider: provider, Label: f.Label})
		}
		if conflict {
			for _, f := range fs {
				report.keep(f, "同服務多把金鑰")
			}
			continue
		}
		sort.Slice(bindings, func(i, j int) bool { return bindings[i].Provider < bindings[j].Provider })
		pkg := filepath.Join(root, "package.json")
		original, originalInfo, err := scanPackageSnapshot(pkg)
		if err != nil {
			for _, f := range fs {
				report.keep(f, "package.json 在處理時被其他程式修改，沒有改")
			}
			continue
		}
		updated, count, existing, err := rewriteScanScripts(original, bindings)
		if err != nil {
			for _, f := range fs {
				reason := "認不出啟動方式"
				if errors.Is(err, errScanComplexCommand) {
					reason = "dev 指令較複雜（含 shell 語法），沒有自動接上 LionKey"
				}
				report.keep(f, reason)
			}
			continue
		}
		if count == 0 && !existing {
			for _, f := range fs {
				report.keep(f, "認不出啟動方式")
			}
			continue
		}
		if _, err := exec.LookPath("lionkey"); err != nil {
			for _, f := range fs {
				report.keep(f, "找不到 lionkey 指令（請先安裝到 PATH）")
			}
			continue
		}
		changes := []undoChange{{Path: pkg}}
		indices := map[string]int{}
		for _, f := range fs {
			idx, ok := indices[f.Path]
			if !ok {
				idx = len(changes)
				indices[f.Path] = idx
				changes = append(changes, undoChange{Path: f.Path})
			}
			changes[idx].Lines = append(changes[idx].Lines, undoLine{Line: f.Line, Label: f.Label})
		}
		id, err := writeUndoRecord(ctx, changes)
		if err != nil {
			return fmt.Errorf("無法建立復原紀錄：%w", err)
		}
		rec, err := loadUndoRecord(id)
		if err != nil {
			return fmt.Errorf("無法讀取復原紀錄：%w", err)
		}
		scanAfterUndoRecord()
		current, currentInfo, snapshotErr := scanPackageSnapshot(pkg)
		pathInfo, pathErr := os.Lstat(pkg)
		if snapshotErr != nil || pathErr != nil || !pathInfo.Mode().IsRegular() || !os.SameFile(originalInfo, currentInfo) || !os.SameFile(currentInfo, pathInfo) || !originalInfo.ModTime().Equal(currentInfo.ModTime()) || sha256.Sum256(original) != sha256.Sum256(current) {
			for i := range rec.Files {
				zeroBytes(rec.Files[i].Content)
			}
			if recordPath, err := undoPath(id); err == nil {
				_ = os.Remove(recordPath)
			}
			for _, f := range fs {
				report.keep(f, "package.json 在處理時被其他程式修改，沒有改")
			}
			continue
		}
		info, err := os.Lstat(pkg)
		if err == nil && !info.Mode().IsRegular() {
			err = errors.New("package.json 不是一般檔案")
		}
		if err == nil {
			err = scanWriteFileAtomic(pkg, updated, info.Mode().Perm())
		}
		if err == nil {
			for _, f := range fs {
				if err = removeDotenvPlaintext(f.Path, f.Line, f.Name, f.Label, f.Sum); err != nil {
					break
				}
			}
		}
		reason := "改檔失敗"
		if err == nil {
			err = checkScanMigration(root, api, bindings, fs, updated)
			if err != nil {
				reason = "自我檢查失敗：" + err.Error()
			}
		}
		if err != nil {
			restoreErr := applyUndo(rec, false)
			for i := range rec.Files {
				zeroBytes(rec.Files[i].Content)
			}
			if restoreErr != nil {
				return fmt.Errorf("%s：自動還原失敗：%w", root, restoreErr)
			}
			if err := deleteUndoRecord(id); err != nil {
				return fmt.Errorf("%s：已還原但無法刪除復原紀錄：%w", root, err)
			}
			// Error details from dependencies may contain secrets; report a safe reason.
			for _, f := range fs {
				report.keep(f, reason+"，已自動還原")
			}
			continue
		}
		for i := range rec.Files {
			data, readErr := os.ReadFile(rec.Files[i].Path)
			if readErr != nil {
				err = readErr
				break
			}
			sum := sha256.Sum256(data)
			zeroBytes(data)
			rec.Files[i].AfterSum = hex.EncodeToString(sum[:])
		}
		if err == nil {
			err = saveUndoRecord(id, rec, true)
		}
		if err != nil {
			for i := range rec.Files {
				rec.Files[i].AfterSum = ""
			}
			restoreErr := applyUndo(rec, false)
			for i := range rec.Files {
				zeroBytes(rec.Files[i].Content)
			}
			if restoreErr != nil {
				return fmt.Errorf("%s：自動還原失敗：%w", root, restoreErr)
			}
			if deleteErr := deleteUndoRecord(id); deleteErr != nil {
				return fmt.Errorf("%s：已還原但無法刪除復原紀錄：%w", root, deleteErr)
			}
			for _, f := range fs {
				report.keep(f, "自我檢查失敗：無法保存復原紀錄，已自動還原")
			}
			continue
		}
		for i := range rec.Files {
			zeroBytes(rec.Files[i].Content)
		}
		report.projects = append(report.projects, scanReportProject{root: root, id: id, findings: fs})
	}
	return nil
}

// checkScanMigration verifies what the proxy will actually read and the exact script on disk.
func checkScanMigration(root, api string, bindings []proxyBinding, findings []scanFinding, expected []byte) error {
	if err := checkProxyProject(root, api, bindings, nil); err != nil {
		return errors.New("代理設定或金鑰無法檢查")
	}
	labels := make([]string, 0, len(bindings))
	for _, b := range bindings {
		labels = append(labels, b.Label)
	}
	values, err := proxyLoadValues(api, labels)
	defer func() {
		for _, v := range values {
			zeroBytes(v)
		}
	}()
	if err != nil {
		return errors.New("無法讀取代理金鑰")
	}
	// Several findings may share one label (the same key in .env and .env.local); hash each value
	// once and let the deferred loop above zero it.
	sums := map[string][sha256.Size]byte{}
	for label, v := range values {
		if len(v) > 0 {
			sums[label] = sha256.Sum256(v)
		}
	}
	for _, f := range findings {
		sum, ok := sums[f.Label]
		if !ok || subtle.ConstantTimeCompare(sum[:], f.Sum[:]) != 1 {
			return errors.New("代理金鑰與匯入的金鑰不一致")
		}
	}
	data, _, err := scanPackageSnapshot(filepath.Join(root, "package.json"))
	if err != nil {
		return errors.New("無法讀取 package.json")
	}
	want, got := sha256.Sum256(expected), sha256.Sum256(data)
	if subtle.ConstantTimeCompare(want[:], got[:]) != 1 {
		return errors.New("package.json 已變更")
	}
	var actual, written struct {
		Scripts struct {
			Dev string `json:"dev"`
		} `json:"scripts"`
	}
	if json.Unmarshal(data, &actual) != nil || json.Unmarshal(expected, &written) != nil || actual.Scripts.Dev != written.Scripts.Dev {
		return errors.New("dev 指令不一致")
	}
	fields := strings.Fields(actual.Scripts.Dev)
	if len(fields) < 4 || fields[0] != "lionkey" || fields[1] != "run" || fields[2] != "--proxy" {
		return errors.New("dev 指令無效")
	}
	_, gotBindings, _, err := parseRunProxyArgs(fields[2:])
	if err != nil || len(gotBindings) != len(bindings) {
		return errors.New("dev 代理綁定不一致")
	}
	for _, b := range bindings {
		found := false
		for _, got := range gotBindings {
			if b == got {
				found = true
				break
			}
		}
		if !found {
			return errors.New("dev 代理綁定不一致")
		}
	}
	return nil
}

// rewriteScanScripts replaces only JSON string values; all surrounding bytes stay intact.
func rewriteScanScripts(data []byte, bindings []proxyBinding) ([]byte, int, bool, error) {
	if !json.Valid(data) {
		return nil, 0, false, errors.New("invalid package.json")
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	tok, err := dec.Token()
	if err != nil || tok != json.Delim('{') {
		return nil, 0, false, errors.New("invalid package.json")
	}
	type edit struct {
		start, end int
		value      []byte
	}
	var edits []edit
	existing := false
	for dec.More() {
		key, err := dec.Token()
		if err != nil {
			return nil, 0, false, err
		}
		if key != "scripts" {
			var raw json.RawMessage
			if err = dec.Decode(&raw); err != nil {
				return nil, 0, false, err
			}
			continue
		}
		tok, err = dec.Token()
		if err != nil || tok != json.Delim('{') {
			return nil, 0, false, errors.New("invalid scripts")
		}
		for dec.More() {
			nameToken, err := dec.Token()
			if err != nil {
				return nil, 0, false, err
			}
			name, ok := nameToken.(string)
			if !ok {
				return nil, 0, false, errors.New("invalid script name")
			}
			start := int(dec.InputOffset())
			for start < len(data) && (data[start] == ':' || data[start] == ' ' || data[start] == '\n' || data[start] == '\r' || data[start] == '\t') {
				start++
			}
			var raw json.RawMessage
			if err = dec.Decode(&raw); err != nil {
				return nil, 0, false, err
			}
			end := int(dec.InputOffset())
			var command string
			if json.Unmarshal(raw, &command) != nil {
				continue
			}
			if name == "dev" && strings.HasPrefix(strings.TrimSpace(command), "lionkey run") {
				fields := strings.Fields(command)
				separator := -1
				for i, field := range fields {
					if field == "--" {
						separator = i
						break
					}
				}
				if separator < 0 {
					return nil, 0, false, errors.New("existing proxy command has no separator")
				}
				_, oldBindings, _, parseErr := parseRunProxyArgs(append(fields[2:separator], "--", "check"))
				if parseErr != nil || len(oldBindings) != len(bindings) {
					return nil, 0, false, errors.New("existing proxy bindings differ")
				}
				for _, b := range bindings {
					found := false
					for _, old := range oldBindings {
						if old == b {
							found = true
							break
						}
					}
					if !found {
						return nil, 0, false, errors.New("existing proxy bindings differ")
					}
				}
				if !scanSimpleCommand(strings.Join(fields[separator+1:], " ")) {
					return nil, 0, false, errScanComplexCommand
				}
				existing = true
				continue
			}
			// Only the local development script. build/start/test/lint also run in CI and on
			// production hosts where lionkey is not installed, so wrapping them would break deploys.
			if name != "dev" {
				continue
			}
			if !scanSimpleCommand(command) {
				return nil, 0, false, errScanComplexCommand
			}
			prefix := "lionkey run --proxy"
			for _, b := range bindings {
				prefix += " --key " + b.Provider + "=" + b.Label
			}
			value, err := json.Marshal(prefix + " -- " + command)
			if err != nil {
				return nil, 0, false, err
			}
			edits = append(edits, edit{start, end, value})
		}
		if _, err = dec.Token(); err != nil {
			return nil, 0, false, err
		}
	}
	result := append([]byte(nil), data...)
	for i := len(edits) - 1; i >= 0; i-- {
		e := edits[i]
		result = append(append(append([]byte(nil), result[:e.start]...), e.value...), result[e.end:]...)
	}
	return result, len(edits), existing, nil
}
