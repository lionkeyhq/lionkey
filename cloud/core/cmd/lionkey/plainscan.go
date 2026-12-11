package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	scanMaxDepth     = 4
	scanMaxFileBytes = 512 * 1024
	runAIScanBudget  = 300 * time.Millisecond
)

type scanAPIKey struct{}

var (
	scanHomeDir   = os.UserHomeDir
	scanLoadTaken = defaultScanLoadTaken
	scanReadItem  = defaultScanReadItem
	scanNow       = time.Now
	scanAddItem   = func(ctx context.Context, label string, value []byte, allowAI bool) error {
		return defaultScanAddItem(ctx, label, value, allowAI)
	}
)

type scanFinding struct {
	Path     string
	Line     int
	Name     string
	Kind     string
	Length   int
	Value    []byte
	IsDotenv bool
	Verified bool
	Reused   bool
	Keep     bool
	Label    string
	Sum      [sha256.Size]byte
}

func zeroFindings(findings []scanFinding) {
	for i := range findings {
		zeroBytes(findings[i].Value)
		findings[i].Value = nil
	}
}

func runScan(args []string, in io.Reader, out io.Writer) error {
	if out == nil {
		out = io.Discard
	}
	args = moveKnownFlagsFirst(args, map[string]bool{
		"--dir":           true,
		"--import":        false,
		"--remove":        false,
		"--keep":          false,
		"--dry-run":       false,
		"--api":           true,
		"--undo":          false,
		"--list":          false,
		"--force":         false,
		"--wait-approval": false,
		"--no-wait":       false,
	})
	fsFlags := newFlagSet("scan")
	var dirFlag, apiFlag string
	var doImport, doRemove, dryRun, keep, undo, list, force, waitApproval, noWait bool
	fsFlags.StringVar(&dirFlag, "dir", "", "directory to scan")
	fsFlags.BoolVar(&doImport, "import", false, "compatibility flag (import is the default)")
	fsFlags.BoolVar(&doRemove, "remove", false, "replace imported plaintext values in .env files")
	fsFlags.BoolVar(&keep, "keep", false, "import without changing files")
	fsFlags.BoolVar(&dryRun, "dry-run", false, "only list findings; do not import or change files")
	fsFlags.StringVar(&apiFlag, "api", "", "API base URL")
	fsFlags.BoolVar(&undo, "undo", false, "restore an earlier scan")
	fsFlags.BoolVar(&list, "list", false, "list undo records")
	fsFlags.BoolVar(&waitApproval, "wait-approval", false, "wait for phone approval without a terminal")
	fsFlags.BoolVar(&noWait, "no-wait", false, "do not wait for phone approval")
	fsFlags.BoolVar(&force, "force", false, "overwrite later changes when restoring")
	if err := fsFlags.Parse(args); err != nil {
		return usageError(err)
	}
	lockDir, err := undoStateDir()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(lockDir, 0700); err != nil {
		return err
	}
	unlock, locked, err := acquireNamedLock(lockDir, "scan.lock")
	if err != nil {
		return fmt.Errorf("無法取得 scan 鎖：%w", err)
	}
	if !locked {
		return errors.New("另一個 lionkey scan 正在執行")
	}
	defer unlock()
	if undo {
		if fsFlags.NArg() > 1 || (list && (fsFlags.NArg() != 0 || force)) || dirFlag != "" || apiFlag != "" || doImport || doRemove || dryRun || keep || waitApproval || noWait {
			return usageError(errors.New("invalid scan undo arguments"))
		}
		id := ""
		if fsFlags.NArg() == 1 {
			id = fsFlags.Arg(0)
		}
		return runScanUndo(id, list, out, force)
	}
	if list || force || fsFlags.NArg() > 0 {
		return usageError(errors.New("scan takes no positional arguments"))
	}
	_ = doImport // retained for compatibility
	_ = in

	var root string
	if dirFlag != "" {
		root, err = aiProjectRoot(dirFlag)
	} else {
		root, err = aiProjectRootFromCwd()
	}
	if err != nil {
		return err
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	if apiFlag != "" {
		ctx = context.WithValue(ctx, scanAPIKey{}, apiFlag)
	}

	seen := map[string]bool{}
	findings := scanProjectDirSeen(ctx, root, seen)
	if dirFlag == "" {
		homeFindings := scanHomeFiles(seen)
		findings = append(findings, homeFindings...)
	}
	defer zeroFindings(findings)

	report := newScanReport()
	if len(findings) == 0 || dryRun {
		report.print(out, findings, dryRun)
		return nil
	}

	taken, existsFn := scanLoadTaken(ctx, apiFlag)
	if taken == nil {
		taken = map[string]bool{}
	}

	idx, err := loadScanImported()
	if err != nil {
		return fmt.Errorf("無法讀取匯入索引：%w", err)
	}
	defer zeroBytes(idx.key)
	if existsFn == nil {
		return errors.New("無法確認保險箱清單")
	}
	// Record successful imports before requesting approval so reruns can reuse them.
	pendingEntries := map[string]string{}
	var pending []string
	pendingSet := map[string]bool{}
	previousPending := false
	for i := range findings {
		f := &findings[i]
		f.Keep = keep
		f.Sum = sha256.Sum256(f.Value)
		fingerprint := idx.fingerprint(f.Value)
		for j := 0; j < len(idx.entries); {
			e := idx.entries[j]
			if e.Fingerprint != fingerprint {
				j++
				continue
			}
			if pendingEntries[fingerprint] != e.Label && !existsFn(e.Label) {
				idx.entries = append(idx.entries[:j], idx.entries[j+1:]...)
				if err := idx.save(); err != nil {
					return err
				}
				continue
			}
			value, readErr := scanReadItem(ctx, e.Label)
			verifyScanFinding(f, f.Sum, value, readErr)
			zeroBytes(value)
			if readErr == nil && !f.Verified {
				idx.entries = append(idx.entries[:j], idx.entries[j+1:]...)
				if err := idx.save(); err != nil {
					return err
				}
				continue
			}
			f.Label = e.Label
			f.Reused = f.Verified
			if e.Status == "pending" && !f.Verified && pendingEntries[fingerprint] != e.Label && (keep || e.ApprovalID != "") {
				pendingSet[e.Label] = true
				previousPending = true
			}
			break
		}
		if f.Label == "" {
			if label := pendingEntries[fingerprint]; label != "" {
				f.Label = label
			} else {
				label, ok := pickScanLabel(f.Name, taken, existsFn)
				if !ok {
					return fmt.Errorf("無法為 %s 產生可用的標籤", f.Name)
				}
				f.Label = label
				if err := scanAddItem(ctx, label, f.Value, false); err != nil {
					return fmt.Errorf("匯入金鑰「%s」失敗", label)
				}
				taken[label] = true
				pendingEntries[fingerprint] = label
				idx.entries = append(idx.entries, scanImportedEntry{Fingerprint: fingerprint, Label: label, Status: "pending"})
				if err := idx.save(); err != nil {
					return fmt.Errorf("無法保存匯入索引：%w", err)
				}
			}
		}
		if !keep {
			needs, err := scanApprovalState(ctx, f.Label, apiFlag)
			if err != nil {
				return fmt.Errorf("無法確認金鑰「%s」的核准狀態：%w", f.Label, err)
			}
			if needs && !pendingSet[f.Label] {
				pending = append(pending, f.Label)
				pendingSet[f.Label] = true
			}
		}
	}
	recordApproval := func(label, id string) error {
		for i := range idx.entries {
			if idx.entries[i].Label == label {
				idx.entries[i].ApprovalID = id
				return idx.save()
			}
		}
		return nil
	}
	ready, err := scanWaitForApprovals(ctx, pending, apiFlag, out, !noWait && (waitApproval || aiIsTerminal()), recordApproval)
	if err != nil {
		return fmt.Errorf("核准失敗：%w", err)
	}
	if !ready || previousPending {
		for _, f := range findings {
			report.keep(f, "已收進保險箱，等手機核准；等你用手機核准後重跑 lionkey scan")
		}
		report.print(out, findings, false)
		return nil
	}
	for i := range findings {
		f := &findings[i]
		// Re-read after waiting: the vault item may have changed meanwhile.
		f.Verified = false
		if !f.Verified {
			value, readErr := scanReadItem(ctx, f.Label)
			verifyScanFinding(f, f.Sum, value, readErr)
			zeroBytes(value)
			// An indexed item may have become readable only after approval. If its
			// contents changed meanwhile, discard the stale index and import anew.
			if readErr == nil && !f.Verified {
				fp := idx.fingerprint(f.Value)
				stale := false
				for j := 0; j < len(idx.entries); j++ {
					if idx.entries[j].Fingerprint == fp && idx.entries[j].Label == f.Label {
						idx.entries = append(idx.entries[:j], idx.entries[j+1:]...)
						stale = true
						break
					}
				}
				if stale {
					if err := idx.save(); err != nil {
						return err
					}
					label, ok := pickScanLabel(f.Name, taken, existsFn)
					if !ok {
						return fmt.Errorf("無法為 %s 產生可用的標籤", f.Name)
					}
					if err := scanAddItem(ctx, label, f.Value, false); err != nil {
						return fmt.Errorf("匯入金鑰「%s」失敗", label)
					}
					f.Label = label
					taken[label] = true
					pendingEntries[fp] = label
					idx.entries = append(idx.entries, scanImportedEntry{Fingerprint: fp, Label: label, Status: "pending"})
					if err := idx.save(); err != nil {
						return fmt.Errorf("無法保存匯入索引：%w", err)
					}
					if !keep {
						needs, err := scanApprovalState(ctx, label, apiFlag)
						if err != nil {
							return err
						}
						if needs {
							ready, err := scanWaitForApprovals(ctx, []string{label}, apiFlag, out, !noWait && (waitApproval || aiIsTerminal()), recordApproval)
							if err != nil {
								return err
							}
							if !ready {
								for _, finding := range findings {
									report.keep(finding, "已收進保險箱，等手機核准")
								}
								report.print(out, findings, false)
								return nil
							}
						}
					}
					value, readErr = scanReadItem(ctx, label)
					verifyScanFinding(f, f.Sum, value, readErr)
					zeroBytes(value)
				}
			}
			if !f.Verified {
				isPending := false
				for _, entry := range idx.entries {
					if entry.Label == f.Label && entry.Status == "pending" {
						isPending = true
						break
					}
				}
				if readErr != nil && (keep || isPending) {
					report.keep(*f, "已收進保險箱，等手機核准")
				} else {
					report.keep(*f, "讀回驗證失敗")
				}
				continue
			}
		}
		fingerprint := idx.fingerprint(f.Value)
		for j := range idx.entries {
			if idx.entries[j].Fingerprint == fingerprint && idx.entries[j].Label == f.Label && idx.entries[j].Status != "verified" {
				idx.entries[j].Status = "verified"
				if err := idx.save(); err != nil {
					return fmt.Errorf("無法保存匯入索引：%w", err)
				}
				break
			}
		}
	}

	if err := ctx.Err(); err != nil {
		return err
	}
	if !keep {
		for _, f := range findings {
			if !f.Verified {
				for _, other := range findings {
					if other.Verified {
						report.keep(other, "其他金鑰讀回驗證失敗，沒有改檔")
					}
				}
				report.print(out, findings, false)
				return errors.New("金鑰讀回驗證失敗，沒有改檔")
			}
		}
	}
	if keep {
		for _, f := range findings {
			if f.Verified {
				report.keep(f, "你加了 --keep")
			}
		}
	} else if err := migrateScanProjects(ctx, findings, apiFlag, report, root); err != nil {
		report.print(out, findings, false)
		return err
	}
	report.print(out, findings, false)
	return nil
}

func defaultScanAddItem(ctx context.Context, label string, value []byte, allowAI bool) error {
	api, _ := ctx.Value(scanAPIKey{}).(string)
	dir, err := stateDir()
	if err != nil {
		return err
	}
	device, _, err := loadV3Machine(dir)
	if err != nil {
		return err
	}
	allow := allowAI
	opt := addV3Options{
		label:   label,
		title:   label,
		api:     api,
		allowAI: &allow,
		value:   value,
	}
	return addItemV3(ctx, dir, device, opt, nil, nil, io.Discard)
}

func verifyScanFinding(f *scanFinding, want [sha256.Size]byte, value []byte, err error) {
	f.Verified = err == nil && sha256.Sum256(value) == want
}

func defaultScanReadItem(ctx context.Context, label string) ([]byte, error) {
	api, _ := ctx.Value(scanAPIKey{}).(string)
	dir, err := stateDir()
	if err != nil {
		return nil, err
	}
	device, _, err := loadV3Machine(dir)
	if err != nil {
		return nil, err
	}
	snap, err := loadMachineSnapshotV3(ctx, dir, device, api)
	if err != nil {
		return nil, err
	}
	item, ok, err := findItemByLabelV3(snap.items, snap.labels, label)
	if err != nil || !ok {
		return nil, errors.New("匯入項目無法讀回")
	}
	return openItemV3(device, item)
}

func defaultScanLoadTaken(ctx context.Context, api string) (map[string]bool, func(string) bool) {
	taken := map[string]bool{}
	dir, err := stateDir()
	if err != nil {
		return nil, nil
	}
	device, _, err := loadV3Machine(dir)
	if err != nil {
		return nil, nil
	}
	snap, err := loadMachineSnapshotV3(ctx, dir, device, api)
	if err != nil {
		return nil, nil
	}
	switch m := any(snap.labels).(type) {
	case map[string]string:
		for k, v := range m {
			if validLabel(v) {
				taken[v] = true
			}
			if validLabel(k) {
				taken[k] = true
			}
		}
	case map[string]bool:
		for k, ok := range m {
			if ok {
				taken[k] = true
			}
		}
	case []string:
		for _, v := range m {
			taken[v] = true
		}
	}
	existsFn := func(label string) bool {
		_, exists, err := findItemByLabelV3(snap.items, snap.labels, label)
		if err != nil {
			return false
		}
		if exists {
			return true
		}
		for _, l := range snap.needsApproval {
			if l == label {
				return true
			}
		}
		return false
	}
	return taken, existsFn
}

func pickScanLabel(name string, taken map[string]bool, existsFn func(string) bool) (string, bool) {
	for {
		lbl, ok := SuggestLabel(name, taken)
		if !ok {
			return "", false
		}
		if existsFn == nil || !existsFn(lbl) {
			return lbl, true
		}
		taken[lbl] = true
	}
}

func warnProjectPlaintextKeys(w io.Writer) {
	if w == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), runAIScanBudget)
	defer cancel()
	ch := make(chan int, 1)
	go func() {
		root, err := aiProjectRootFromCwd()
		if err != nil {
			ch <- 0
			return
		}
		findings := scanProjectDir(ctx, root)
		n := len(findings)
		zeroFindings(findings)
		ch <- n
	}()
	select {
	case n := <-ch:
		if n > 0 {
			fmt.Fprintf(w, "lionkey：這個專案有 %d 個明文金鑰（例如 .env）。在終端機執行 lionkey scan --import 可以收進保險箱。\n", n)
		}
	case <-ctx.Done():
	}
}

func scanProjectDir(ctx context.Context, root string) []scanFinding {
	return scanProjectDirSeen(ctx, root, map[string]bool{})
}

func scanProjectDirSeen(ctx context.Context, root string, seen map[string]bool) []scanFinding {
	var findings []scanFinding
	_ = filepath.WalkDir(root, func(path string, d fs.DirEntry, walkErr error) error {
		if ctx != nil && ctx.Err() != nil {
			return ctx.Err()
		}
		if walkErr != nil {
			if d != nil && d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if path != root {
			rel, err := filepath.Rel(root, path)
			if err != nil {
				return nil
			}
			if d.IsDir() {
				if isSkippedScanDir(d.Name()) {
					return filepath.SkipDir
				}
				depth := strings.Count(rel, string(filepath.Separator)) + 1
				if depth > scanMaxDepth {
					return filepath.SkipDir
				}
				return nil
			}
		} else if d.IsDir() {
			return nil
		}

		if !isDotenvCandidate(d.Name()) {
			return nil
		}
		info, err := d.Info()
		if err != nil || !info.Mode().IsRegular() || info.Size() > scanMaxFileBytes {
			return nil
		}
		cleanPath := filepath.Clean(path)
		if seen[cleanPath] {
			return nil
		}
		seen[cleanPath] = true

		fileFindings := scanDotenvFile(cleanPath)
		findings = append(findings, fileFindings...)
		return nil
	})
	return findings
}

func isSkippedScanDir(name string) bool {
	switch name {
	case ".git", "node_modules", "vendor", "dist", "build", ".venv", "venv", "__pycache__":
		return true
	}
	return false
}

func isDotenvCandidate(name string) bool {
	if strings.Contains(name, ".lionkey-backup-") {
		return false
	}
	if name == ".env" {
		return true
	}
	if strings.HasPrefix(name, ".env.") {
		switch strings.ToLower(name) {
		case ".env.example", ".env.sample", ".env.template":
			return false
		}
		return true
	}
	return strings.HasSuffix(name, ".env") && len(name) > len(".env")
}

func readFileBounded(path string) ([]byte, bool) {
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() > scanMaxFileBytes {
		return nil, false
	}
	data, err := os.ReadFile(path)
	if err != nil || len(data) > scanMaxFileBytes {
		zeroBytes(data)
		return nil, false
	}
	return data, true
}

func scanDotenvFile(path string) []scanFinding {
	data, ok := readFileBounded(path)
	if !ok {
		return nil
	}
	defer zeroBytes(data)

	entries, _, err := ParseDotenv(data)
	if err != nil {
		return nil
	}
	var out []scanFinding
	for _, e := range entries {
		if isIgnoredValue(e.Value) {
			zeroBytes(e.Value)
			continue
		}
		shapeKind, hasShape := detectValueKind(e.Value)
		if !hasShape && !looksSecretName(e.Name) {
			zeroBytes(e.Value)
			continue
		}
		kind := shapeKind
		if !hasShape {
			kind = guessKindByName(e.Name)
		}
		out = append(out, scanFinding{
			Path:     path,
			Line:     e.Line,
			Name:     e.Name,
			Kind:     kind,
			Length:   utf8.RuneCount(e.Value),
			Value:    e.Value,
			IsDotenv: true,
		})
	}
	return out
}

func scanHomeFiles(seen map[string]bool) []scanFinding {
	home, err := scanHomeDir()
	if err != nil || home == "" {
		return nil
	}
	type homeSpec struct {
		rel     string
		extract func(path string, data []byte) []scanFinding
	}
	specs := []homeSpec{
		{rel: ".npmrc", extract: extractNpmrc},
		{rel: ".pypirc", extract: extractPypirc},
		{rel: ".netrc", extract: extractNetrc},
		{rel: filepath.Join(".config", "gh", "hosts.yml"), extract: extractGHHosts},
		{rel: filepath.Join(".aws", "credentials"), extract: extractAWSCredentials},
		{rel: filepath.Join(".docker", "config.json"), extract: extractDockerConfig},
	}
	var out []scanFinding
	for _, spec := range specs {
		p := filepath.Clean(filepath.Join(home, spec.rel))
		if seen[p] {
			continue
		}
		data, ok := readFileBounded(p)
		if !ok {
			continue
		}
		seen[p] = true
		found := spec.extract(p, data)
		zeroBytes(data)
		out = append(out, found...)
	}
	return out
}

func splitLines(data []byte) [][]byte {
	lines := bytes.Split(data, []byte("\n"))
	if len(lines) > 0 && len(lines[len(lines)-1]) == 0 {
		lines = lines[:len(lines)-1]
	}
	for i := range lines {
		lines[i] = bytes.TrimSuffix(lines[i], []byte("\r"))
	}
	return lines
}

func unquoteSimple(b []byte) []byte {
	if len(b) >= 2 && ((b[0] == '"' && b[len(b)-1] == '"') || (b[0] == '\'' && b[len(b)-1] == '\'')) {
		return b[1 : len(b)-1]
	}
	return b
}

func extractNpmrc(path string, data []byte) []scanFinding {
	var out []scanFinding
	for i, raw := range splitLines(data) {
		line := bytes.TrimSpace(raw)
		if len(line) == 0 || line[0] == '#' || line[0] == ';' {
			continue
		}
		eq := bytes.IndexByte(line, '=')
		if eq < 0 {
			continue
		}
		key := bytes.TrimSpace(line[:eq])
		if !bytes.Equal(key, []byte("_authToken")) && !bytes.HasSuffix(key, []byte(":_authToken")) {
			continue
		}
		rawVal := unquoteSimple(bytes.TrimSpace(line[eq+1:]))
		if isIgnoredValue(rawVal) {
			continue
		}
		val := append([]byte(nil), rawVal...)
		out = append(out, scanFinding{
			Path:   path,
			Line:   i + 1,
			Name:   "_authToken",
			Kind:   kindForFinding("_authToken", val, "npm 權杖"),
			Length: utf8.RuneCount(val),
			Value:  val,
		})
	}
	return out
}

func extractPypirc(path string, data []byte) []scanFinding {
	var out []scanFinding
	for i, raw := range splitLines(data) {
		line := bytes.TrimSpace(raw)
		if len(line) == 0 || line[0] == '#' || line[0] == ';' || line[0] == '[' {
			continue
		}
		sep := bytes.IndexByte(line, '=')
		if sep < 0 {
			sep = bytes.IndexByte(line, ':')
		}
		if sep < 0 {
			continue
		}
		key := bytes.TrimSpace(line[:sep])
		if !bytes.EqualFold(key, []byte("password")) {
			continue
		}
		rawVal := unquoteSimple(bytes.TrimSpace(line[sep+1:]))
		if isIgnoredValue(rawVal) {
			continue
		}
		val := append([]byte(nil), rawVal...)
		out = append(out, scanFinding{
			Path:   path,
			Line:   i + 1,
			Name:   "password",
			Kind:   kindForFinding("password", val, "PyPI 密碼"),
			Length: utf8.RuneCount(val),
			Value:  val,
		})
	}
	return out
}

func extractNetrc(path string, data []byte) []scanFinding {
	var out []scanFinding
	expectPassword := false
	for i, raw := range splitLines(data) {
		line := bytes.TrimSpace(raw)
		if len(line) == 0 || line[0] == '#' {
			continue
		}
		tokens := tokenizeNetrcLine(line)
		for _, tok := range tokens {
			if expectPassword {
				expectPassword = false
				if !isIgnoredValue(tok) {
					val := append([]byte(nil), tok...)
					out = append(out, scanFinding{
						Path:   path,
						Line:   i + 1,
						Name:   "password",
						Kind:   kindForFinding("password", val, "netrc 密碼"),
						Length: utf8.RuneCount(val),
						Value:  val,
					})
				}
				continue
			}
			if bytes.EqualFold(tok, []byte("password")) {
				expectPassword = true
			}
		}
	}
	return out
}

func tokenizeNetrcLine(line []byte) [][]byte {
	var tokens [][]byte
	i := 0
	for i < len(line) {
		for i < len(line) && (line[i] == ' ' || line[i] == '\t') {
			i++
		}
		if i >= len(line) {
			break
		}
		if line[i] == '"' {
			start := i + 1
			end := bytes.IndexByte(line[start:], '"')
			if end < 0 {
				tokens = append(tokens, line[start:])
				break
			}
			tokens = append(tokens, line[start:start+end])
			i = start + end + 1
			continue
		}
		start := i
		for i < len(line) && line[i] != ' ' && line[i] != '\t' {
			i++
		}
		tokens = append(tokens, line[start:i])
	}
	return tokens
}

func extractGHHosts(path string, data []byte) []scanFinding {
	var out []scanFinding
	for i, raw := range splitLines(data) {
		line := bytes.TrimSpace(raw)
		if len(line) == 0 || line[0] == '#' {
			continue
		}
		colon := bytes.IndexByte(line, ':')
		if colon < 0 {
			continue
		}
		key := bytes.TrimSpace(line[:colon])
		if !bytes.Equal(key, []byte("oauth_token")) {
			continue
		}
		rawVal := stripYAMLValue(line[colon+1:])
		if isIgnoredValue(rawVal) {
			continue
		}
		val := append([]byte(nil), rawVal...)
		out = append(out, scanFinding{
			Path:   path,
			Line:   i + 1,
			Name:   "oauth_token",
			Kind:   kindForFinding("oauth_token", val, "GitHub 權杖"),
			Length: utf8.RuneCount(val),
			Value:  val,
		})
	}
	return out
}

func stripYAMLValue(b []byte) []byte {
	b = bytes.TrimSpace(b)
	if len(b) == 0 {
		return nil
	}
	if b[0] == '\'' || b[0] == '"' {
		q := b[0]
		end := bytes.IndexByte(b[1:], q)
		if end >= 0 {
			return b[1 : 1+end]
		}
		return nil
	}
	for k := 1; k < len(b); k++ {
		if b[k] == '#' && (b[k-1] == ' ' || b[k-1] == '\t') {
			return bytes.TrimRight(b[:k], " \t")
		}
	}
	return b
}

func extractAWSCredentials(path string, data []byte) []scanFinding {
	var out []scanFinding
	for i, raw := range splitLines(data) {
		line := bytes.TrimSpace(raw)
		if len(line) == 0 || line[0] == '#' || line[0] == ';' || line[0] == '[' {
			continue
		}
		eq := bytes.IndexByte(line, '=')
		if eq < 0 {
			continue
		}
		key := bytes.TrimSpace(line[:eq])
		if !bytes.EqualFold(key, []byte("aws_secret_access_key")) {
			continue
		}
		rawVal := unquoteSimple(bytes.TrimSpace(line[eq+1:]))
		if isIgnoredValue(rawVal) {
			continue
		}
		val := append([]byte(nil), rawVal...)
		out = append(out, scanFinding{
			Path:   path,
			Line:   i + 1,
			Name:   "aws_secret_access_key",
			Kind:   kindForFinding("aws_secret_access_key", val, "AWS 密鑰"),
			Length: utf8.RuneCount(val),
			Value:  val,
		})
	}
	return out
}

func extractDockerConfig(path string, data []byte) []scanFinding {
	var out []scanFinding
	line := 1
	braceDepth := 0
	inAuths := false
	authsDepth := 0
	expectAuthsObj := false

	for i := 0; i < len(data); {
		c := data[i]
		if c == '\n' {
			line++
			i++
			continue
		}
		if c == ' ' || c == '\t' || c == '\r' {
			i++
			continue
		}
		if c == '{' {
			braceDepth++
			if expectAuthsObj {
				inAuths = true
				authsDepth = braceDepth
				expectAuthsObj = false
			}
			i++
			continue
		}
		if c == '}' {
			if inAuths && braceDepth == authsDepth {
				inAuths = false
			}
			if braceDepth > 0 {
				braceDepth--
			}
			expectAuthsObj = false
			i++
			continue
		}
		if c == '"' {
			keyLine := line
			s, next, nl, ok := readJSONStringBytes(data, i)
			if !ok {
				break
			}
			line += nl
			i = next

			j := i
			wsNL := 0
			for j < len(data) && (data[j] == ' ' || data[j] == '\t' || data[j] == '\r' || data[j] == '\n') {
				if data[j] == '\n' {
					wsNL++
				}
				j++
			}
			if j < len(data) && data[j] == ':' {
				isAuthsKey := !inAuths && bytes.Equal(s, []byte("auths"))
				isAuthKey := inAuths && bytes.Equal(s, []byte("auth"))
				zeroBytes(s)
				i = j + 1
				line += wsNL
				if isAuthsKey {
					expectAuthsObj = true
				} else if isAuthKey {
					for i < len(data) && (data[i] == ' ' || data[i] == '\t' || data[i] == '\r' || data[i] == '\n') {
						if data[i] == '\n' {
							line++
						}
						i++
					}
					if i < len(data) && data[i] == '"' {
						val, next2, nl2, ok2 := readJSONStringBytes(data, i)
						if !ok2 {
							break
						}
						line += nl2
						i = next2
						if isIgnoredValue(val) {
							zeroBytes(val)
						} else {
							out = append(out, scanFinding{
								Path:   path,
								Line:   keyLine,
								Name:   "auth",
								Kind:   kindForFinding("auth", val, "Docker 憑證"),
								Length: utf8.RuneCount(val),
								Value:  val,
							})
						}
					}
				}
				continue
			}
			zeroBytes(s)
			expectAuthsObj = false
			continue
		}
		expectAuthsObj = false
		i++
	}
	return out
}

func readJSONStringBytes(data []byte, start int) (val []byte, nextIdx int, newlines int, ok bool) {
	if start >= len(data) || data[start] != '"' {
		return nil, start, 0, false
	}
	buf := make([]byte, 0, 32)
	for i := start + 1; i < len(data); i++ {
		c := data[i]
		if c == '\n' {
			newlines++
		}
		if c == '"' {
			return buf, i + 1, newlines, true
		}
		if c != '\\' {
			buf = append(buf, c)
			continue
		}
		i++
		if i >= len(data) {
			zeroBytes(buf)
			return nil, i, newlines, false
		}
		switch data[i] {
		case '"', '\\', '/':
			buf = append(buf, data[i])
		case 'b':
			buf = append(buf, '\b')
		case 'f':
			buf = append(buf, '\f')
		case 'n':
			buf = append(buf, '\n')
		case 'r':
			buf = append(buf, '\r')
		case 't':
			buf = append(buf, '\t')
		default:
			buf = append(buf, data[i])
		}
	}
	zeroBytes(buf)
	return nil, len(data), newlines, false
}

func isIgnoredValue(v []byte) bool {
	trimmed := bytes.TrimSpace(v)
	if len(trimmed) < 8 {
		return true
	}
	if bytes.EqualFold(trimmed, []byte("changeme")) {
		return true
	}
	if hasPrefixFoldBytes(trimmed, "xxx") {
		return true
	}
	if trimmed[0] == '<' && trimmed[len(trimmed)-1] == '>' {
		return true
	}
	if bytes.HasPrefix(trimmed, []byte("${")) && trimmed[len(trimmed)-1] == '}' {
		return true
	}
	if bytes.HasPrefix(trimmed, []byte("lionkey:")) {
		return true
	}
	return false
}

func hasPrefixFoldBytes(b []byte, prefix string) bool {
	if len(b) < len(prefix) {
		return false
	}
	return bytes.EqualFold(b[:len(prefix)], []byte(prefix))
}

func looksSecretName(name string) bool {
	upper := strings.ToUpper(name)
	if upper == "DATABASE_URL" {
		return true
	}
	for _, kw := range []string{"KEY", "TOKEN", "SECRET", "PASSWORD", "PASSWD", "PRIVATE", "AUTH", "CREDENTIAL", "API_KEY"} {
		if strings.Contains(upper, kw) {
			return true
		}
	}
	return false
}

func detectValueKind(v []byte) (string, bool) {
	trimmed := bytes.TrimSpace(v)
	switch {
	case bytes.HasPrefix(trimmed, []byte("sk-")):
		return "API 金鑰", true
	case bytes.HasPrefix(trimmed, []byte("sk_live_")),
		bytes.HasPrefix(trimmed, []byte("sk_test_")),
		bytes.HasPrefix(trimmed, []byte("rk_live_")):
		return "Stripe 金鑰", true
	case bytes.HasPrefix(trimmed, []byte("ghp_")),
		bytes.HasPrefix(trimmed, []byte("gho_")),
		bytes.HasPrefix(trimmed, []byte("ghs_")),
		bytes.HasPrefix(trimmed, []byte("github_pat_")):
		return "GitHub 權杖", true
	case bytes.HasPrefix(trimmed, []byte("glpat-")):
		return "GitLab 權杖", true
	case bytes.HasPrefix(trimmed, []byte("xoxb-")),
		bytes.HasPrefix(trimmed, []byte("xoxp-")):
		return "Slack 權杖", true
	case bytes.HasPrefix(trimmed, []byte("sbp_")):
		return "Supabase 權杖", true
	case isAKIA(trimmed):
		return "AWS 存取金鑰", true
	case isJWTLike(trimmed):
		return "JWT 權杖", true
	}
	return "", false
}

func isAKIA(v []byte) bool {
	if len(v) != 20 || !bytes.HasPrefix(v, []byte("AKIA")) {
		return false
	}
	for _, c := range v[4:] {
		if !((c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')) {
			return false
		}
	}
	return true
}

func isJWTLike(v []byte) bool {
	d1 := bytes.IndexByte(v, '.')
	if d1 < 10 {
		return false
	}
	rest := v[d1+1:]
	d2 := bytes.IndexByte(rest, '.')
	if d2 < 10 {
		return false
	}
	seg1 := v[:d1]
	seg2 := rest[:d2]
	seg3 := rest[d2+1:]
	if len(seg3) < 10 || bytes.IndexByte(seg3, '.') >= 0 {
		return false
	}
	return isBase64URLBytes(seg1) && isBase64URLBytes(seg2) && isBase64URLBytes(seg3)
}

func isBase64URLBytes(b []byte) bool {
	if len(b) == 0 {
		return false
	}
	for _, c := range b {
		if !((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_') {
			return false
		}
	}
	return true
}

func guessKindByName(name string) string {
	upper := strings.ToUpper(name)
	switch {
	case strings.Contains(upper, "PASSWORD") || strings.Contains(upper, "PASSWD"):
		return "密碼"
	case strings.Contains(upper, "PRIVATE"):
		return "私鑰"
	case strings.Contains(upper, "TOKEN"):
		return "權杖"
	case strings.Contains(upper, "CREDENTIAL") || strings.Contains(upper, "AUTH"):
		return "憑證"
	default:
		return "金鑰"
	}
}

func kindForFinding(name string, value []byte, fallback string) string {
	if kind, ok := detectValueKind(value); ok {
		return kind
	}
	if fallback != "" {
		return fallback
	}
	return guessKindByName(name)
}

// removeDotenvPlaintext replaces the value on one line with lionkey:<label>. No backup file is written: a
// plaintext copy would be readable by the same AI tools (Codex review 11/24); the vault already holds the value.
// The line is rewritten only if it still holds the value that was imported (wantSum).
func removeDotenvPlaintext(path string, lineNum int, expectedName, label string, wantSum [sha256.Size]byte) error {
	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	perm := info.Mode().Perm()
	orig, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	defer zeroBytes(orig)

	entries, _, perr := ParseDotenv(orig)
	if perr != nil {
		return perr
	}
	same := false
	for _, e := range entries {
		if e.Line == lineNum && e.Name == expectedName && sha256.Sum256(e.Value) == wantSum {
			same = true
		}
		zeroBytes(e.Value)
	}
	if !same {
		return fmt.Errorf("%s 第 %d 行在掃描後被改過，沒有自動移除；請手動處理", path, lineNum)
	}

	updated, err := replaceDotenvLineValue(orig, lineNum, expectedName, "lionkey:"+label)
	if err != nil {
		return err
	}
	defer zeroBytes(updated)

	return scanWriteFileAtomic(path, updated, perm)
}

func replaceDotenvLineValue(data []byte, lineNum int, expectedName, placeholder string) ([]byte, error) {
	if lineNum < 1 {
		return nil, errors.New("invalid line number")
	}
	curLine := 1
	lineStart := 0
	for lineStart <= len(data) && curLine < lineNum {
		nl := bytes.IndexByte(data[lineStart:], '\n')
		if nl < 0 {
			return nil, fmt.Errorf("line %d not found", lineNum)
		}
		lineStart += nl + 1
		curLine++
	}
	if curLine != lineNum || lineStart > len(data) {
		return nil, fmt.Errorf("line %d not found", lineNum)
	}
	lineEnd := len(data)
	if nl := bytes.IndexByte(data[lineStart:], '\n'); nl >= 0 {
		lineEnd = lineStart + nl
	}
	if lineEnd > lineStart && data[lineEnd-1] == '\r' {
		lineEnd--
	}

	line := data[lineStart:lineEnd]
	i := 0
	for i < len(line) && (line[i] == ' ' || line[i] == '\t') {
		i++
	}
	if bytes.HasPrefix(line[i:], []byte("export")) && i+6 < len(line) && (line[i+6] == ' ' || line[i+6] == '\t') {
		i += 6
		for i < len(line) && (line[i] == ' ' || line[i] == '\t') {
			i++
		}
	}
	if i >= len(line) || !dotenvKeyStart(line[i]) {
		return nil, fmt.Errorf("line %d is not a valid assignment", lineNum)
	}
	keyStart := i
	i++
	for i < len(line) && dotenvKeyChar(line[i]) {
		i++
	}
	if string(line[keyStart:i]) != expectedName {
		return nil, fmt.Errorf("line %d does not match %s", lineNum, expectedName)
	}
	for i < len(line) && (line[i] == ' ' || line[i] == '\t') {
		i++
	}
	if i >= len(line) || line[i] != '=' {
		return nil, fmt.Errorf("line %d missing '='", lineNum)
	}
	i++
	for i < len(line) && (line[i] == ' ' || line[i] == '\t') {
		i++
	}

	valStart := i
	valEnd := valStart
	if valStart < len(line) {
		switch line[valStart] {
		case '\'':
			end := bytes.IndexByte(line[valStart+1:], '\'')
			if end < 0 {
				return nil, fmt.Errorf("line %d has unclosed single quote", lineNum)
			}
			valEnd = valStart + 1 + end + 1
		case '"':
			found := false
			for k := valStart + 1; k < len(line); k++ {
				if line[k] == '\\' {
					k++
					continue
				}
				if line[k] == '"' {
					valEnd = k + 1
					found = true
					break
				}
			}
			if !found {
				return nil, fmt.Errorf("line %d has unclosed double quote", lineNum)
			}
		default:
			end := len(line)
			if line[valStart] == '#' && valStart > 0 && (line[valStart-1] == ' ' || line[valStart-1] == '\t') {
				end = valStart
			} else {
				for k := valStart + 1; k < len(line); k++ {
					if line[k] == '#' && (line[k-1] == ' ' || line[k-1] == '\t') {
						end = k
						break
					}
				}
			}
			for end > valStart && (line[end-1] == ' ' || line[end-1] == '\t') {
				end--
			}
			valEnd = end
		}
	}

	absStart := lineStart + valStart
	absEnd := lineStart + valEnd
	out := make([]byte, 0, len(data)-(absEnd-absStart)+len(placeholder))
	out = append(out, data[:absStart]...)
	out = append(out, placeholder...)
	out = append(out, data[absEnd:]...)
	return out, nil
}

func scanWriteFileAtomic(path string, content []byte, perm fs.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".lionkey-scan-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(content); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}
