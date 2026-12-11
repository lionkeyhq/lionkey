package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	core "lionkey.com.tw/core"
	"lionkey.com.tw/core/client"
)

// undoChange identifies a file before it is modified. Lines describe the intended edits.
type undoLine struct {
	Line  int    `json:"line"`
	Label string `json:"label"`
}
type undoChange struct {
	Path  string
	Lines []undoLine
}
type undoFile struct {
	Path     string      `json:"path"`
	SHA256   string      `json:"sha256"`
	AfterSum string      `json:"after_sum,omitempty"`
	Mode     os.FileMode `json:"mode"`
	Lines    []undoLine  `json:"lines,omitempty"`
	Content  []byte      `json:"content"`
}
type undoRecord struct {
	Timestamp time.Time  `json:"timestamp"`
	Files     []undoFile `json:"files"`
}
type undoEnvelope struct {
	WrappedKey string `json:"wrapped_key"`
	Ciphertext string `json:"ciphertext"`
}

var undoStateDir = stateDir
var undoDevice = func(dir string) (client.Device, error) { d, _, err := loadV3Machine(dir); return d, err }

const undoTimeFormat = "20060102T150405.000000000Z"

func undoPath(id string) (string, error) {
	if _, err := time.Parse(undoTimeFormat, id); err != nil {
		return "", errors.New("invalid undo timestamp")
	}
	dir, err := undoStateDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "scan-undo", id), nil
}
func writeUndoRecord(ctx context.Context, changes []undoChange) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if len(changes) == 0 {
		return "", errors.New("empty undo record")
	}
	rec := undoRecord{Timestamp: scanNow().UTC()}
	seen := map[string]bool{}
	defer func() {
		for i := range rec.Files {
			zeroBytes(rec.Files[i].Content)
		}
	}()
	for _, change := range changes {
		path, err := filepath.Abs(change.Path)
		if err != nil {
			return "", err
		}
		if seen[path] {
			return "", errors.New("duplicate undo path")
		}
		seen[path] = true
		info, err := os.Lstat(path)
		if err != nil {
			return "", err
		}
		if !info.Mode().IsRegular() {
			return "", fmt.Errorf("not a regular file: %s", path)
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return "", err
		}
		sum := sha256.Sum256(data)
		rec.Files = append(rec.Files, undoFile{Path: path, SHA256: hex.EncodeToString(sum[:]), Mode: info.Mode().Perm(), Lines: change.Lines, Content: data})
	}
	id := rec.Timestamp.Format(undoTimeFormat)
	if err := saveUndoRecord(id, &rec, false); err != nil {
		return "", err
	}
	return id, nil
}

// saveUndoRecord encrypts both initial records and subsequent checksum updates.
func saveUndoRecord(id string, rec *undoRecord, replace bool) error {
	path, err := undoPath(id)
	if err != nil {
		return err
	}
	dir, err := undoStateDir()
	if err != nil {
		return err
	}
	device, err := undoDevice(dir)
	if err != nil {
		return err
	}
	keys, err := device.Keys()
	if err != nil {
		return err
	}
	defer zeroDeviceKeys(&keys)
	plain, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	defer zeroBytes(plain)
	dek, err := core.NewDEK()
	if err != nil {
		return err
	}
	defer zeroBytes(dek)
	ciphertext, err := core.SealItem(dek, plain, id, "1")
	if err != nil {
		return err
	}
	wrapped, err := core.WrapToDevice(keys.EncryptionPublic, dek, "dek", device.DeviceID, id, "1")
	if err != nil {
		return err
	}
	blob, err := json.Marshal(undoEnvelope{WrappedKey: wrapped, Ciphertext: ciphertext})
	if err != nil {
		return err
	}
	if err = os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	if replace {
		return scanWriteFileAtomic(path, blob, 0600)
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	ok := false
	defer func() {
		_ = f.Close()
		if !ok {
			_ = os.Remove(path)
		}
	}()
	if _, err = f.Write(blob); err != nil {
		return err
	}
	if err = f.Sync(); err != nil {
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	if err = syncDirectory(filepath.Dir(path)); err != nil {
		return err
	}
	ok = true
	return nil
}

func loadUndoRecord(id string) (*undoRecord, error) {
	path, err := undoPath(id)
	if err != nil {
		return nil, err
	}
	blob, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var env undoEnvelope
	if err = json.Unmarshal(blob, &env); err != nil {
		return nil, err
	}
	dir, err := undoStateDir()
	if err != nil {
		return nil, err
	}
	device, err := undoDevice(dir)
	if err != nil {
		return nil, err
	}
	keys, err := device.Keys()
	if err != nil {
		return nil, err
	}
	defer zeroDeviceKeys(&keys)
	dek, err := core.UnwrapForDevice(keys.EncryptionPrivate, env.WrappedKey, "dek", device.DeviceID, id, "1")
	if err != nil {
		return nil, err
	}
	defer zeroBytes(dek)
	plain, err := core.OpenItem(dek, env.Ciphertext, id, "1")
	if err != nil {
		return nil, err
	}
	defer zeroBytes(plain)
	var rec undoRecord
	if err = json.Unmarshal(plain, &rec); err != nil {
		return nil, err
	}
	if rec.Timestamp.UTC().Format(undoTimeFormat) != id {
		return nil, errors.New("undo timestamp mismatch")
	}
	return &rec, nil
}

// undoRename permits deterministic simulation of a failed replacement in tests.
var undoRename = os.Rename

// applyUndo validates and stages the entire record before replacing any file.
// The optional force argument preserves compatibility with existing callers.
func applyUndo(rec *undoRecord, force ...bool) (retErr error) {
	if rec == nil || len(rec.Files) == 0 {
		return errors.New("empty undo record")
	}
	forced := len(force) > 0 && force[0]
	type staged struct {
		path, tmp string
		mode      os.FileMode
		sum       [sha256.Size]byte
	}
	var files []staged
	defer func() {
		var errs []error
		for _, f := range files {
			if f.tmp == "" {
				continue
			}
			if err := os.Remove(f.tmp); err != nil && !errors.Is(err, os.ErrNotExist) {
				errs = append(errs, fmt.Errorf("remove temporary file %s: %w", f.tmp, err))
			}
		}
		retErr = errors.Join(retErr, errors.Join(errs...))
	}()
	seen := map[string]bool{}
	var conflicts []string
	for _, entry := range rec.Files {
		if !filepath.IsAbs(entry.Path) || filepath.Clean(entry.Path) != entry.Path || seen[entry.Path] {
			return errors.New("invalid undo path")
		}
		seen[entry.Path] = true
		sum := sha256.Sum256(entry.Content)
		if hex.EncodeToString(sum[:]) != entry.SHA256 {
			return fmt.Errorf("undo checksum mismatch: %s", entry.Path)
		}
		info, err := os.Lstat(entry.Path)
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("not a regular file: %s", entry.Path)
		}
		if !forced && entry.AfterSum != "" {
			data, err := os.ReadFile(entry.Path)
			if err != nil {
				return err
			}
			current := sha256.Sum256(data)
			zeroBytes(data)
			if hex.EncodeToString(current[:]) != entry.AfterSum {
				conflicts = append(conflicts, entry.Path)
			}
		}
	}
	if len(conflicts) > 0 {
		return fmt.Errorf("這些檔案在 LionKey 修改後又被改過，為避免蓋掉你的修改，沒有還原: %s；可加 --force 強制還原，但會蓋掉之後的修改", strings.Join(conflicts, ", "))
	}
	for _, entry := range rec.Files {
		f, err := os.CreateTemp(filepath.Dir(entry.Path), ".lionkey-undo-*")
		if err != nil {
			return err
		}
		files = append(files, staged{path: entry.Path, tmp: f.Name(), mode: entry.Mode.Perm(), sum: sha256.Sum256(entry.Content)})
		_, err = f.Write(entry.Content)
		if err == nil {
			err = f.Sync()
		}
		closeErr := f.Close()
		if err == nil {
			err = closeErr
		}
		if err != nil {
			return err
		}
	}
	for _, f := range files {
		data, err := os.ReadFile(f.tmp)
		if err != nil {
			return err
		}
		got := sha256.Sum256(data)
		zeroBytes(data)
		if got != f.sum {
			return fmt.Errorf("staged checksum mismatch: %s", f.path)
		}
	}
	for i := range files {
		f := &files[i]
		// Set the final permissions only after all staging and verification succeeds.
		tmp, err := os.OpenFile(f.tmp, os.O_WRONLY, 0)
		if err == nil {
			err = tmp.Chmod(f.mode)
			if err == nil {
				err = tmp.Sync()
			}
			closeErr := tmp.Close()
			if err == nil {
				err = closeErr
			}
		}
		if err == nil {
			err = undoRename(f.tmp, f.path)
		}
		if err == nil {
			f.tmp = ""
			err = syncDirectory(filepath.Dir(f.path))
			if err != nil {
				i++
			}
		}
		if err != nil {
			var restored, remaining []string
			for j, item := range files {
				if j < i {
					restored = append(restored, item.path)
				} else {
					remaining = append(remaining, item.path)
				}
			}
			return fmt.Errorf("undo incomplete; restored: %v; not restored: %v: %w", restored, remaining, err)
		}
	}
	return nil
}

func deleteUndoRecord(id string) error {
	path, err := undoPath(id)
	if err != nil {
		return err
	}
	if err := os.Remove(path); err != nil {
		return err
	}
	return syncDirectory(filepath.Dir(path))
}

func runScanUndo(id string, list bool, out io.Writer, force ...bool) error {
	dir, err := undoStateDir()
	if err != nil {
		return err
	}
	entries, err := os.ReadDir(filepath.Join(dir, "scan-undo"))
	if errors.Is(err, os.ErrNotExist) {
		entries = nil
	} else if err != nil {
		return err
	}
	var ids []string
	for _, e := range entries {
		if !e.Type().IsRegular() {
			continue
		}
		if _, err := time.Parse(undoTimeFormat, e.Name()); err == nil {
			ids = append(ids, e.Name())
		}
	}
	sort.Strings(ids)
	if list {
		for _, name := range ids {
			rec, err := loadUndoRecord(name)
			if err != nil {
				return err
			}
			fmt.Fprintln(out, name)
			for _, f := range rec.Files {
				fmt.Fprintf(out, "  %s\n", f.Path)
				zeroBytes(f.Content)
			}
		}
		return nil
	}
	if id == "" {
		if len(ids) == 0 {
			return errors.New("no undo records")
		}
		id = ids[len(ids)-1]
	}
	rec, err := loadUndoRecord(id)
	if err != nil {
		return err
	}
	defer func() {
		for i := range rec.Files {
			zeroBytes(rec.Files[i].Content)
		}
	}()
	if err = applyUndo(rec, force...); err != nil {
		return err
	}
	return deleteUndoRecord(id)
}
