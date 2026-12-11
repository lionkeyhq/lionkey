package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
)

type releaseSeen struct {
	Version      string `json:"version"`
	IssuedAt     string `json:"issued_at"`
	ManifestHash string `json:"manifest_hash,omitempty"`
}

// Persist before reporting latest or prompting, and serialize concurrent updaters.
func recordReleaseSeen(home string, m *releaseManifest) error {
	dir := filepath.Join(home, "Library", "Application Support", "lionkey")
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	lock, err := os.OpenFile(filepath.Join(dir, "update-state.lock"), os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return err
	}
	defer lock.Close()
	if err = lockReleaseFile(lock); err != nil {
		return err
	}
	defer unlockReleaseFile(lock)
	manifestBytes, err := json.Marshal(m)
	if err != nil {
		return err
	}
	digest := sha256.Sum256(manifestBytes)
	manifestHash := hex.EncodeToString(digest[:])
	statePath := filepath.Join(dir, "update-state.json")
	raw, err := os.ReadFile(statePath)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	if err == nil {
		var prev releaseSeen
		if strictJSON(raw, 4096, &prev) != nil || !validSemver(prev.Version) {
			return fmt.Errorf("更新防重放紀錄無效（%s），已停止更新；刪除此檔可重設（只影響防重放紀錄）", statePath)
		}
		prevTime, e := utcTime(prev.IssuedAt)
		if e != nil {
			return fmt.Errorf("更新防重放紀錄無效（%s），已停止更新；刪除此檔可重設（只影響防重放紀錄）", statePath)
		}
		issued, e := utcTime(m.IssuedAt)
		if e != nil {
			return e
		}
		cmp := compareSemver(m.Version, prev.Version)
		if cmp < 0 || (cmp == 0 && issued.Before(prevTime)) {
			return fmt.Errorf("偵測到舊的更新清單，已拒絕重放；本機紀錄：%s", statePath)
		}
		if cmp == 0 && issued.Equal(prevTime) && prev.ManifestHash != "" {
			if prev.ManifestHash != manifestHash {
				return fmt.Errorf("偵測到同一簽發時間的不同更新清單，已拒絕重放")
			}
			return nil
		}
	}
	raw, err = json.Marshal(releaseSeen{Version: m.Version, IssuedAt: m.IssuedAt, ManifestHash: manifestHash})
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".update-state-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err = tmp.Write(raw); err == nil {
		err = tmp.Sync()
	}
	if e := tmp.Close(); err == nil {
		err = e
	}
	if err != nil {
		return err
	}
	if err = os.Rename(tmp.Name(), statePath); err != nil {
		return err
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	if err = d.Sync(); err != nil {
		return fmt.Errorf("無法保存更新防重放紀錄：%w", err)
	}
	return nil
}
