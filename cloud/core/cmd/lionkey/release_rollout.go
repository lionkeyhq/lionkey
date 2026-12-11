package main

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"time"

	"lionkey.com.tw/core/client"
)

const releaseCooldown = 72 * time.Hour

type rolloutDecision struct{ allowed, cooling, paused bool }

func rolloutBucket(deviceID, version string) int {
	sum := sha256.Sum256([]byte("lionkey-rollout-v1:" + deviceID + ":" + version))
	return int(binary.BigEndian.Uint32(sum[:4]) % 100)
}

// releaseEligibility is called only after manifest signature and schema validation.
func releaseEligibility(m *releaseManifest, now time.Time, deviceID string) (rolloutDecision, error) {
	issued, err := utcTime(m.IssuedAt)
	if err != nil || issued.After(now.Add(10*time.Minute)) {
		return rolloutDecision{}, errors.New("更新清單簽發時間異常，請檢查本機系統時間")
	}
	if m.Rollout.Mode == "paused" {
		return rolloutDecision{paused: true}, nil
	}
	elapsed := now.Sub(issued)
	advisory := m.SecurityAdvisory
	urgent := advisory != nil && advisory.Urgent && strings.TrimSpace(advisory.ID) != ""
	cooling := elapsed < releaseCooldown && !(urgent && advisory.BypassCooldown)
	if cooling {
		return rolloutDecision{cooling: true}, nil
	}
	percent := 0
	if urgent && advisory.BypassRollout {
		percent = 100
	} else {
		for _, stage := range m.Rollout.Stages {
			if elapsed/time.Hour >= time.Duration(stage.AfterHours) {
				percent = stage.Percent
			}
		}
	}
	return rolloutDecision{allowed: percent == 100 || (percent > 0 && deviceID != "" && rolloutBucket(deviceID, m.Version) < percent)}, nil
}

// updateDeviceID uses the existing device identity when available. A locked,
// persistent random fallback gives uninitialized installations a stable cohort.
func updateDeviceID(home string) (string, error) {
	if dir, err := stateDir(); err == nil {
		if device, e := client.NewKeyStore(dir).Load(); e == nil && device.DeviceID != "" {
			return device.DeviceID, nil
		}
	}
	dir := filepath.Join(home, "Library", "Application Support", "lionkey")
	if err := os.MkdirAll(dir, 0700); err != nil {
		return "", err
	}
	lock, err := os.OpenFile(filepath.Join(dir, "update-cohort.lock"), os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return "", err
	}
	defer lock.Close()
	if err = lockReleaseFile(lock); err != nil {
		return "", err
	}
	defer unlockReleaseFile(lock)
	name := filepath.Join(dir, "update-cohort-id")
	raw, err := os.ReadFile(name)
	if err == nil {
		id := strings.TrimSpace(string(raw))
		decoded, e := hex.DecodeString(id)
		if e != nil || len(decoded) != 16 {
			return "", errors.New("更新分批識別碼無效")
		}
		return id, nil
	}
	if !os.IsNotExist(err) {
		return "", err
	}
	var id [16]byte
	if _, err = rand.Read(id[:]); err != nil {
		return "", err
	}
	value := hex.EncodeToString(id[:])
	if err = os.WriteFile(name, []byte(value), 0600); err != nil {
		return "", err
	}
	return value, nil
}
