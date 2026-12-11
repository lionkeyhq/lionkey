package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"lionkey.com.tw/core/internal/releasesign"
	"path"
	"strings"
	"time"
)

const manifestLimit = 64 << 10
const signatureLimit = 16 << 10
const manifestDomain = releasesign.ManifestDomain
const rotationDomain = releasesign.RotationDomain

type releaseStage struct {
	AfterHours int `json:"after_hours"`
	Percent    int `json:"percent"`
}
type releaseRollout struct {
	Mode   string         `json:"mode"`
	Stages []releaseStage `json:"stages"`
}
type releaseAdvisory struct {
	Urgent         bool   `json:"urgent"`
	ID             string `json:"id"`
	Summary        string `json:"summary"`
	BypassCooldown bool   `json:"bypass_cooldown"`
	BypassRollout  bool   `json:"bypass_rollout"`
}
type releaseArtifact struct {
	NPMPackage    string `json:"npm_package"`
	BinaryRelpath string `json:"binary_relpath"`
	SHA256        string `json:"sha256"`
	Size          int64  `json:"size"`
}
type releaseManifest struct {
	SchemaVersion    int                        `json:"schema_version"`
	Version          string                     `json:"version"`
	PublishedAt      string                     `json:"published_at"`
	IssuedAt         string                     `json:"issued_at"`
	ExpiresAt        string                     `json:"expires_at"`
	MinUpgradeFrom   string                     `json:"min_upgrade_from"`
	Rollout          releaseRollout             `json:"rollout"`
	SecurityAdvisory *releaseAdvisory           `json:"security_advisory"`
	Artifacts        map[string]releaseArtifact `json:"artifacts"`
}
type releaseSignature struct {
	KeyID string `json:"key_id"`
	Sig   string `json:"sig"`
}

// Rotation signatures cover rotationDomain followed by compact JSON in the field
// order below, excluding signatures, with HTML escaping disabled and no newline.
type rotationPayload = releasesign.RotationPayload
type releaseRotation struct {
	rotationPayload
	SigByOld string `json:"sig_by_old"`
	SigByNew string `json:"sig_by_new"`
}
type releaseSignatureFile struct {
	SchemaVersion  int                `json:"schema_version"`
	Algorithm      string             `json:"algorithm"`
	ManifestSHA256 string             `json:"manifest_sha256"`
	Signatures     []releaseSignature `json:"signatures"`
	Rotation       *releaseRotation   `json:"rotation"`
}

func strictJSON(raw []byte, limit int, dst interface{}) error {
	if len(raw) == 0 || len(raw) > limit {
		return errors.New("更新清單大小無效")
	}
	scan := json.NewDecoder(bytes.NewReader(raw))
	if err := scanJSONValue(scan); err != nil {
		return err
	}
	if _, err := scan.Token(); err != io.EOF {
		return errors.New("JSON 含多餘內容")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	var extra interface{}
	if err := dec.Decode(&extra); err != io.EOF {
		return errors.New("JSON 含多餘內容")
	}
	return nil
}

// scanJSONValue rejects duplicate keys at every depth, including escaped aliases.
func scanJSONValue(dec *json.Decoder) error {
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	delim, ok := tok.(json.Delim)
	if !ok {
		return nil
	}
	switch delim {
	case '{':
		seen := []string{}
		for dec.More() {
			k, e := dec.Token()
			if e != nil {
				return e
			}
			key, ok := k.(string)
			if !ok {
				return errors.New("JSON 物件鍵無效")
			}
			for _, previous := range seen {
				if strings.EqualFold(previous, key) {
					return fmt.Errorf("JSON 重複鍵：%s", key)
				}
			}
			seen = append(seen, key)
			if e = scanJSONValue(dec); e != nil {
				return e
			}
		}
		end, e := dec.Token()
		if e != nil {
			return e
		}
		if end != json.Delim('}') {
			return errors.New("JSON 物件無效")
		}
	case '[':
		for dec.More() {
			if e := scanJSONValue(dec); e != nil {
				return e
			}
		}
		end, e := dec.Token()
		if e != nil {
			return e
		}
		if end != json.Delim(']') {
			return errors.New("JSON 陣列無效")
		}
	default:
		return errors.New("JSON 格式無效")
	}
	return nil
}
func signatureOK(key []byte, sig string, msg []byte) bool {
	b, e := base64.StdEncoding.Strict().DecodeString(sig)
	return e == nil && len(b) == ed25519.SignatureSize && len(key) == ed25519.PublicKeySize && ed25519.Verify(ed25519.PublicKey(key), msg, b)
}
func utcTime(s string) (time.Time, error) {
	if !strings.HasSuffix(s, "Z") {
		return time.Time{}, errors.New("時間必須為 UTC")
	}
	return time.Parse(time.RFC3339, s)
}
func verifyRelease(raw, sigRaw []byte, keys []trustedReleaseKey, now time.Time) (*releaseManifest, error) {
	var s releaseSignatureFile
	if err := strictJSON(sigRaw, signatureLimit, &s); err != nil {
		return nil, fmt.Errorf("更新簽章格式無效：%w", err)
	}
	if s.SchemaVersion != 1 || s.Algorithm != "ed25519" || len(s.Signatures) == 0 {
		return nil, errors.New("更新清單的數位簽章驗證失敗")
	}
	sum := sha256.Sum256(raw)
	if s.ManifestSHA256 != hex.EncodeToString(sum[:]) {
		return nil, errors.New("更新清單的數位簽章驗證失敗")
	}
	if len(raw) == 0 || len(raw) > manifestLimit {
		return nil, errors.New("更新清單大小無效")
	}
	msg := releasesign.ManifestMessage(raw)
	trusted := map[string][]byte{}
	for _, k := range keys {
		if k.RetiredAt == nil || now.Before(*k.RetiredAt) {
			trusted[k.KeyID] = k.PublicKey[:]
		}
	}
	valid := false
	for _, v := range s.Signatures {
		if signatureOK(trusted[v.KeyID], v.Sig, msg) {
			valid = true
		}
	}
	if !valid && s.Rotation != nil {
		r := s.Rotation
		old := trusted[r.OldKeyID]
		pub, e := base64.StdEncoding.Strict().DecodeString(r.NewPublicKey)
		effective, e1 := utcTime(r.EffectiveAt)
		retire, e2 := utcTime(r.RetireOldAt)
		payload, e3 := rotationBytes(r.rotationPayload)
		if r.SchemaVersion == 1 && r.OldKeyID != "" && r.NewKeyID != "" && r.NewKeyID != r.OldKeyID && e == nil && len(pub) == ed25519.PublicKeySize && e1 == nil && e2 == nil && e3 == nil && retire.After(effective) && !now.Before(effective) {
			rotmsg := append([]byte(rotationDomain), payload...)
			if signatureOK(old, r.SigByOld, rotmsg) && signatureOK(pub, r.SigByNew, rotmsg) {
				for _, v := range s.Signatures {
					if v.KeyID == r.NewKeyID && signatureOK(pub, v.Sig, msg) {
						valid = true
					}
				}
			}
		}
	}
	if !valid {
		return nil, errors.New("更新清單的數位簽章驗證失敗或金鑰不受信任")
	}
	var m releaseManifest
	if err := strictJSON(raw, manifestLimit, &m); err != nil {
		return nil, fmt.Errorf("更新清單格式無效：%w", err)
	}
	if err := validateRelease(&m, now); err != nil {
		return nil, err
	}
	return &m, nil
}
func rotationBytes(payload rotationPayload) ([]byte, error) {
	return releasesign.RotationBytes(payload)
}
func validateRelease(m *releaseManifest, now time.Time) error {
	if m.SchemaVersion != 1 || !validSemver(m.Version) || !validSemver(m.MinUpgradeFrom) {
		return errors.New("更新清單版本格式無效，請手動更新")
	}
	published, e := utcTime(m.PublishedAt)
	if e != nil || published.After(now.Add(10*time.Minute)) {
		return errors.New("更新清單的發佈時間異常，請檢查本機系統時間後再試")
	}
	issued, e1 := utcTime(m.IssuedAt)
	expires, e2 := utcTime(m.ExpiresAt)
	if e1 != nil || e2 != nil || issued.After(now.Add(10*time.Minute)) || !expires.After(issued) || !now.Before(expires) {
		return errors.New("更新清單簽發時間無效或已過期")
	}
	if (m.Rollout.Mode != "staged" && m.Rollout.Mode != "paused") || m.Rollout.Stages == nil || len(m.Artifacts) == 0 {
		return errors.New("更新清單格式無效")
	}
	if m.SecurityAdvisory != nil && m.SecurityAdvisory.Urgent && strings.TrimSpace(m.SecurityAdvisory.ID) == "" {
		return errors.New("緊急安全更新缺少安全公告編號")
	}
	lastH, lastP := -1, -1
	for _, s := range m.Rollout.Stages {
		if s.AfterHours <= lastH || s.Percent < lastP || s.Percent < 0 || s.Percent > 100 || (s.AfterHours < 72 && (m.SecurityAdvisory == nil || !m.SecurityAdvisory.Urgent)) {
			return errors.New("更新清單發布階段無效")
		}
		lastH, lastP = s.AfterHours, s.Percent
	}
	for _, a := range m.Artifacts {
		b, e := hex.DecodeString(a.SHA256)
		if e != nil || len(b) != 32 || strings.ToLower(a.SHA256) != a.SHA256 || a.Size <= 0 || a.NPMPackage == "" || a.BinaryRelpath == "" || strings.Contains(a.BinaryRelpath, "\\") || path.IsAbs(a.BinaryRelpath) || path.Clean(a.BinaryRelpath) != a.BinaryRelpath || a.BinaryRelpath == ".." || strings.HasPrefix(a.BinaryRelpath, "../") {
			return errors.New("更新清單檔案資訊無效")
		}
	}
	return nil
}
func validSemver(v string) bool {
	if !validVersion(v) {
		return false
	}
	_, pre, ok := strings.Cut(v, "-")
	if ok {
		for _, p := range strings.Split(pre, ".") {
			if p == "" {
				return false
			}
			numeric := true
			for _, c := range p {
				if c < '0' || c > '9' {
					numeric = false
				}
			}
			if numeric && len(p) > 1 && p[0] == '0' {
				return false
			}
		}
	}
	return true
}
func compareSemver(a, b string) int {
	ac, ap, ah := strings.Cut(a, "-")
	bc, bp, bh := strings.Cut(b, "-")
	aa, bb := strings.Split(ac, "."), strings.Split(bc, ".")
	for i := 0; i < 3; i++ {
		x, y := aa[i], bb[i]
		if len(x) < len(y) || (len(x) == len(y) && x < y) {
			return -1
		}
		if len(x) > len(y) || (len(x) == len(y) && x > y) {
			return 1
		}
	}
	if !ah && !bh {
		return 0
	}
	if !ah {
		return 1
	}
	if !bh {
		return -1
	}
	as, bs := strings.Split(ap, "."), strings.Split(bp, ".")
	for i := 0; i < len(as) && i < len(bs); i++ {
		x, y := as[i], bs[i]
		xn, yn := true, true
		for _, c := range x {
			if c < '0' || c > '9' {
				xn = false
			}
		}
		for _, c := range y {
			if c < '0' || c > '9' {
				yn = false
			}
		}
		if x == y {
			continue
		}
		if xn && yn {
			if len(x) < len(y) || (len(x) == len(y) && x < y) {
				return -1
			}
			return 1
		}
		if xn {
			return -1
		}
		if yn {
			return 1
		}
		if x < y {
			return -1
		}
		return 1
	}
	if len(as) < len(bs) {
		return -1
	}
	if len(as) > len(bs) {
		return 1
	}
	return 0
}
func checkReleaseVersion(m *releaseManifest, current string) (int, error) {
	if !validSemver(current) {
		return 0, errors.New("目前版本格式無效，請手動重新安裝")
	}
	cmp := compareSemver(m.Version, current)
	if cmp < 0 {
		return cmp, fmt.Errorf("偵測到版本降級（目前 %s，清單為 %s），已拒絕安裝", current, m.Version)
	}
	if compareSemver(current, m.MinUpgradeFrom) < 0 {
		return cmp, fmt.Errorf("目前版本（%s）過舊，無法直接自動升級至 %s，請依官網說明重新安裝", current, m.Version)
	}
	return cmp, nil
}
