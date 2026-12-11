package main

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"strings"
	"time"
)

type trustedReleaseKey struct {
	KeyID     string
	PublicKey [ed25519.PublicKeySize]byte
	RetiredAt *time.Time
}

// 測試用公鑰；正式公鑰待 owner 用 YubiKey 產生後替換。
// RFC 8032 test vector 1; its private seed is public and must never be used in production.
var releaseKeys = []trustedReleaseKey{{KeyID: "lk-rel-test", PublicKey: [32]byte{0xd7, 0x5a, 0x98, 0x01, 0x82, 0xb1, 0x0a, 0xb7, 0xd5, 0x4b, 0xfe, 0xd3, 0xc9, 0x64, 0x07, 0x3a, 0x0e, 0xe1, 0x72, 0xf3, 0xda, 0xa6, 0x23, 0x25, 0xaf, 0x02, 0x1a, 0x68, 0xf7, 0x07, 0x51, 0x1a}}}

func releaseKeyFingerprint(key [32]byte) string {
	sum := sha256.Sum256(key[:])
	s := strings.ToUpper(hex.EncodeToString(sum[:]))
	parts := make([]string, 0, 16)
	for i := 0; i < len(s); i += 4 {
		parts = append(parts, s[i:i+4])
	}
	return "LK-REL-" + strings.Join(parts, "-")
}

// Release builds must not trust the publicly known RFC 8032 test key.
func checkReleaseKeys(v string, keys []trustedReleaseKey) error {
	if v == "" || v == "dev" || strings.Contains(v, "-dev") || strings.Contains(v, "-test") {
		return nil
	}
	testKey := [32]byte{0xd7, 0x5a, 0x98, 0x01, 0x82, 0xb1, 0x0a, 0xb7, 0xd5, 0x4b, 0xfe, 0xd3, 0xc9, 0x64, 0x07, 0x3a, 0x0e, 0xe1, 0x72, 0xf3, 0xda, 0xa6, 0x23, 0x25, 0xaf, 0x02, 0x1a, 0x68, 0xf7, 0x07, 0x51, 0x1a}
	for _, k := range keys {
		if k.PublicKey == testKey {
			return fmt.Errorf("正式版本仍內嵌公開測試公鑰，已拒絕更新；請安裝使用正式發布公鑰的版本")
		}
	}
	return nil
}

func printReleaseKeyInfo(out io.Writer) {
	for _, key := range releaseKeys {
		fmt.Fprintf(out, "發布公鑰 Key ID: %s\nSHA256: %s\n", key.KeyID, releaseKeyFingerprint(key.PublicKey))
	}
	fmt.Fprintln(out, "請到 https://lionkey.com.tw/security 核對")
}
