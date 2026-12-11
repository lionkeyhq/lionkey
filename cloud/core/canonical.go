package core

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"
)

// V1 grant and revoke-machine texts carry no requester. Keep parsing them for
// pending approvals, stored grant proofs, and historical trust logs; remove only
// after those records have expired or been safely migrated and all readers upgraded.
const ApprovalHeader = "lionkey-approval-v1"
const ApprovalHeaderV2 = "lionkey-approval-v2"

var ErrCanonical = errors.New("invalid canonical text")
var CanonicalFields = map[string][]string{
	"lionkey-genesis-v1":                 {"rp", "origin", "machine", "name-sha256", "enc-pub", "sign-pub", "passkey-id", "passkey-cose-sha256", "registration-challenge", "created"},
	"lionkey-recovery-v1":                {"vault", "salt", "recovery-pub", "recovery-sign-pub", "issued"},
	"lionkey-recover-machine-v1":         {"vault", "machine", "name-sha256", "enc-pub", "sign-pub", "revoke", "issued", "effective"},
	"lionkey-cancel-recover-v1":          {"vault", "rp", "recover-seq", "machine", "issued", "nonce"},
	"lionkey-freeze-recover-v1":          {"vault", "rp", "recover-seq", "machine", "issued", "nonce"},
	"lionkey-relabel-v1":                 {"vault", "item", "from", "to", "machine", "issued"},
	"lionkey-use-v1":                     {"vault", "rp", "machine", "mode", "cap", "tmpl", "host", "items", "params", "summary", "trust", "issued", "expires", "nonce"},
	ApprovalHeader + "/enroll2":          {"kind", "vault", "rp", "ceremony", "transport", "machine", "name-sha256", "enc-pub", "sign-pub", "machine-words", "commit", "nonce-m", "verifier", "issued", "expires"},
	ApprovalHeader + "/card-unlock":      {"kind", "vault", "rp", "card", "card-created", "issued", "nonce"},
	ApprovalHeader + "/card-revoke":      {"kind", "vault", "rp", "card", "card-created", "issued", "nonce"},
	ApprovalHeader + "/enroll":           {"kind", "vault", "rp", "ceremony", "machine", "name-sha256", "enc-pub", "sign-pub", "machine-words", "commit", "nonce-m", "verifier", "sas", "issued", "expires"},
	ApprovalHeaderV2 + "/grant":          {"kind", "vault", "rp", "requested_by", "target", "target-fp", "target-words", "items", "lasts", "issued", "nonce"},
	ApprovalHeaderV2 + "/revoke-machine": {"kind", "vault", "rp", "requested_by", "target", "target-fp", "target-words", "issued", "nonce"},
	ApprovalHeader + "/grant":            {"kind", "vault", "rp", "target", "target-fp", "target-words", "items", "lasts", "issued", "nonce"},
	ApprovalHeader + "/revoke-machine":   {"kind", "vault", "rp", "target", "target-fp", "target-words", "issued", "nonce"},
	ApprovalHeader + "/revoke-grant":     {"kind", "vault", "rp", "target", "target-fp", "items", "issued", "nonce"},
}
var canonicalID = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)
var canonicalHex = regexp.MustCompile(`^[0-9a-f]+$`)
var canonicalRP = regexp.MustCompile(`^[a-z0-9.-]{1,253}$`)
var canonicalLabel = regexp.MustCompile(`^[a-z0-9][a-z0-9._:-]{0,127}$`)
var canonicalDecimal = regexp.MustCompile(`^(0|[1-9][0-9]*)$`)
var canonicalCap = regexp.MustCompile(`^[a-z0-9]+(\.[a-z0-9_]+){1,3}$`)

func canonicalErr() error { return fmt.Errorf("%w: malformed input", ErrCanonical) }
func canonicalIDValid(s string, max int) bool {
	return len(s) > 0 && len(s) <= max && canonicalID.MatchString(s)
}
func canonicalB64(s string, n int) bool {
	b, err := base64.RawURLEncoding.Strict().DecodeString(s)
	return err == nil && len(b) == n && base64.RawURLEncoding.EncodeToString(b) == s
}
func decodeCanonicalB64(s string, max int) ([]byte, bool) {
	b, err := base64.RawURLEncoding.Strict().DecodeString(s)
	if err != nil || len(b) > max || base64.RawURLEncoding.EncodeToString(b) != s {
		return nil, false
	}
	return b, true
}
func ParseItems(v string) ([][2]string, error) {
	entries := strings.Split(v, ",")
	if len(entries) < 1 || len(entries) > 50 {
		return nil, canonicalErr()
	}
	result := make([][2]string, 0, len(entries))
	prev := ""
	for _, entry := range entries {
		parts := strings.Split(entry, "=")
		if len(parts) != 2 || !canonicalIDValid(parts[0], 64) || !canonicalLabel.MatchString(parts[1]) || (prev != "" && parts[0] <= prev) {
			return nil, canonicalErr()
		}
		result = append(result, [2]string{parts[0], parts[1]})
		prev = parts[0]
	}
	return result, nil
}
func ValidCanonicalValue(key, value string) bool {
	if value == "" || strings.TrimSpace(value) != value || strings.Contains(value, ": ") {
		return false
	}
	for i := 0; i < len(value); i++ {
		if value[i] < 0x20 || value[i] > 0x7e {
			return false
		}
	}
	switch key {
	case "kind":
		return value == "enroll2" || value == "card-unlock" || value == "card-revoke" || value == "enroll" || value == "grant" || value == "revoke-machine" || value == "revoke-grant"
	case "vault", "name-sha256", "commit", "passkey-cose-sha256", "tmpl":
		return len(value) == 64 && canonicalHex.MatchString(value)
	case "target-fp":
		return len(value) == 16 && canonicalHex.MatchString(value)
	case "rp", "host":
		return canonicalRP.MatchString(value)
	case "origin":
		return strings.HasPrefix(value, "https://") && canonicalRP.MatchString(strings.TrimPrefix(value, "https://"))
	case "requested_by":
		return canonicalIDValid(value, 128) || (strings.HasPrefix(value, "web:") && canonicalIDValid(strings.TrimPrefix(value, "web:"), 8))
	case "machine", "target", "verifier", "ceremony":
		return canonicalIDValid(value, 128)
	case "mode":
		return value == "cap" || value == "proxy" || value == "run" || value == "run-optin" || value == "tier" || value == "session" || value == "mount"
	case "cap":
		return len(value) <= 64 && canonicalCap.MatchString(value)
	case "transport":
		return value == "lan" || value == "relay"
	case "item":
		return canonicalIDValid(value, 64)
	case "from", "to":
		return canonicalLabel.MatchString(value)
	case "passkey-id":
		return canonicalIDValid(value, 1366)
	case "enc-pub", "sign-pub", "recovery-pub", "recovery-sign-pub", "prev-recovery-sign-pub", "registration-challenge":
		return canonicalB64(value, 32)
	case "nonce", "nonce-m", "salt", "card":
		return canonicalB64(value, 16)
	case "params":
		b, ok := decodeCanonicalB64(value, 4096)
		return ok && json.Valid(b)
	case "summary":
		b, ok := decodeCanonicalB64(value, 600)
		return ok && utf8.Valid(b)
	case "trust":
		return value == "0" || value == "900"
	case "sas", "machine-words", "target-words":
		words := strings.Split(value, "-")
		if len(words) != 4 {
			return false
		}
		for _, w := range words {
			if _, ok := wordIndex[w]; !ok {
				return false
			}
		}
		return true
	case "items":
		_, err := ParseItems(value)
		return err == nil
	case "lasts":
		return value == "until-revoked"
	case "revoke":
		if value == "-" {
			return true
		}
		prev := ""
		for _, id := range strings.Split(value, ",") {
			if !canonicalIDValid(id, 128) || (prev != "" && id <= prev) {
				return false
			}
			prev = id
		}
		return true
	case "card-created", "issued", "expires", "created", "effective", "recover-seq":
		return canonicalDecimal.MatchString(value) && (len(value) < 16 || (len(value) == 16 && value <= "9007199254740991"))
	}
	return false
}
func ValidateUseText(values map[string]string) error {
	issuedStr, ok1 := values["issued"]
	expiresStr, ok2 := values["expires"]
	if !ok1 || !ok2 || !ValidCanonicalValue("issued", issuedStr) || !ValidCanonicalValue("expires", expiresStr) {
		return canonicalErr()
	}
	issued, err1 := strconv.ParseInt(issuedStr, 10, 64)
	expires, err2 := strconv.ParseInt(expiresStr, 10, 64)
	if err1 != nil || err2 != nil || expires <= issued || expires-issued > 600000 {
		return canonicalErr()
	}
	return nil
}
func canonicalFields(header string, values map[string]string) ([]string, bool) {
	key := header
	switch header {
	case ApprovalHeader, ApprovalHeaderV2, "lionkey-use-v1", "lionkey-relabel-v1", "lionkey-genesis-v1", "lionkey-recovery-v1", "lionkey-recover-machine-v1", "lionkey-cancel-recover-v1", "lionkey-freeze-recover-v1":
	default:
		return nil, false
	}
	if header == ApprovalHeader || header == ApprovalHeaderV2 {
		key += "/" + values["kind"]
	}
	fields, ok := CanonicalFields[key]
	if header == "lionkey-recovery-v1" && (values["prev-recovery-sign-pub"] != "" || values["effective"] != "") {
		fields = append(append([]string(nil), fields...), "prev-recovery-sign-pub", "effective")
	}
	return fields, ok
}
func BuildCanonical(header string, values map[string]string) (string, error) {
	fields, ok := canonicalFields(header, values)
	if !ok || len(values) != len(fields) {
		return "", canonicalErr()
	}
	if header == "lionkey-genesis-v1" && values["origin"] != "https://"+values["rp"] {
		return "", canonicalErr()
	}
	var b strings.Builder
	b.WriteString(header)
	b.WriteByte('\n')
	for _, key := range fields {
		value, exists := values[key]
		if !exists || !ValidCanonicalValue(key, value) {
			return "", canonicalErr()
		}
		b.WriteString(key)
		b.WriteString(": ")
		b.WriteString(value)
		b.WriteByte('\n')
	}
	if header == "lionkey-use-v1" {
		if err := ValidateUseText(values); err != nil {
			return "", err
		}
	}
	if b.Len() > 16384 {
		return "", canonicalErr()
	}
	return b.String(), nil
}
func ParseCanonical(text string) (string, map[string]string, error) {
	if len(text) == 0 || len(text) > 16384 || text[len(text)-1] != '\n' {
		return "", nil, canonicalErr()
	}
	for i := 0; i < len(text); i++ {
		if text[i] != '\n' && (text[i] < 0x20 || text[i] > 0x7e) {
			return "", nil, canonicalErr()
		}
	}
	lines := strings.Split(text[:len(text)-1], "\n")
	header := lines[0]
	values := make(map[string]string)
	for _, line := range lines[1:] {
		parts := strings.SplitN(line, ": ", 2)
		if len(parts) != 2 {
			return "", nil, canonicalErr()
		}
		if _, exists := values[parts[0]]; exists {
			return "", nil, canonicalErr()
		}
		values[parts[0]] = parts[1]
	}
	built, err := BuildCanonical(header, values)
	if err != nil || built != text {
		return "", nil, canonicalErr()
	}
	return header, values, nil
}
