// Enrollment v2 primitives implement docs/hardening-20261117/e2e8-plan.md §2.2.
package core

import (
	"crypto/hkdf"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"unicode/utf8"
)

// TransportLAN and TransportRelay identify the enrollment transport.
const (
	TransportLAN   byte = 1
	TransportRelay byte = 2
)

// TransportByte maps a transport name to its protocol byte.
func TransportByte(name string) (byte, error) {
	switch name {
	case "lan":
		return TransportLAN, nil
	case "relay":
		return TransportRelay, nil
	default:
		return 0, errInput
	}
}

// EnrollSASv2 derives the enrollment and confirmation codes from the transcript.
func EnrollSASv2(transport byte, bundle, rN, nonceM, verifierSignPub []byte, vaultID, ceremonyID string) (sas6, confirm6 string, err error) {
	if (transport != TransportLAN && transport != TransportRelay) || len(bundle) != 64 || len(rN) != 32 || len(nonceM) != 16 || len(verifierSignPub) != 32 || !ValidVaultIDHex(vaultID) || !canonicalIDValid(ceremonyID, 128) {
		return "", "", fmt.Errorf("%w: SAS input", errInput)
	}
	vault, err := hex.DecodeString(vaultID)
	if err != nil {
		return "", "", fmt.Errorf("%w: SAS input", errInput)
	}
	ikm := make([]byte, 0, 179+len(ceremonyID))
	defer func() { clear(ikm) }()
	ikm = append(ikm, transport)
	ikm = append(ikm, bundle...)
	ikm = append(ikm, rN...)
	ikm = append(ikm, nonceM...)
	ikm = append(ikm, verifierSignPub...)
	ikm = append(ikm, vault...)
	ikm = binary.BigEndian.AppendUint16(ikm, uint16(len(ceremonyID)))
	ikm = append(ikm, ceremonyID...)
	full, err := hkdf.Key(sha256.New, ikm, []byte("lionkey-sas-v2"), "lionkey-sas-v2/full", 32)
	if err != nil {
		return "", "", err
	}
	defer clear(full)
	return fmt.Sprintf("%06d", binary.BigEndian.Uint64(full[:8])%1000000), fmt.Sprintf("%06d", binary.BigEndian.Uint64(full[16:24])%1000000), nil
}

func asciiDigits(s string, n int) bool {
	if len(s) != n {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// EnrollChallengePreimage binds an enrollment text to its six-digit code.
func EnrollChallengePreimage(text, code string) (string, error) {
	if len(text) == 0 || len(text) > 16384 || !asciiDigits(code, 6) {
		return "", errInput
	}
	hash := sha256.Sum256([]byte(text))
	return "lionkey-enroll-approval-v2\n" + hex.EncodeToString(hash[:]) + "\n" + code + "\n", nil
}

// NormalizeCode converts allowed digit and separator characters to ASCII digits.
func NormalizeCode(typed string, n int) (string, bool) {
	if n < 1 || n > 16 || len(typed) > 256 || !utf8.ValidString(typed) {
		return "", false
	}
	digits := make([]byte, 0, n)
	for _, ch := range typed {
		switch {
		case ch >= '0' && ch <= '9':
			digits = append(digits, byte(ch))
		case ch >= '\uff10' && ch <= '\uff19':
			digits = append(digits, byte(ch-'\uff10'+'0'))
		case ch == ' ' || ch == '\u00a0' || ch == '\u3000' || ch == '\ufeff' || ch == '-' || ch == '\u2013' || ch == '\u2014' || ch == '\u00b7':
		default:
			return "", false
		}
	}
	if len(digits) != n {
		return "", false
	}
	return string(digits), true
}

// CheckCode normalizes and compares a typed code against ASCII digits.
func CheckCode(typed, want string) bool {
	if len(want) < 1 || len(want) > 16 || !asciiDigits(want, len(want)) {
		return false
	}
	got, ok := NormalizeCode(typed, len(want))
	return ok && subtle.ConstantTimeCompare([]byte(got), []byte(want)) == 1
}
