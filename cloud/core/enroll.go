package core

import (
	"crypto/hkdf"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"fmt"
)

const EnrollCommitTag = "lionkey-enroll-v1"

func PKBundle(encPub, signPub []byte) ([]byte, error) {
	if len(encPub) != 32 || len(signPub) != 32 {
		return nil, fmt.Errorf("%w: public key size", errInput)
	}
	bundle := make([]byte, 0, 64)
	bundle = append(bundle, encPub...)
	return append(bundle, signPub...), nil
}

func EnrollCommit(bundle, rN []byte) ([]byte, error) {
	if len(bundle) != 64 || len(rN) != 32 {
		return nil, fmt.Errorf("%w: commitment input size", errInput)
	}
	h := sha256.New()
	h.Write(bundle)
	h.Write(rN)
	h.Write([]byte(EnrollCommitTag))
	return h.Sum(nil), nil
}

func EnrollSAS(bundle, rN, nonceM, verifierSignPub []byte, vaultID string) (full []byte, sas, confirm []string, err error) {
	if len(bundle) != 64 || len(rN) != 32 || len(nonceM) != 16 || len(verifierSignPub) != 32 || !ValidVaultIDHex(vaultID) {
		return nil, nil, nil, fmt.Errorf("%w: SAS input", errInput)
	}
	vault, err := hex.DecodeString(vaultID)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("%w: vault id", errInput)
	}
	ikm := make([]byte, 0, 176)
	ikm = append(ikm, bundle...)
	ikm = append(ikm, rN...)
	ikm = append(ikm, nonceM...)
	ikm = append(ikm, verifierSignPub...)
	ikm = append(ikm, vault...)
	full, err = hkdf.Key(sha256.New, ikm, []byte("lionkey-sas-v1"), "lionkey-sas-v1/full", 32)
	if err != nil {
		return nil, nil, nil, err
	}
	sas, err = Words(full[:8], 4)
	if err != nil {
		return nil, nil, nil, err
	}
	confirm, err = Words(full[8:16], 3)
	return full, sas, confirm, err
}

func CheckEnrollWords(typed string, want []string) bool {
	if len(want) < 1 || len(want) > 6 {
		return false
	}
	for _, word := range want {
		if _, ok := wordIndex[word]; !ok {
			return false
		}
	}
	got, err := ParseWords(typed, len(want))
	return err == nil && subtle.ConstantTimeCompare([]byte(JoinWords(got)), []byte(JoinWords(want))) == 1
}

func ValidCommitHex(s string) bool { return ValidVaultIDHex(s) }
func ValidVaultIDHex(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := range len(s) {
		if !(s[i] >= '0' && s[i] <= '9' || s[i] >= 'a' && s[i] <= 'f') {
			return false
		}
	}
	return true
}
func ValidNonceM(s string) bool { b, err := DecodeBase64(s); return err == nil && len(b) == 16 }
func ValidRN(s string) bool     { b, err := DecodeBase64(s); return err == nil && len(b) == 32 }
