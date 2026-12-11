package core

import (
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/sha256"
)

// RecoveryDevice is the device name used in recovery wraps.
const RecoveryDevice = "vault-recovery"

// recoveryKDFSalt is the HKDF salt for the vault recovery keys (lionkey-vrk-v1).
const recoveryKDFSalt = "lionkey-vrk-v1"

// RecoveryKeys holds the keys derived from a recovery code.
type RecoveryKeys struct {
	EncPriv, EncPub []byte             // X25519 private (32) and public (32)
	SignPriv        ed25519.PrivateKey // 64 bytes
	SignPub         []byte             // 32
}

// zeroSlice overwrites every byte of b with zero in place.
func zeroSlice(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

// DeriveRecoveryKeys derives the recovery encryption and signing keys from a
// human recovery code and a salt. All intermediate secrets are zeroed before
// returning, including on error paths after they exist.
func DeriveRecoveryKeys(code string, salt []byte) (RecoveryKeys, error) {
	k, e := DeriveRecoveryKey(code, salt)
	if e != nil {
		return RecoveryKeys{}, e
	}
	defer zeroSlice(k)
	x, e := hkdf.Key(sha256.New, k, []byte(recoveryKDFSalt), "x25519", 32)
	if e != nil {
		return RecoveryKeys{}, e
	}
	defer zeroSlice(x)
	s, e := hkdf.Key(sha256.New, k, []byte(recoveryKDFSalt), "ed25519", 32)
	if e != nil {
		return RecoveryKeys{}, e
	}
	defer zeroSlice(s)
	priv, e := ecdh.X25519().NewPrivateKey(x)
	if e != nil {
		return RecoveryKeys{}, e
	}
	sk := ed25519.NewKeyFromSeed(s)
	var keys RecoveryKeys
	keys.EncPriv = append([]byte(nil), priv.Bytes()...)
	keys.EncPub = append([]byte(nil), priv.PublicKey().Bytes()...)
	keys.SignPriv = append(ed25519.PrivateKey(nil), sk...)
	keys.SignPub = append([]byte(nil), sk[32:]...)
	return keys, nil
}

// Zero overwrites EncPriv and SignPriv with zeros in place and sets all four
// fields to nil. It is safe on a nil receiver and on an empty struct.
func (k *RecoveryKeys) Zero() {
	if k == nil {
		return
	}
	zeroSlice(k.EncPriv)
	zeroSlice(k.SignPriv)
	k.EncPriv = nil
	k.EncPub = nil
	k.SignPriv = nil
	k.SignPub = nil
}

// WrapToRecovery wraps a 32-byte DEK to the recovery encryption public key.
func WrapToRecovery(encPub, dek []byte, itemID, version string) (string, error) {
	return WrapToDevice(encPub, dek, "dek", RecoveryDevice, itemID, version)
}

// UnwrapFromRecovery reverses WrapToRecovery using the recovery private key.
func UnwrapFromRecovery(encPriv []byte, blob, itemID, version string) ([]byte, error) {
	return UnwrapForDevice(encPriv, blob, "dek", RecoveryDevice, itemID, version)
}
