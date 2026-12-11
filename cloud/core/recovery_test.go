package core

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/sha256"
	"testing"
)

func TestRecoveryKeysDeterministic(t *testing.T) {
	code := must(NewRecoveryCode(bytes.NewReader(bytes.Repeat([]byte{7}, 64))))
	code2 := must(NewRecoveryCode(bytes.NewReader(bytes.Repeat([]byte{9}, 64))))
	salt := bytes.Repeat([]byte{3}, 16)

	a, err := DeriveRecoveryKeys(code, salt)
	if err != nil {
		t.Fatalf("derive a: %v", err)
	}
	b, err := DeriveRecoveryKeys(code, salt)
	if err != nil {
		t.Fatalf("derive b: %v", err)
	}
	if !bytes.Equal(a.EncPriv, b.EncPriv) || !bytes.Equal(a.EncPub, b.EncPub) ||
		!bytes.Equal(a.SignPriv, b.SignPriv) || !bytes.Equal(a.SignPub, b.SignPub) {
		t.Fatal("derivation is not deterministic")
	}
	if len(a.EncPriv) != 32 || len(a.EncPub) != 32 || len(a.SignPriv) != 64 || len(a.SignPub) != 32 {
		t.Fatalf("unexpected key lengths: %d %d %d %d", len(a.EncPriv), len(a.EncPub), len(a.SignPriv), len(a.SignPub))
	}
	if pub, ok := a.SignPriv.Public().(ed25519.PublicKey); !ok || !bytes.Equal(pub, a.SignPub) {
		t.Fatal("SignPub does not match SignPriv.Public()")
	}
	priv, err := ecdh.X25519().NewPrivateKey(a.EncPriv)
	if err != nil {
		t.Fatalf("bad EncPriv: %v", err)
	}
	if !bytes.Equal(priv.PublicKey().Bytes(), a.EncPub) {
		t.Fatal("EncPub does not match X25519 public of EncPriv")
	}
	sig := ed25519.Sign(a.SignPriv, []byte("m"))
	if !ed25519.Verify(a.SignPub, []byte("m"), sig) {
		t.Fatal("signature does not verify")
	}

	c, err := DeriveRecoveryKeys(code, bytes.Repeat([]byte{4}, 16))
	if err != nil {
		t.Fatalf("derive other salt: %v", err)
	}
	if bytes.Equal(a.EncPub, c.EncPub) || bytes.Equal(a.SignPub, c.SignPub) {
		t.Fatal("different salt produced the same keys")
	}
	d, err := DeriveRecoveryKeys(code2, salt)
	if err != nil {
		t.Fatalf("derive other code: %v", err)
	}
	if bytes.Equal(a.EncPub, d.EncPub) {
		t.Fatal("different code produced the same EncPub")
	}
	if _, err := DeriveRecoveryKeys(code, bytes.Repeat([]byte{3}, 15)); err == nil {
		t.Fatal("short salt accepted")
	}
	if _, err := DeriveRecoveryKeys("not-a-code", salt); err == nil {
		t.Fatal("invalid code accepted")
	}
}

func TestRecoveryKeysDomainSeparated(t *testing.T) {
	code := must(NewRecoveryCode(bytes.NewReader(bytes.Repeat([]byte{7}, 64))))
	salt := bytes.Repeat([]byte{3}, 16)

	keys, err := DeriveRecoveryKeys(code, salt)
	if err != nil {
		t.Fatalf("derive: %v", err)
	}
	k := must(DeriveRecoveryKey(code, salt))
	x := must(hkdf.Key(sha256.New, k, []byte("lionkey-vrk-v1"), "x25519", 32))
	s := must(hkdf.Key(sha256.New, k, []byte("lionkey-vrk-v1"), "ed25519", 32))
	if !bytes.Equal(keys.EncPriv, must(ecdh.X25519().NewPrivateKey(x)).Bytes()) {
		t.Fatal("EncPriv does not match independent HKDF derivation")
	}
	if !bytes.Equal(keys.SignPriv, ed25519.NewKeyFromSeed(s)) {
		t.Fatal("SignPriv does not match independent HKDF derivation")
	}
	if bytes.Equal(x, s) {
		t.Fatal("x25519 and ed25519 HKDF outputs collide")
	}
	if bytes.Equal(x, k) {
		t.Fatal("HKDF output equals its input key")
	}
	x2 := must(hkdf.Key(sha256.New, k, []byte("lionkey-vrk-v2"), "x25519", 32))
	if bytes.Equal(x, x2) {
		t.Fatal("HKDF salt does not affect the output")
	}
	if bytes.Equal(keys.EncPriv, keys.SignPriv.Seed()) {
		t.Fatal("EncPriv equals SignPriv.Seed()")
	}
}

func TestRecoveryWrapRoundTrip(t *testing.T) {
	if RecoveryDevice != "vault-recovery" {
		t.Fatalf("RecoveryDevice = %q", RecoveryDevice)
	}
	code := must(NewRecoveryCode(bytes.NewReader(bytes.Repeat([]byte{7}, 64))))
	salt := bytes.Repeat([]byte{3}, 16)
	keys, err := DeriveRecoveryKeys(code, salt)
	if err != nil {
		t.Fatalf("derive: %v", err)
	}
	dek := bytes.Repeat([]byte{5}, 32)
	blob, err := WrapToRecovery(keys.EncPub, dek, "item1", "3")
	if err != nil {
		t.Fatalf("wrap: %v", err)
	}
	got, err := UnwrapFromRecovery(keys.EncPriv, blob, "item1", "3")
	if err != nil {
		t.Fatalf("unwrap: %v", err)
	}
	if !bytes.Equal(got, dek) {
		t.Fatal("round trip did not return the dek")
	}
	if _, err := UnwrapFromRecovery(keys.EncPriv, blob, "item2", "3"); err == nil {
		t.Fatal("wrong item id accepted")
	}
	if _, err := UnwrapFromRecovery(keys.EncPriv, blob, "item1", "4"); err == nil {
		t.Fatal("wrong version accepted")
	}
	if _, err := UnwrapForDevice(keys.EncPriv, blob, "dek", "x", "item1", "3"); err == nil {
		t.Fatal("wrong device accepted")
	}
	other := must(GenerateDeviceKeys(bytes.NewReader(bytes.Repeat([]byte{8}, 64))))
	if _, err := UnwrapForDevice(other.EncryptionPrivate, blob, "dek", RecoveryDevice, "item1", "3"); err == nil {
		t.Fatal("foreign private key accepted")
	}
	if got, err := UnwrapForDevice(keys.EncPriv, blob, "dek", RecoveryDevice, "item1", "3"); err != nil || !bytes.Equal(got, dek) {
		t.Fatalf("RecoveryDevice unwrap failed: %v", err)
	}
	if _, err := WrapToRecovery(keys.EncPub, bytes.Repeat([]byte{5}, 31), "item1", "3"); err == nil {
		t.Fatal("31-byte dek accepted")
	}
}

func TestRecoveryKeysZero(t *testing.T) {
	code := must(NewRecoveryCode(bytes.NewReader(bytes.Repeat([]byte{7}, 64))))
	salt := bytes.Repeat([]byte{3}, 16)
	keys, err := DeriveRecoveryKeys(code, salt)
	if err != nil {
		t.Fatalf("derive: %v", err)
	}
	encPriv := keys.EncPriv
	signPriv := keys.SignPriv
	keys.Zero()
	for i, b := range encPriv {
		if b != 0 {
			t.Fatalf("encPriv[%d] = %d after Zero", i, b)
		}
	}
	for i, b := range signPriv {
		if b != 0 {
			t.Fatalf("signPriv[%d] = %d after Zero", i, b)
		}
	}
	if keys.EncPriv != nil || keys.EncPub != nil || keys.SignPriv != nil || keys.SignPub != nil {
		t.Fatal("fields not nil after Zero")
	}
	keys.Zero() // must not panic
	var nilKeys *RecoveryKeys
	nilKeys.Zero() // must not panic
}
