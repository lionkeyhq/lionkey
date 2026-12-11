package core

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"flag"
	"os"
	"reflect"
	"strings"
	"testing"
)

var update = flag.Bool("update", false, "rewrite testdata/vectors.json")

func must[T any](v T, e error) T {
	if e != nil {
		panic(e)
	}
	return v
}
func sequence(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(i)
	}
	return b
}
func vectors(t *testing.T) map[string]string {
	t.Helper()
	k := must(GenerateDeviceKeys(bytes.NewReader(sequence(64))))
	dek := sequence(32)
	nonce := sequence(12)
	blob := must(seal(bytes.NewReader(nonce), dek, []byte("hello"), "lk2/item|item-1|1"))
	sig := must(SignItem(k.SigningPrivate, "item-1", "1", blob, "label"))
	code := must(NewRecoveryCode(bytes.NewReader(sequence(16))))
	recovery := must(DeriveRecoveryKey(code, bytes.Repeat([]byte{1}, 16)))
	dw := must(seal(bytes.NewReader(nonce), dek, dek, "lk2/dek|item-1|1"))
	grant := must(SignGrant(k.SigningPrivate, "item-1", "1", "device-1", "wrapped"))
	deviceWrap := must(wrapDevice(bytes.NewReader(sequence(32)), k.EncryptionPublic, dek, "dek", "device-1", "item-1", "1"))
	return map[string]string{"encryption_private": EncodeBase64(k.EncryptionPrivate), "encryption_public": EncodeBase64(k.EncryptionPublic), "signing_seed": EncodeBase64(k.SigningPrivate[:32]), "signing_public": EncodeBase64(k.SigningPublic), "dek": EncodeBase64(dek), "nonce": EncodeBase64(nonce), "item_ciphertext": blob, "item_signature": EncodeBase64(sig), "recovery_code": code, "recovery_key": EncodeBase64(recovery), "dek_wrap": dw, "grant_signature": EncodeBase64(grant), "device_wrap": deviceWrap}
}
func TestWriteVectors(t *testing.T) {
	v := vectors(t)
	if *update {
		b := must(json.MarshalIndent(v, "", "  "))
		if e := os.WriteFile("testdata/vectors.json", append(b, '\n'), 0644); e != nil {
			t.Fatal(e)
		}
	}
	b := must(os.ReadFile("testdata/vectors.json"))
	var got map[string]string
	if e := json.Unmarshal(b, &got); e != nil {
		t.Fatal(e)
	}
	if !reflect.DeepEqual(v, got) {
		t.Fatalf("vectors differ: %#v", v)
	}
}
func TestEncryptionContexts(t *testing.T) {
	dek := must(NewDEK())
	ovk := must(NewOVK())
	k := must(GenerateDeviceKeys(bytes.NewReader(sequence(64))))
	blob := must(SealItem(dek, []byte("secret"), "item", "1"))
	if string(must(OpenItem(dek, blob, "item", "1"))) != "secret" {
		t.Fatal("plaintext")
	}
	for _, x := range [][2]string{{"other", "1"}, {"item", "2"}} {
		if _, e := OpenItem(dek, blob, x[0], x[1]); e == nil {
			t.Fatal("wrong context accepted")
		}
	}
	parts := strings.Split(blob, ".")
	for _, i := range []int{1, 2} {
		p := append([]string(nil), parts...)
		b := must(DecodeBase64(p[i]))
		b[0] ^= 1
		p[i] = EncodeBase64(b)
		if _, e := OpenItem(dek, strings.Join(p, "."), "item", "1"); e == nil {
			t.Fatal("tampering accepted")
		}
	}
	w := must(WrapDEKWithOVK(ovk, dek, "item", "1"))
	if !bytes.Equal(dek, must(UnwrapDEKWithOVK(ovk, w, "item", "1"))) {
		t.Fatal("dek")
	}
	if _, e := UnwrapDEKWithOVK(ovk, w, "other", "1"); e == nil {
		t.Fatal("wrong item")
	}
	d := must(WrapToDevice(k.EncryptionPublic, dek, "dek", "dev", "item", "1"))
	if !bytes.Equal(dek, must(UnwrapForDevice(k.EncryptionPrivate, d, "dek", "dev", "item", "1"))) {
		t.Fatal("device wrap")
	}
	for _, x := range [][4]string{{"dek", "other", "item", "1"}, {"dek", "dev", "other", "1"}, {"dek", "dev", "item", "2"}, {"ovk", "dev", "", ""}} {
		if _, e := UnwrapForDevice(k.EncryptionPrivate, d, x[0], x[1], x[2], x[3]); e == nil {
			t.Fatal("wrong device context accepted")
		}
	}
	o := must(WrapToDevice(k.EncryptionPublic, ovk, "ovk", "dev", "", ""))
	if !bytes.Equal(ovk, must(UnwrapForDevice(k.EncryptionPrivate, o, "ovk", "dev", "", ""))) {
		t.Fatal("ovk")
	}
}
func TestSignaturesAndRoster(t *testing.T) {
	a := must(GenerateDeviceKeys(bytes.NewReader(sequence(64))))
	b := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{42}, 32))
	r := must(NewGenesisRoster(a.SigningPrivate))
	next := must(NextRoster(r, [][]byte{a.SigningPublic, b[32:]}, a.SigningPrivate))
	if e := VerifyRosterChain(r, []Roster{next}); e != nil {
		t.Fatal(e)
	}
	if _, e := NextRoster(r, [][]byte{b[32:]}, b); e == nil {
		t.Fatal("non-member roster signer")
	}
	broken := next
	broken.PrevHash = strings.Repeat("0", 64)
	if VerifyRosterChain(r, []Roster{broken}) == nil {
		t.Fatal("broken chain")
	}
	sig := must(SignItem(a.SigningPrivate, "item", "1", "blob", "label"))
	if e := VerifyItemWithRoster(r, a.SigningPublic, "item", "1", "blob", "label", sig); e != nil {
		t.Fatal(e)
	}
	if VerifyItem(a.SigningPublic, "item", "1", "blob", "other", sig) == nil {
		t.Fatal("wrong label")
	}
	bad := must(SignItem(b, "item", "1", "blob", "label"))
	if VerifyItemWithRoster(r, b[32:], "item", "1", "blob", "label", bad) == nil {
		t.Fatal("outsider item")
	}
	grant := must(SignGrant(b, "item", "1", "device", "wrapped"))
	if VerifyGrantWithRoster(r, b[32:], "item", "1", "device", "wrapped", grant) == nil {
		t.Fatal("outsider grant")
	}
	if VerifyGrant(b[32:], "item", "1", "other", "wrapped", grant) == nil {
		t.Fatal("wrong device")
	}
	if VerifyGrantWithRoster(next, b[32:], "item", "1", "device", "wrapped", grant) != nil {
		t.Fatal("member grant")
	}
}
func TestRecoveryAndValidation(t *testing.T) {
	code := must(NewRecoveryCode(bytes.NewReader(sequence(16))))
	if !bytes.Equal(must(ParseRecoveryCode(strings.ToLower(strings.ReplaceAll(code, "-", " ")))), sequence(16)) {
		t.Fatal("recovery code")
	}
	key := must(DeriveRecoveryKey(code, bytes.Repeat([]byte{1}, 16)))
	ovk := must(NewOVK())
	w := must(WrapOVKWithRecovery(key, ovk))
	if !bytes.Equal(ovk, must(UnwrapOVKWithRecovery(key, w))) {
		t.Fatal("recovery")
	}
	if _, e := ParseRecoveryCode("invalid"); e == nil {
		t.Fatal("invalid code")
	}
	if _, e := SealItem(nil, nil, "", "1"); e == nil {
		t.Fatal("invalid input")
	}
	if _, e := GenerateDeviceKeys(nil); e == nil {
		t.Fatal("nil reader")
	}
}

// Review fixes 2026-11-14: the pinned trust anchor must itself be verified.
func TestPinnedRosterIsVerified(t *testing.T) {
	a := must(GenerateDeviceKeys(bytes.NewReader(sequence(64))))
	b := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{42}, 32))
	r := must(NewGenesisRoster(a.SigningPrivate))
	if e := VerifyPinnedRoster(r); e != nil {
		t.Fatal(e)
	}
	tampered := r
	tampered.Members = []string{EncodeBase64(b[32:])}
	if VerifyPinnedRoster(tampered) == nil || VerifyRosterChain(tampered, nil) == nil {
		t.Fatal("genesis with swapped members accepted")
	}
	// genesis signed by someone who is not in it (a server forging a trust anchor with its own key)
	forged := must(rosterCreate(1, "", [][]byte{a.SigningPublic}, b))
	if VerifyPinnedRoster(forged) == nil {
		t.Fatal("genesis signed by a non-member accepted")
	}
	badSig := r
	badSig.Sig = EncodeBase64(bytes.Repeat([]byte{7}, 64))
	if VerifyPinnedRoster(badSig) == nil {
		t.Fatal("bad signature accepted")
	}
	huge := r
	huge.Version = maxRosterVersion + 1
	if VerifyPinnedRoster(huge) == nil {
		t.Fatal("version above 2^53-1 accepted")
	}
}

func TestWrongKeysFail(t *testing.T) {
	a := must(GenerateDeviceKeys(bytes.NewReader(sequence(64))))
	other := must(GenerateDeviceKeys(bytes.NewReader(bytes.Repeat([]byte{9}, 64))))
	dek := must(NewDEK())
	w := must(WrapToDevice(a.EncryptionPublic, dek, "dek", "dev", "item", "1"))
	if got := must(UnwrapForDevice(a.EncryptionPrivate, w, "dek", "dev", "item", "1")); !bytes.Equal(got, dek) {
		t.Fatal("round trip")
	}
	if _, e := UnwrapForDevice(other.EncryptionPrivate, w, "dek", "dev", "item", "1"); e == nil {
		t.Fatal("another device's private key unwrapped the DEK")
	}
	key := must(DeriveRecoveryKey(must(NewRecoveryCode(bytes.NewReader(sequence(16)))), bytes.Repeat([]byte{1}, 16)))
	wrongKey := must(DeriveRecoveryKey(must(NewRecoveryCode(bytes.NewReader(bytes.Repeat([]byte{5}, 16)))), bytes.Repeat([]byte{1}, 16)))
	blob := must(WrapOVKWithRecovery(key, must(NewOVK())))
	if _, e := UnwrapOVKWithRecovery(wrongKey, blob); e == nil {
		t.Fatal("wrong recovery code opened the vault key")
	}
	if _, e := DeriveRecoveryKey("AAAA", bytes.Repeat([]byte{1}, 16)); e == nil {
		t.Fatal("short recovery code accepted")
	}
}
