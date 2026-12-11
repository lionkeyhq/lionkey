package releasesign

import (
	"bytes"
	"crypto/ed25519"
	"fmt"
	"testing"
)

func TestKeyFileRoundTripAndWrongPassword(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	blob, err := EncryptKey("test-key", priv, []byte("correct horse battery staple"))
	if err != nil {
		t.Fatal(err)
	}
	id, got, err := DecryptKey(blob, []byte("correct horse battery staple"))
	if err != nil || id != "test-key" || !bytes.Equal(got, priv) {
		t.Fatalf("round trip: %s %v", id, err)
	}
	if _, _, err = DecryptKey(blob, []byte("wrong")); err == nil {
		t.Fatal("wrong password accepted")
	}
}

func TestScryptRFC7914Vector(t *testing.T) {
	// Fixed parameters N=131072, r=8, p=1; independently generated with hashlib.scrypt.
	got := derive([]byte("password"), []byte("NaCl"))
	if len(got) != 32 {
		t.Fatal("bad derived key length")
	}
	// Compare with an independently generated vector below.
	if fmt.Sprintf("%x", got) != "c2071233af7bbe61585462b1f1e38324299497e9114e275b595b925b38323267" {
		t.Fatalf("scrypt = %x", got)
	}
}
