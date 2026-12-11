package client

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/json"
	"strings"
	"testing"

	"github.com/fxamacker/cbor/v2"

	core "lionkey.com.tw/core"
)

func marshalCBOR(v any) []byte {
	mode, err := cbor.CoreDetEncOptions().EncMode()
	if err != nil {
		panic(err)
	}
	b, err := mode.Marshal(v)
	if err != nil {
		panic(err)
	}
	return b
}
func coseES256(pub *ecdsa.PublicKey) []byte {
	return marshalCBOR(map[int]any{1: 2, 3: -7, -1: 1, -2: pub.X.FillBytes(make([]byte, 32)), -3: pub.Y.FillBytes(make([]byte, 32))})
}
func coseEd25519(pub ed25519.PublicKey) []byte {
	return marshalCBOR(map[int]any{1: 1, 3: -8, -1: 6, -2: []byte(pub)})
}
func coseRS256(pub *rsa.PublicKey) []byte {
	return marshalCBOR(map[int]any{1: 3, 3: -257, -1: pub.N.Bytes(), -2: []byte{1, 0, 1}})
}

type testAssertion struct {
	authData, clientData, signature []byte
}

type assertionOptions struct {
	typ, origin, challenge string
	rp                     string
	flags                  byte
}

func defaultOptions(action string) assertionOptions {
	return assertionOptions{typ: "webauthn.get", origin: WebAuthnOrigin, challenge: ActionChallenge(action), rp: WebAuthnRPID, flags: 0x05}
}

func buildAssertion(t testing.TB, o assertionOptions, sign func(message []byte) []byte) testAssertion {
	t.Helper()
	rp := sha256.Sum256([]byte(o.rp))
	authData := append(append([]byte(nil), rp[:]...), o.flags, 0, 0, 0, 7)
	clientData, err := json.Marshal(map[string]any{"type": o.typ, "challenge": o.challenge, "origin": o.origin, "crossOrigin": false})
	if err != nil {
		t.Fatal(err)
	}
	hash := sha256.Sum256(clientData)
	return testAssertion{authData: authData, clientData: clientData, signature: sign(append(append([]byte(nil), authData...), hash[:]...))}
}

const sampleAction = "lk2/action|revoke-device|dev1|1763380000000|AAAAAAAAAAAAAAAAAAAAAA"

func es256Signer(t *testing.T) ([]byte, func([]byte) []byte) {
	t.Helper()
	private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return coseES256(&private.PublicKey), func(m []byte) []byte {
		digest := sha256.Sum256(m)
		sig, err := ecdsa.SignASN1(rand.Reader, private, digest[:])
		if err != nil {
			t.Fatal(err)
		}
		return sig
	}
}

func TestVerifyAssertionPositiveAllAlgorithms(t *testing.T) {
	esCOSE, esSign := es256Signer(t)
	edPub, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rsaPriv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name string
		cose []byte
		sign func([]byte) []byte
		alg  string
	}{
		{"ES256", esCOSE, esSign, "ES256"},
		{"EdDSA", coseEd25519(edPub), func(m []byte) []byte { return ed25519.Sign(edPriv, m) }, "EdDSA"},
		{"RS256", coseRS256(&rsaPriv.PublicKey), func(m []byte) []byte {
			digest := sha256.Sum256(m)
			sig, err := rsa.SignPKCS1v15(rand.Reader, rsaPriv, crypto.SHA256, digest[:])
			if err != nil {
				t.Fatal(err)
			}
			return sig
		}, "RS256"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			key, err := ParseCOSEKey(c.cose)
			if err != nil || key.Alg != c.alg {
				t.Fatalf("parse: %v alg=%q", err, key.Alg)
			}
			a := buildAssertion(t, defaultOptions(sampleAction), c.sign)
			if err := VerifyAssertion(c.cose, sampleAction, a.authData, a.clientData, a.signature); err != nil {
				t.Fatalf("valid assertion rejected: %v", err)
			}
			// negative: a different action text must not verify with the same assertion
			if err := VerifyAssertion(c.cose, sampleAction+"x", a.authData, a.clientData, a.signature); err == nil {
				t.Fatal("assertion verified for another action")
			}
			// negative: flipped signature byte
			bad := append([]byte(nil), a.signature...)
			bad[len(bad)-1] ^= 1
			if err := VerifyAssertion(c.cose, sampleAction, a.authData, a.clientData, bad); err == nil {
				t.Fatal("tampered signature verified")
			}
		})
	}
}

func TestVerifyAssertionNegativeCases(t *testing.T) {
	cose, sign := es256Signer(t)
	otherCOSE, _ := es256Signer(t)
	mutate := map[string]func(*assertionOptions){
		"wrong type":      func(o *assertionOptions) { o.typ = "webauthn.create" },
		"wrong challenge": func(o *assertionOptions) { o.challenge = ActionChallenge("something else") },
		"wrong origin":    func(o *assertionOptions) { o.origin = "https://evil.example" },
		"wrong rp":        func(o *assertionOptions) { o.rp = "evil.example" },
		"no UV":           func(o *assertionOptions) { o.flags = 0x01 },
		"no UP":           func(o *assertionOptions) { o.flags = 0x04 },
	}
	for name, change := range mutate {
		t.Run(name, func(t *testing.T) {
			o := defaultOptions(sampleAction)
			change(&o)
			a := buildAssertion(t, o, sign)
			if err := VerifyAssertion(cose, sampleAction, a.authData, a.clientData, a.signature); err == nil {
				t.Fatal("accepted")
			}
		})
	}
	a := buildAssertion(t, defaultOptions(sampleAction), sign)
	if err := VerifyAssertion(otherCOSE, sampleAction, a.authData, a.clientData, a.signature); err == nil {
		t.Fatal("verified with a different key")
	}
	if err := VerifyAssertion(cose, sampleAction, a.authData[:36], a.clientData, a.signature); err == nil {
		t.Fatal("short authenticator data accepted")
	}
	if err := VerifyAssertion(cose, sampleAction, a.authData, []byte("not json"), a.signature); err == nil {
		t.Fatal("bad client data accepted")
	}
	crossed := a
	crossed.clientData = []byte(strings.Replace(string(a.clientData), `"crossOrigin":false`, `"crossOrigin":true`, 1))
	if err := VerifyAssertion(cose, sampleAction, crossed.authData, crossed.clientData, crossed.signature); err == nil {
		t.Fatal("cross-origin assertion accepted")
	}
}

func TestParseCOSEKeyRejectsMalformed(t *testing.T) {
	esCOSE, _ := es256Signer(t)
	edPub, _, _ := ed25519.GenerateKey(rand.Reader)
	x := make([]byte, 32)
	cases := map[string][]byte{
		"empty": nil, "truncated": esCOSE[:len(esCOSE)-3],
		"trailing":        append(append([]byte(nil), esCOSE...), 0),
		"not a map":       marshalCBOR(x),
		"wrong curve":     marshalCBOR(map[int]any{1: 2, 3: -7, -1: 2, -2: x, -3: x}),
		"point off curve": marshalCBOR(map[int]any{1: 2, 3: -7, -1: 1, -2: x, -3: x}),
		"alg mismatch":    marshalCBOR(map[int]any{1: 1, 3: -7, -1: 6, -2: []byte(edPub)}),
		"short ed key":    marshalCBOR(map[int]any{1: 1, 3: -8, -1: 6, -2: x[:31]}),
		"unknown kty":     marshalCBOR(map[int]any{1: 4, 3: -8, -1: 6, -2: x}),
		"small rsa":       marshalCBOR(map[int]any{1: 3, 3: -257, -1: append([]byte{1}, make([]byte, 63)...), -2: []byte{1, 0, 1}}),
		"even rsa exp":    marshalCBOR(map[int]any{1: 3, 3: -257, -1: append([]byte{1}, make([]byte, 255)...), -2: []byte{2}}),
		"text key":        marshalCBOR(map[string]int{"a": 1}),
		"nested too deep": marshalCBOR(map[int]any{1: map[int]any{1: map[int]any{1: map[int]any{1: map[int]any{1: 1}}}}}),
	}

	for name, data := range cases {
		if _, err := ParseCOSEKey(data); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestParseActionFormats(t *testing.T) {
	const H = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	good := map[string]string{
		"approve-device": "lk2/action|approve-device|d|machine|E|S|abc123|1763380000000|AAAAAAAAAAAAAAAAAAAAAA",
		"grant":          "lk2/action|grant|r|i|a:b|m|0123456789abcdef|" + H + "|1763380000000|AAAAAAAAAAAAAAAAAAAAAA",
		"grant-batch":    "lk2/action|grant-batch|m|0123456789abcdef|" + H + "|r1,r2|a:b,c:d|1763380000000|AAAAAAAAAAAAAAAAAAAAAA",
		"revoke-device":  sampleAction,
		"revoke-grant":   "lk2/action|revoke-grant|i|m|1763380000000|AAAAAAAAAAAAAAAAAAAAAA",
	}
	wantFields := map[string]int{
		"approve-device": 5,
		"grant":          6,
		"grant-batch":    5,
		"revoke-device":  1,
		"revoke-grant":   2,
	}
	for kind, text := range good {
		a, err := ParseAction(text)
		if err != nil || a.Kind != kind || a.IssuedAt != 1763380000000 || a.Nonce != "AAAAAAAAAAAAAAAAAAAAAA" || len(a.Fields) != wantFields[kind] {
			t.Errorf("%s: %+v %v", kind, a, err)
		}
	}
	bad := []string{
		"",
		"lk2/other|revoke-device|d|1763380000000|AAAAAAAAAAAAAAAAAAAAAA",
		"lk2/action|nope|d|1763380000000|AAAAAAAAAAAAAAAAAAAAAA",
		"lk2/action|revoke-device|d|e|1763380000000|AAAAAAAAAAAAAAAAAAAAAA",
		"lk2/action|revoke-device||1763380000000|AAAAAAAAAAAAAAAAAAAAAA",
		"lk2/action|revoke-device|d|0017|AAAAAAAAAAAAAAAAAAAAAA",
		"lk2/action|revoke-device|d|-5|AAAAAAAAAAAAAAAAAAAAAA",
		"lk2/action|revoke-device|d|1763380000000|short",
		"lk2/action|revoke-device|d|1763380000000|AAAAAAAAAAAAAAAA!AAAAA",
		"lk2/action|grant|r|i|m|1763380000000|AAAAAAAAAAAAAAAAAAAAAA",
		"lk2/action|grant-batch|m|r1,r2|1763380000000|AAAAAAAAAAAAAAAAAAAAAA",
		"lk2/action|grant|r|i|a:b|m|0123456789abcdef|" + H + "|x|1763380000000|AAAAAAAAAAAAAAAAAAAAAA",
	}
	for _, text := range bad {
		if _, err := ParseAction(text); err == nil {
			t.Errorf("accepted %q", text)
		}
	}
}

func TestPasskeyFingerprintIsSHA256OfCOSE(t *testing.T) {
	cose, _ := es256Signer(t)
	sum := sha256.Sum256(cose)
	if got := PasskeyFingerprint(cose); len(got) != 64 || got != strings.ToLower(got) || core.EncodeBase64(sum[:]) == "" {
		t.Fatalf("fingerprint %q", got)
	}
}
