package client

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"testing"

	"github.com/fxamacker/cbor/v2"
)

func registrationInput(t *testing.T, rp RP, flags byte, cose []byte) ([]byte, []byte) {
	t.Helper()
	h := sha256.Sum256([]byte(rp.ID))
	auth := append([]byte(nil), h[:]...)
	auth = append(auth, flags, 0, 0, 0, 0)
	auth = append(auth, make([]byte, 16)...)
	n := make([]byte, 2)
	binary.BigEndian.PutUint16(n, 3)
	auth = append(auth, n...)
	auth = append(auth, 1, 2, 3)
	auth = append(auth, cose...)
	client, err := json.Marshal(map[string]any{"type": "webauthn.create", "challenge": "challenge", "origin": rp.Origin})
	if err != nil {
		t.Fatal(err)
	}
	return marshalCBOR(map[string]any{"fmt": "none", "attStmt": map[string]any{}, "authData": auth}), client
}

func TestRPForAPI(t *testing.T) {
	for _, tc := range []struct {
		input string
		want  RP
		bad   bool
	}{
		{"https://api.lionkey.com.tw", ProductionRP, false},
		{"https://acme-api.lionkey.com.tw", RP{"acme-app.lionkey.com.tw", "https://acme-app.lionkey.com.tw"}, false},
		{"https://staging-api.example.com/", RP{"staging-app.example.com", "https://staging-app.example.com"}, false},
		{"http://api.example.com", RP{}, true}, {"https://api.example.com:443", RP{}, true}, {"https://api.example.com/path", RP{}, true},
	} {
		got, err := RPForAPI(tc.input)
		if (err != nil) != tc.bad || (!tc.bad && got != tc.want) {
			t.Errorf("%s: %+v %v", tc.input, got, err)
		}
	}
	t.Setenv("LIONKEY_RP_ID", "localhost")
	t.Setenv("LIONKEY_RP_ORIGIN", "http://localhost:3000")
	if _, err := RPForAPI("http://localhost:8000"); err != nil {
		t.Fatal(err)
	}
}

func TestVerifyAssertionRPStaging(t *testing.T) {
	cose, sign := es256Signer(t)
	rp := RP{"staging-app.example.com", "https://staging-app.example.com"}
	opts := defaultOptions(sampleAction)
	opts.rp = rp.ID
	opts.origin = rp.Origin
	a := buildAssertion(t, opts, sign)
	if err := VerifyAssertionRP(rp, cose, sampleAction, a.authData, a.clientData, a.signature); err != nil {
		t.Fatal(err)
	}
	if err := VerifyAssertion(cose, sampleAction, a.authData, a.clientData, a.signature); err == nil {
		t.Fatal("production accepted staging assertion")
	}
}

func TestParseRegistrationES256AndEd25519(t *testing.T) {
	es, _ := es256Signer(t)
	ed := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize)).Public().(ed25519.PublicKey)
	for _, cose := range [][]byte{es, coseEd25519(ed)} {
		object, client := registrationInput(t, ProductionRP, 0x4d, cose)
		got, err := ParseRegistration(ProductionRP, "challenge", object, client)
		if err != nil || !bytes.Equal(got.COSE, cose) || !bytes.Equal(got.CredentialID, []byte{1, 2, 3}) || !got.BackupEligible || got.BackedUp {
			t.Fatalf("%+v %v", got, err)
		}
	}
}

func TestParseRegistrationBasicRejects(t *testing.T) {
	ed := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize)).Public().(ed25519.PublicKey)
	for _, tc := range []struct {
		name      string
		flags     byte
		challenge string
		unsynced  bool
	}{
		{"missing UV", 0x49, "challenge", false}, {"missing AT", 0x0d, "challenge", false}, {"missing BE", 0x45, "challenge", true}, {"wrong challenge", 0x4d, "wrong", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			object, data := registrationInput(t, ProductionRP, tc.flags, coseEd25519(ed))
			_, err := ParseRegistration(ProductionRP, tc.challenge, object, data)
			if err == nil || (tc.unsynced && !errors.Is(err, ErrPasskeyNotSynced)) {
				t.Fatalf("error: %v", err)
			}
		})
	}
}

func FuzzParseCOSEKey(f *testing.F) {
	f.Add([]byte{})
	for _, row := range webauthnCorpusRows(f) {
		for _, encoded := range []string{row.COSE, row.GoCOSE} {
			if encoded != "" {
				f.Add(corpusDecode(encoded))
			}
		}
		if row.Kind == "registration" {
			// Decode the envelope independently so invalid COSE keys remain fuzz seeds.
			var object struct {
				AuthData []byte `cbor:"authData"`
			}
			if cbor.Unmarshal(corpusDecode(row.AttestationObject), &object) == nil && len(object.AuthData) >= 55 {
				n := int(binary.BigEndian.Uint16(object.AuthData[53:55]))
				if n <= len(object.AuthData)-55 {
					f.Add(object.AuthData[55+n:])
				}
			}
		}
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		key, err := ParseCOSEKey(data)
		if err == nil {
			again, e := ParseCOSEKey(data)
			if e != nil || key.Alg != again.Alg || (key.Alg != "ES256" && key.Alg != "EdDSA" && key.Alg != "RS256") {
				t.Fatal("inconsistent key")
			}
		}
	})
}

func FuzzParseRegistration(f *testing.F) {
	f.Add("challenge", []byte{}, []byte{})
	for _, row := range webauthnCorpusRows(f) {
		if row.Kind == "registration" && row.RPID == ProductionRP.ID && row.Origin == ProductionRP.Origin {
			f.Add(row.Challenge, corpusDecode(row.AttestationObject), corpusDecode(row.ClientDataJSON))
		}
	}
	f.Fuzz(func(t *testing.T, challenge string, object, client []byte) {
		r, err := ParseRegistration(ProductionRP, challenge, object, client)
		if err == nil {
			var envelope struct {
				AuthData []byte `cbor:"authData"`
			}
			if webauthnDec.Unmarshal(object, &envelope) != nil || len(envelope.AuthData) < 55 {
				t.Fatal("invalid accepted attestation")
			}
			auth := envelope.AuthData
			n := int(binary.BigEndian.Uint16(auth[53:55]))
			if r.Flags&0x4d != 0x4d || n < 1 || n > len(auth)-55 ||
				len(r.COSE) > len(auth)-55-n ||
				!bytes.Equal(auth[55:55+n], r.CredentialID) ||
				!bytes.Equal(auth[55+n:55+n+len(r.COSE)], r.COSE) {
				t.Fatal("registration invariant")
			}
			if _, e := ParseCOSEKey(r.COSE); e != nil {
				t.Fatal(e)
			}
		}
	})
}

func FuzzVerifyAssertionRP(f *testing.F) {
	f.Add([]byte{}, "", []byte{}, []byte{}, []byte{})
	for _, row := range webauthnCorpusRows(f) {
		if row.Kind == "assertion" && row.RPID == ProductionRP.ID && row.Origin == ProductionRP.Origin {
			f.Add(corpusDecode(row.COSE), row.Text, corpusDecode(row.AuthenticatorData), corpusDecode(row.ClientDataJSON), corpusDecode(row.Signature))
		}
	}
	f.Fuzz(func(t *testing.T, cose []byte, text string, auth, client, sig []byte) {
		if VerifyAssertionRP(ProductionRP, cose, text, auth, client, sig) == nil {
			if len(auth) < 37 || auth[32]&0x05 != 0x05 || auth[32]&0x40 != 0 ||
				(auth[32]&0x80 == 0 && len(auth) != 37) ||
				checkClientData(client, "webauthn.get", ActionChallenge(text), ProductionRP.Origin) != nil {
				t.Fatal("assertion invariant")
			}
		}
	})
}
