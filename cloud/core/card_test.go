package core

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/cloudflare/circl/oprf"
	"golang.org/x/crypto/argon2"
)

type cardVector struct {
	SK        string `json:"sk"`
	Blinded   string `json:"blinded"`
	Evaluated string `json:"evaluated"`
}
type cardInvalid struct {
	Blinded string `json:"blinded"`
	Why     string `json:"why"`
}
type cardCorpus struct {
	RFC     []cardVector  `json:"rfc9497"`
	Rows    []cardVector  `json:"rows"`
	Invalid []cardInvalid `json:"invalid"`
}

const cardRFCKey = "5ebcea5ee37023ccb9fc2d2019f9d7737be85591ae8652ffa9ef0f4d37063b0e"
const cardRFCBlind = "64d37aed22a27f5191de1c1d69fadb899d8862b58eb4220029e036ec4c1f6706"

var cardRFC = []struct{ input, blinded, evaluated, output string }{
	{"00", "609a0ae68c15a3cf6903766461307e5c8bb2f95e7e6550e1ffa2dc99e412803c", "7ec6578ae5120958eb2db1745758ff379e77cb64fe77b0b2d8cc917ea0869c7e", "527759c3d9366f277d8c6020418d96bb393ba2afb20ff90df23fb7708264e2f3ab9135e3bd69955851de4b1f9fe8a0973396719b7912ba9ee8aa7d0b5e24bcf6"},
	{"5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a", "da27ef466870f5f15296299850aa088629945a17d1f5b7f5ff043f76b3c06418", "b4cbf5a4f1eeda5a63ce7b77c7d23f461db3fcab0dd28e4e17cecb5c90d02c25", "f4a74c9c592497375e796aa837e907b1a045d34306a749db9f34221f7e750cb4f2a6413a6bf6fa5e19ba6348eb673934a722a7ede2e7621306d18951e7cf2c73"},
}

func cardHex(t testing.TB, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
func cardEval(t testing.TB, sk, blinded []byte) []byte {
	t.Helper()
	var key oprf.PrivateKey
	if err := key.UnmarshalBinary(oprf.SuiteRistretto255, sk); err != nil {
		t.Fatal(err)
	}
	e := oprf.SuiteRistretto255.Group().NewElement()
	if err := e.UnmarshalBinary(blinded); err != nil {
		t.Fatal(err)
	}
	v, err := oprf.NewServer(oprf.SuiteRistretto255, &key).Evaluate(&oprf.EvaluationRequest{Elements: []oprf.Blinded{e}})
	if err != nil {
		t.Fatal(err)
	}
	b, err := v.Elements[0].MarshalBinaryCompress()
	if err != nil {
		t.Fatal(err)
	}
	return b
}
func cardFixture(t testing.TB) (Card, CardPayload, []byte) {
	t.Helper()
	code, err := NewRecoveryCode(bytes.NewReader(bytes.Repeat([]byte{42}, 64)))
	if err != nil {
		t.Fatal(err)
	}
	c := Card{V: 1, Vault: strings.Repeat("a", 64), Card: EncodeBase64(bytes.Repeat([]byte{1}, 16)), API: "https://example.com", Created: 123, Salt: bytes.Repeat([]byte{2}, 16), Params: DefaultCardParams}
	p := CardPayload{Code: code, ResetSeed: bytes.Repeat([]byte{3}, 32)}
	key := bytes.Repeat([]byte{4}, 32)
	if err := SealCard(key, &c, p, bytes.NewReader(bytes.Repeat([]byte{5}, 12))); err != nil {
		t.Fatal(err)
	}
	return c, p, key
}
func cardFile(t testing.TB, c Card) []byte {
	t.Helper()
	b, err := c.File()
	if err != nil {
		t.Fatal(err)
	}
	return b
}
func cardArmor(j string) []byte {
	s := EncodeBase64([]byte(j))
	var b strings.Builder
	b.WriteString(cardBegin + "\n")
	for len(s) > 64 {
		b.WriteString(s[:64] + "\n")
		s = s[64:]
	}
	b.WriteString(s + "\n" + cardEnd + "\n")
	return []byte(b.String())
}
func cardJSONText(t testing.TB, c Card) string {
	t.Helper()
	b, err := cardJSONBytes(c)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestOPRFRFC9497Vectors(t *testing.T) {
	for i, v := range cardRFC {
		t.Run(fmt.Sprint(i), func(t *testing.T) {
			b, blinded, err := blindWithScalar(cardHex(t, v.input), cardHex(t, cardRFCBlind))
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(blinded, cardHex(t, v.blinded)) {
				t.Fatal("blinded mismatch")
			}
			evaluated := cardEval(t, cardHex(t, cardRFCKey), blinded)
			if !bytes.Equal(evaluated, cardHex(t, v.evaluated)) {
				t.Fatal("evaluation mismatch")
			}
			out, err := b.Finalize(evaluated)
			if err != nil || !bytes.Equal(out, cardHex(t, v.output)) {
				t.Fatal("finalize mismatch", err)
			}
			if _, err := b.Finalize(evaluated); err == nil {
				t.Fatal("blind reused")
			}
		})
	}
}
func TestOPRFBlindInputReader(t *testing.T) {
	s := bytes.Repeat([]byte{1}, 32)
	_, a, err := OPRFBlindInput([]byte("input"), bytes.NewReader(s))
	if err != nil {
		t.Fatal(err)
	}
	_, b, err := OPRFBlindInput([]byte("input"), bytes.NewReader(s))
	if err != nil || len(a) != 32 || !bytes.Equal(a, b) {
		t.Fatal("determinism", err)
	}
	_, _, err = OPRFBlindInput([]byte("input"), bytes.NewReader(append(make([]byte, 32), s...)))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err = OPRFBlindInput([]byte("input"), errorReader{}); err == nil {
		t.Fatal("reader error accepted")
	}
}
func TestOPRFFinalizeRejects(t *testing.T) {
	for _, s := range []string{strings.Repeat("00", 32), strings.Repeat("ff", 32), "ed" + strings.Repeat("ff", 30) + "7f", strings.Repeat("01", 31)} {
		t.Run(s, func(t *testing.T) {
			b, _, err := blindWithScalar([]byte("x"), cardHex(t, cardRFCBlind))
			if err != nil {
				t.Fatal(err)
			}
			if _, err = b.Finalize(cardHex(t, s)); err == nil {
				t.Fatal("accepted invalid evaluation")
			}
		})
	}
}
func cardDerive(t *testing.T, id, password, salt []byte, scalar byte) []byte {
	t.Helper()
	in, err := CardOPRFInput(id, password)
	if err != nil {
		t.Fatal(err)
	}
	blind, element, err := OPRFBlindInput(in, bytes.NewReader(bytes.Repeat([]byte{scalar}, 32)))
	if err != nil {
		t.Fatal(err)
	}
	out, err := blind.Finalize(cardEval(t, cardHex(t, cardRFCKey), element))
	if err != nil {
		t.Fatal(err)
	}
	key, err := CardKey(out, salt, DefaultCardParams)
	if err != nil {
		t.Fatal(err)
	}
	return key
}
func TestCardRoundTrip(t *testing.T) {
	c, p, _ := cardFixture(t)
	id := make([]byte, 16)
	if _, err := rand.Read(id); err != nil {
		t.Fatal(err)
	}
	c.Card = EncodeBase64(id)
	key := cardDerive(t, id, []byte("password"), c.Salt, 1)
	if err := SealCard(key, &c, p, bytes.NewReader(bytes.Repeat([]byte{7}, 12))); err != nil {
		t.Fatal(err)
	}
	file := cardFile(t, c)
	if !strings.HasPrefix(string(file), "lionkey recovery card v1\n這是 lionkey 恢復卡。手機和電腦都不見時，在新電腦安裝 lionkey 後執行 lionkey recover，選這個檔案並輸入密碼。沒有密碼，這個檔案沒有用。\n-----BEGIN LIONKEY CARD-----\n") || !strings.HasSuffix(string(file), "-----END LIONKEY CARD-----\n") {
		t.Fatal("armor text")
	}
	lines := strings.Split(string(file), "\n")
	inside := false
	for _, line := range lines {
		if line == cardBegin {
			inside = true
			continue
		}
		if line == cardEnd {
			inside = false
		}
		if inside && len(line) > 64 {
			t.Fatal("long armor line")
		}
	}
	parsed, err := ParseCardFile(file)
	if err != nil || !reflect.DeepEqual(c, parsed) {
		t.Fatal("parse mismatch", err)
	}
	key2 := cardDerive(t, id, []byte("password"), c.Salt, 2)
	got, err := OpenCard(key2, parsed)
	if err != nil || !reflect.DeepEqual(got, p) {
		t.Fatal("open mismatch", err)
	}
}
func TestOpenCardWrongPassword(t *testing.T) {
	c, p, _ := cardFixture(t)
	id, _ := DecodeBase64(c.Card)
	derive := func(password string) []byte {
		in, err := CardOPRFInput(id, []byte(password))
		if err != nil {
			t.Fatal(err)
		}
		b, e, err := OPRFBlindInput(in, bytes.NewReader(bytes.Repeat([]byte{4}, 32)))
		if err != nil {
			t.Fatal(err)
		}
		out, err := b.Finalize(cardEval(t, cardHex(t, cardRFCKey), e))
		if err != nil {
			t.Fatal(err)
		}
		key, err := CardKey(out, c.Salt, CardParams{T: 1, MKiB: 65536, P: 1})
		if err != nil {
			t.Fatal(err)
		}
		return key
	}
	key := derive("password")
	if err := SealCard(key, &c, p, bytes.NewReader(make([]byte, 12))); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenCard(derive("wrong password"), c); !errors.Is(err, ErrCardOpen) {
		t.Fatal("wrong password", err)
	}
}
func TestCardAADBindsEveryField(t *testing.T) {
	c, p, key := cardFixture(t)
	got, err := OpenCard(key, c)
	if err != nil || !reflect.DeepEqual(got, p) {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*Card){"vault": func(c *Card) { c.Vault = strings.Repeat("b", 64) }, "card": func(c *Card) { c.Card = EncodeBase64(bytes.Repeat([]byte{9}, 16)) }, "api": func(c *Card) { c.API = "https://other.example" }, "created": func(c *Card) { c.Created++ }, "salt": func(c *Card) { c.Salt = bytes.Repeat([]byte{9}, 16) }, "t": func(c *Card) { c.Params.T++ }, "m": func(c *Card) { c.Params.MKiB++ }, "p": func(c *Card) { c.Params.P++ }, "nonce": func(c *Card) { c.Nonce = bytes.Repeat([]byte{9}, 12) }, "ct": func(c *Card) { c.CT = bytes.Clone(c.CT); c.CT[0] ^= 1 }} {
		t.Run(name, func(t *testing.T) {
			altered := c
			change(&altered)
			if _, err := OpenCard(key, altered); !errors.Is(err, ErrCardOpen) {
				t.Fatal("field not bound", err)
			}
		})
	}
}
func TestParseCardRejects(t *testing.T) {
	c, _, _ := cardFixture(t)
	file := cardFile(t, c)
	j := cardJSONText(t, c)
	cases := map[string][]byte{
		"two blocks": append(bytes.Clone(file), file...), "no armor": []byte("hello"), "no end": []byte(cardBegin + "\nabc\n"), "end first": []byte(cardEnd + "\n" + cardBegin + "\n"), "long line": []byte(cardBegin + "\n" + strings.Repeat("a", 65) + "\n" + cardEnd + "\n"), "padding": []byte(cardBegin + "\nYWJj=\n" + cardEnd + "\n"), "standard plus": []byte(cardBegin + "\n+AAA\n" + cardEnd + "\n"), "standard slash": []byte(cardBegin + "\n/AAA\n" + cardEnd + "\n"),
		"unknown": cardArmor(strings.Replace(j, `"v":1`, `"extra":1,"v":1`, 1)), "missing": cardArmor(strings.Replace(j, `"v":1,`, "", 1)), "duplicate": cardArmor(strings.Replace(j, `"v":1`, `"v":1,"v":1`, 1)), "order": cardArmor(strings.Replace(j, `"v":1,"vault":`, `"vault":`+`"`+c.Vault+`","v":1,"unused":`, 1)), "space": cardArmor(strings.Replace(j, `"v":1`, `"v": 1`, 1)), "float": cardArmor(strings.Replace(j, `"t":3`, `"t":3.0`, 1)), "m low": cardArmor(strings.Replace(j, `"m":262144`, `"m":65535`, 1)), "p high": cardArmor(strings.Replace(j, `"p":4`, `"p":9`, 1)), "t zero": cardArmor(strings.Replace(j, `"t":3`, `"t":0`, 1)), "version": cardArmor(strings.Replace(j, `"v":1`, `"v":2`, 1)), "http": cardArmor(strings.Replace(j, "https://", "http://", 1)), "api uppercase": cardArmor(strings.Replace(j, "example.com", "Example.com", 1)), "vault uppercase": cardArmor(strings.Replace(j, c.Vault, strings.ToUpper(c.Vault), 1)), "short id": cardArmor(strings.Replace(j, c.Card, EncodeBase64(make([]byte, 15)), 1)), "short nonce": cardArmor(strings.Replace(j, EncodeBase64(c.Nonce), EncodeBase64(make([]byte, 11)), 1)), "too large": append(bytes.Clone(file), bytes.Repeat([]byte("x"), 8193-len(file))...),
	}
	// Reorder two existing keys without introducing any other defect.
	cases["order"] = cardArmor(strings.Replace(j, `"v":1,"vault":"`+c.Vault+`"`, `"vault":"`+c.Vault+`","v":1`, 1))
	for name, b := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := ParseCardFile(b); err == nil {
				t.Fatal("accepted invalid card")
			}
		})
	}
	for _, b := range [][]byte{append(append([]byte("before\n"), file...), []byte("after\n")...), []byte(strings.ReplaceAll(string(file), "\n", "\r\n"))} {
		got, err := ParseCardFile(b)
		if err != nil || !reflect.DeepEqual(got, c) {
			t.Fatal("valid surrounding text or CRLF", err)
		}
	}
}
func TestCardParamsFloor(t *testing.T) {
	c, p, key := cardFixture(t)
	for name, params := range map[string]CardParams{"t": {2, 262144, 4}, "m": {3, 131072, 4}, "p": {3, 262144, 3}} {
		t.Run(name, func(t *testing.T) {
			d := c
			d.Params = params
			if err := SealCard(key, &d, p, bytes.NewReader(make([]byte, 12))); !errors.Is(err, ErrCardParamsWeak) {
				t.Fatal(err)
			}
		})
	}
	d := c
	if err := SealCard(key, &d, p, bytes.NewReader(make([]byte, 12))); err != nil {
		t.Fatal(err)
	}
	// Re-encrypt with low historical parameters to test the parsing/opening floor independently.
	d.Params = CardParams{1, 65536, 1}
	blockKey := key
	j, _ := json.Marshal(cardPayloadJSON{p.Code, EncodeBase64(p.ResetSeed)})
	block, err := aes.NewCipher(blockKey)
	if err != nil {
		t.Fatal(err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	d.Nonce = make([]byte, 12)
	d.CT = gcm.Seal(nil, d.Nonce, j, cardAAD(d))
	parsed, err := ParseCardFile(cardFile(t, d))
	if err != nil {
		t.Fatal(err)
	}
	got, err := OpenCard(key, parsed)
	if err != nil || !reflect.DeepEqual(got, p) {
		t.Fatal(err)
	}
	out := bytes.Repeat([]byte{8}, 64)
	salt := bytes.Repeat([]byte{9}, 16)
	for _, p := range []CardParams{{11, 65536, 1}, {1, 65535, 1}, {1, 65536, 0}} {
		if _, err := CardKey(out, salt, p); err == nil {
			t.Fatal("invalid parameters accepted", p)
		}
	}
	one, err := CardKey(out, salt, CardParams{1, 65536, 1})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(one, argon2.IDKey(out, salt, 1, 65536, 1, 32)) {
		t.Fatal("argon2 mismatch")
	}
	two, err := CardKey(out, salt, CardParams{2, 65536, 1})
	if err != nil || bytes.Equal(one, two) {
		t.Fatal("parameters ignored", err)
	}
}
func TestCardOPRFInputNFC(t *testing.T) {
	id := bytes.Repeat([]byte{1}, 16)
	a, err := CardOPRFInput(id, []byte("e\u0301"))
	if err != nil {
		t.Fatal(err)
	}
	b, err := CardOPRFInput(id, []byte("\u00e9"))
	if err != nil || !bytes.Equal(a, b) {
		t.Fatal("normalization", err)
	}
	want := append(append([]byte("lionkey-card-v1\x00"), id...), []byte("\u00e9")...)
	if !bytes.Equal(a, want) {
		t.Fatal("input layout")
	}
	for _, pw := range [][]byte{nil, []byte("a\x00"), []byte("a\x7f"), []byte("a\u0085"), []byte("a\n"), {0xff}} {
		if _, err := CardOPRFInput(id, pw); err == nil {
			t.Fatal("invalid password accepted")
		}
	}
	if _, err := CardOPRFInput(id[:15], []byte("x")); err == nil {
		t.Fatal("short id accepted")
	}
}
func TestSuccessSignature(t *testing.T) {
	seed := make([]byte, 32)
	for i := range seed {
		seed[i] = byte(i)
	}
	card, nonce := "AAECAwQFBgcICQoLDA0ODw", "bm9uY2U"
	sig := CardSuccessSign(seed, card, nonce)
	want := cardHex(t, "ddbadce829e8f5111ef7114dbb9f811cb2c7c0a8560beb6776c93903f30e5b315f0f45fdb1bad7ce1cbbf397ccf2ca1622707a298922e790b1394d573aa5ab05")
	if !bytes.Equal(sig, want) {
		t.Fatal("signature mismatch")
	}
	pub, err := CardResetPub(seed)
	if err != nil || !ed25519.Verify(pub, []byte("lionkey-card-success-v1\n"+card+"\n"+nonce+"\n"), sig) {
		t.Fatal("signature verification", err)
	}
	if CardSuccessSign(seed[:31], card, nonce) != nil {
		t.Fatal("short seed accepted")
	}
}
func FuzzParseCardFile(f *testing.F) {
	c, _, _ := cardFixture(f)
	b := cardFile(f, c)
	f.Add(b)
	f.Add([]byte(cardBegin + "\n" + cardEnd))
	f.Add(append(bytes.Clone(b), b...))
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, b []byte) {
		c, err := ParseCardFile(b)
		if err != nil {
			return
		}
		first, err := c.File()
		if err != nil {
			t.Fatal(err)
		}
		d, err := ParseCardFile(first)
		if err != nil || !reflect.DeepEqual(c, d) {
			t.Fatal("round trip", err)
		}
		second, err := d.File()
		if err != nil || !bytes.Equal(first, second) {
			t.Fatal("unstable file", err)
		}
	})
}
func cardInvalidElement(b []byte) bool {
	if len(b) != 32 {
		return true
	}
	e := oprf.SuiteRistretto255.Group().NewElement()
	return e.UnmarshalBinary(b) != nil || e.IsIdentity()
}
func TestWriteCardCorpus(t *testing.T) {
	if os.Getenv("LIONKEY_WRITE_VECTORS") != "1" {
		t.Skip("set LIONKEY_WRITE_VECTORS=1")
	}
	corpus := cardCorpus{}
	for _, v := range cardRFC {
		corpus.RFC = append(corpus.RFC, cardVector{cardRFCKey, v.blinded, v.evaluated})
	}
	for i := 0; i < 32; i++ {
		sk := sha256.Sum256([]byte(fmt.Sprintf("lionkey card corpus key %d", i)))
		sk[31] &= 15
		scalar := sha256.Sum256([]byte(fmt.Sprintf("lionkey card corpus blind %d", i)))
		scalar[31] &= 15
		_, blinded, err := blindWithScalar([]byte(fmt.Sprintf("lionkey card corpus input %d", i)), scalar[:])
		if err != nil {
			t.Fatal(err)
		}
		evaluated := cardEval(t, sk[:], blinded)
		corpus.Rows = append(corpus.Rows, cardVector{hex.EncodeToString(sk[:]), hex.EncodeToString(blinded), hex.EncodeToString(evaluated)})
	}
	corpus.Invalid = []cardInvalid{{strings.Repeat("00", 32), "identity"}, {strings.Repeat("ff", 32), "all ff"}, {"ed" + strings.Repeat("ff", 30) + "7f", "field modulus"}, {"01" + strings.Repeat("00", 31), "invalid encoding"}, {strings.Repeat("00", 31), "short"}, {strings.Repeat("00", 33), "long"}}
	for _, v := range corpus.Invalid {
		if !cardInvalidElement(cardHex(t, v.Blinded)) {
			t.Fatalf("invalid vector accepted: %s", v.Why)
		}
	}
	b, err := json.MarshalIndent(corpus, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile("testdata/card-corpus.json", append(b, '\n'), 0644); err != nil {
		t.Fatal(err)
	}
}
func TestCardCorpus(t *testing.T) {
	b, err := os.ReadFile("testdata/card-corpus.json")
	if err != nil {
		t.Fatal(err)
	}
	var corpus cardCorpus
	if err = json.Unmarshal(b, &corpus); err != nil {
		t.Fatal(err)
	}
	if len(corpus.RFC) != 2 || len(corpus.Rows) != 32 || len(corpus.Invalid) != 6 {
		t.Fatal("incomplete corpus")
	}
	for _, v := range append(corpus.RFC, corpus.Rows...) {
		if !bytes.Equal(cardEval(t, cardHex(t, v.SK), cardHex(t, v.Blinded)), cardHex(t, v.Evaluated)) {
			t.Fatal("corpus evaluation mismatch")
		}
	}
	for _, v := range corpus.Invalid {
		if !cardInvalidElement(cardHex(t, v.Blinded)) {
			t.Fatalf("invalid corpus row accepted: %s", v.Why)
		}
	}
}

// errorReader always fails; used to test random-source errors.
type errorReader struct{}

func (errorReader) Read([]byte) (int, error) { return 0, errors.New("failure") }
