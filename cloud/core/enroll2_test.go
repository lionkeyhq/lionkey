package core

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"os"
	"strings"
	"testing"

	"golang.org/x/crypto/hkdf"
)

type normRow struct {
	Typed string  `json:"typed_b64"`
	N     int     `json:"n"`
	Go    *string `json:"go"`
}
type preRow struct {
	Text      string `json:"text"`
	Code      string `json:"code"`
	Preimage  string `json:"preimage"`
	Challenge string `json:"challenge"`
}
type sasRow struct {
	Transport byte   `json:"transport"`
	Bundle    string `json:"bundle_hex"`
	RN        string `json:"r_n_hex"`
	Nonce     string `json:"nonce_m_hex"`
	Pub       string `json:"verifier_sign_pub_hex"`
	Vault     string `json:"vault"`
	Ceremony  string `json:"ceremony"`
	SAS       string `json:"sas6"`
	Confirm   string `json:"confirm6"`
}
type enrollCorpus struct {
	Normalize []normRow `json:"normalize"`
	Preimage  []preRow  `json:"preimage"`
	SAS       []sasRow  `json:"sas"`
}
type normCase struct {
	typed string
	n     int
	want  string
	ok    bool
}

func normCases() []normCase {
	var cases []normCase
	for _, s := range []string{
		"048213", "048 213", "\uff10\uff14\uff18\uff12\uff11\uff13", "048-213",
		"048\u00a0213", "\ufeff048213", "048\u00b7213", "048\u2014213",
		"048\u2013213", "048\u3000213", "  048 213  ",
	} {
		cases = append(cases, normCase{s, 6, "048213", true})
	}
	cases = append(cases, normCase{"\uff11\uff12-\uff13", 3, "123", true}, normCase{"0 0 6", 3, "006", true})
	for _, s := range []string{
		"04821", "0482134", "04821a", "\u0660\u0661\u0662\u0663\u0664\u0665", "04821\u00b2",
		"04821\U0001f600", "04821+", "", "048\t213", "048\n213",
		strings.Repeat(" ", 251) + "048213", "\xff048213",
	} {
		cases = append(cases, normCase{s, 6, "", false})
	}
	return append(cases, normCase{"048213", 0, "", false}, normCase{"048213", 17, "", false})
}
func seeded() *rand.Rand { return rand.New(rand.NewChaCha8([32]byte{7, 8, 9})) }
func enroll2RandomBytes(r *rand.Rand, n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(r.Uint32())
	}
	return b
}
func fixedRow(t byte) sasRow {
	b := make([]byte, 144)
	for i := range b {
		b[i] = byte(i)
	}
	return sasRow{
		Transport: t,
		Bundle:    hex.EncodeToString(b[:64]),
		RN:        hex.EncodeToString(b[64:96]),
		Nonce:     hex.EncodeToString(b[96:112]),
		Pub:       hex.EncodeToString(b[112:]),
		Vault:     strings.Repeat("a5", 32),
		Ceremony:  "CER7ABCDEFGHJKMNPQRSTVWXYZ",
	}
}
func randomRow(r *rand.Rand) sasRow {
	return sasRow{
		Transport: byte(1 + r.IntN(2)),
		Bundle:    hex.EncodeToString(enroll2RandomBytes(r, 64)),
		RN:        hex.EncodeToString(enroll2RandomBytes(r, 32)),
		Nonce:     hex.EncodeToString(enroll2RandomBytes(r, 16)),
		Pub:       hex.EncodeToString(enroll2RandomBytes(r, 32)),
		Vault:     hex.EncodeToString(enroll2RandomBytes(r, 32)),
		Ceremony:  fmt.Sprintf("CER%016x", r.Uint64()),
	}
}
func unpack(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}
func derive(row sasRow) (string, string, error) {
	return EnrollSASv2(
		row.Transport, unpack(row.Bundle), unpack(row.RN), unpack(row.Nonce),
		unpack(row.Pub), row.Vault, row.Ceremony,
	)
}
func independent(row sasRow) (uint64, uint64) {
	ikm := []byte{row.Transport}
	for _, s := range []string{row.Bundle, row.RN, row.Nonce, row.Pub, row.Vault} {
		ikm = append(ikm, unpack(s)...)
	}
	ikm = binary.BigEndian.AppendUint16(ikm, uint16(len(row.Ceremony)))
	ikm = append(ikm, row.Ceremony...)
	out := make([]byte, 32)
	reader := hkdf.New(sha256.New, ikm, []byte("lionkey-sas-v2"), []byte("lionkey-sas-v2/full"))
	if _, err := io.ReadFull(reader, out); err != nil {
		panic(err)
	}
	return binary.BigEndian.Uint64(out[:8]) % 1000000, binary.BigEndian.Uint64(out[16:24]) % 1000000
}
func TestEnrollSASv2FixedVector(t *testing.T) {
	for _, v := range []struct {
		transport    byte
		sas, confirm string
	}{{1, "889099", "619250"}, {2, "671253", "908872"}} {
		a, b, e := derive(fixedRow(v.transport))
		if e != nil || a != v.sas || b != v.confirm {
			t.Fatalf("transport %d: %q %q %v", v.transport, a, b, e)
		}
	}
}
func TestEnrollSASv2IndependentHKDF(t *testing.T) {
	r := seeded()
	for i := 0; i < 64; i++ {
		row := randomRow(r)
		a, b, e := derive(row)
		x, y := independent(row)
		if e != nil || a != fmt.Sprintf("%06d", x) || b != fmt.Sprintf("%06d", y) {
			t.Fatalf("row %d: %q %q %v", i, a, b, e)
		}
	}
}
func TestEnrollSASv2BindsEveryInput(t *testing.T) {
	r := seeded()
	for i := 0; i < 64; i++ {
		row := randomRow(r)
		original, originalConfirm, e := derive(row)
		again, againConfirm, againErr := derive(row)
		if againErr != nil || original != again || originalConfirm != againConfirm || original == originalConfirm {
			t.Fatal("codes are not deterministic and distinct")
		}
		if e != nil {
			t.Fatal(e)
		}
		for j := 0; j < 7; j++ {
			m := row
			flip := func(s string) string {
				b := unpack(s)
				b[0] ^= 1
				return hex.EncodeToString(b)
			}
			switch j {
			case 0:
				m.Transport = 3 - m.Transport
			case 1:
				m.Bundle = flip(m.Bundle)
			case 2:
				m.RN = flip(m.RN)
			case 3:
				m.Nonce = flip(m.Nonce)
			case 4:
				m.Pub = flip(m.Pub)
			case 5:
				m.Vault = flip(m.Vault)
			case 6:
				m.Ceremony += "A"
			}
			got, gotConfirm, err := derive(m)
			if err != nil || got == original || gotConfirm == originalConfirm {
				t.Fatalf("seed %d field %d unchanged or error: %v", i, j, err)
			}
		}
	}
}
func TestEnrollSASv2RejectsInputs(t *testing.T) {
	row := fixedRow(1)
	b, r, n, p := unpack(row.Bundle), unpack(row.RN), unpack(row.Nonce), unpack(row.Pub)
	type input struct {
		tr         byte
		b, r, n, p []byte
		v, c       string
	}
	base := input{1, b, r, n, p, row.Vault, row.Ceremony}
	var cases []input
	for _, tr := range []byte{0, 3} {
		x := base
		x.tr = tr
		cases = append(cases, x)
	}
	for field := 0; field < 4; field++ {
		for _, delta := range []int{-1, 1} {
			x := base
			vals := []*[]byte{&x.b, &x.r, &x.n, &x.p}
			old := *vals[field]
			if delta < 0 {
				*vals[field] = old[:len(old)-1]
			} else {
				*vals[field] = append(bytes.Clone(old), 0)
			}
			cases = append(cases, x)
		}
	}
	for _, v := range []string{strings.ToUpper(row.Vault), row.Vault[:63]} {
		x := base
		x.v = v
		cases = append(cases, x)
	}
	for _, c := range []string{"", strings.Repeat("A", 129), "A B", "\u00e9"} {
		x := base
		x.c = c
		cases = append(cases, x)
	}
	for i, x := range cases {
		a, z, e := EnrollSASv2(x.tr, x.b, x.r, x.n, x.p, x.v, x.c)
		if !errors.Is(e, errInput) || a != "" || z != "" {
			t.Fatalf("case %d: %q %q %v", i, a, z, e)
		}
	}
}
func TestSASZeroPadding(t *testing.T) {
	r := seeded()
	sasFound, confirmFound := false, false
	for i := 0; i < 10000 && (!sasFound || !confirmFound); i++ {
		row := randomRow(r)
		a, b, e := derive(row)
		if e != nil {
			t.Fatal(e)
		}
		x, y := independent(row)
		if x < 100000 {
			sasFound = true
			if len(a) != 6 || a[0] != '0' || a != fmt.Sprintf("%06d", x) {
				t.Fatal("bad SAS padding")
			}
		}
		if y < 100000 {
			confirmFound = true
			if len(b) != 6 || b[0] != '0' || b != fmt.Sprintf("%06d", y) {
				t.Fatal("bad confirm padding")
			}
		}
	}
	if !sasFound || !confirmFound {
		t.Fatal("padding examples not found")
	}
}
func TestPreimageExact(t *testing.T) {
	const want = "lionkey-enroll-approval-v2\nba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad\n048213\n"
	got, e := EnrollChallengePreimage("abc", "048213")
	if e != nil || got != want {
		t.Fatalf("preimage: %q %v", got, e)
	}
	for _, c := range []string{"48213", "0482134", "04821a", "\uff1048213", " 048213"} {
		got, e = EnrollChallengePreimage("abc", c)
		if !errors.Is(e, errInput) || got != "" {
			t.Fatalf("invalid code accepted: %q", c)
		}
	}
	for _, s := range []string{"", strings.Repeat("x", 16385)} {
		got, e = EnrollChallengePreimage(s, "048213")
		if !errors.Is(e, errInput) || got != "" {
			t.Fatal("invalid text accepted")
		}
	}
	if _, e = EnrollChallengePreimage(strings.Repeat("x", 16384), "048213"); e != nil {
		t.Fatal(e)
	}
}
func TestNormalizeCodeAccepts(t *testing.T) {
	for _, c := range normCases() {
		if c.ok {
			got, ok := NormalizeCode(c.typed, c.n)
			if !ok || got != c.want {
				t.Fatalf("%q: %q %v", c.typed, got, ok)
			}
		}
	}
}
func TestNormalizeCodeRejects(t *testing.T) {
	for _, c := range normCases() {
		if !c.ok {
			got, ok := NormalizeCode(c.typed, c.n)
			if ok || got != "" {
				t.Fatalf("%q n=%d: %q %v", c.typed, c.n, got, ok)
			}
		}
	}
}
func TestCheckCode(t *testing.T) {
	for _, c := range []struct {
		typed, want string
		ok          bool
	}{
		{"048213", "048213", true},
		{"\uff10\uff14\uff18 \uff12\uff11\uff13", "048213", true},
		{"048214", "048213", false},
		{"048213", "04821a", false},
		{"", "", false},
		{"12345678901234567", "12345678901234567", false},
		{"04821", "048213", false},
	} {
		if CheckCode(c.typed, c.want) != c.ok {
			t.Fatalf("case %+v", c)
		}
	}
}

func FuzzNormalizeCode(f *testing.F) {
	for _, c := range normCases() {
		f.Add(c.typed, c.n)
	}
	f.Fuzz(func(t *testing.T, s string, n int) {
		out, ok := NormalizeCode(s, n)
		if n < 1 || n > 16 {
			if ok {
				t.Fatal("invalid n")
			}
			return
		}
		if ok {
			if !asciiDigits(out, n) {
				t.Fatal("invalid output")
			}
			again, valid := NormalizeCode(out, n)
			if !valid || again != out {
				t.Fatal("not idempotent")
			}
		}
	})
}
func TestWriteEnroll2Corpus(t *testing.T) {
	if os.Getenv("LIONKEY_WRITE_VECTORS") != "1" {
		t.Skip("vector generation disabled")
	}
	var c enrollCorpus
	addNorm := func(s string, n int) {
		out, ok := NormalizeCode(s, n)
		var p *string
		if ok {
			p = &out
		}
		c.Normalize = append(c.Normalize, normRow{base64.StdEncoding.EncodeToString([]byte(s)), n, p})
	}
	for _, v := range normCases() {
		addNorm(v.typed, v.n)
	}
	r := seeded()
	parts := []string{
		"0", "4", "8", "2", "1", "3", "\uff10", "\uff14", " ", "\u00a0", "\u3000", "\ufeff",
		"-", "\u2013", "\u2014", "\u00b7", "a", "\u0660", "\u00b2", "\U0001f600", "\t", "\xff",
	}
	for i := 0; i < 300; i++ {
		var b strings.Builder
		for j := 0; j < r.IntN(14); j++ {
			b.WriteString(parts[r.IntN(len(parts))])
		}
		n := 3
		if r.IntN(2) == 1 {
			n = 6
		}
		addNorm(b.String(), n)
	}
	for _, text := range []string{
		"abc", "lionkey-approval-v1\nkind:enroll2\nvault:abc\n", "x", "hello",
		"line 1\nline 2\n", "\u00e9", "0", strings.Repeat("z", 1024),
	} {
		p, e := EnrollChallengePreimage(text, "048213")
		if e != nil {
			t.Fatal(e)
		}
		h := sha256.Sum256([]byte(p))
		c.Preimage = append(c.Preimage, preRow{text, "048213", p, base64.RawURLEncoding.EncodeToString(h[:])})
	}
	rows := []sasRow{fixedRow(1), fixedRow(2)}
	for i := 0; i < 32; i++ {
		rows = append(rows, randomRow(r))
	}
	for _, row := range rows {
		var e error
		row.SAS, row.Confirm, e = derive(row)
		if e != nil {
			t.Fatal(e)
		}
		c.SAS = append(c.SAS, row)
	}
	b, e := json.MarshalIndent(c, "", "  ")
	if e != nil {
		t.Fatal(e)
	}
	b = append(b, '\n')
	if e = os.WriteFile("testdata/enroll2-corpus.json", b, 0644); e != nil {
		t.Fatal(e)
	}
}
func TestEnroll2Corpus(t *testing.T) {
	b, e := os.ReadFile("testdata/enroll2-corpus.json")
	if e != nil {
		t.Fatal(e)
	}
	var c enrollCorpus
	if e = json.Unmarshal(b, &c); e != nil {
		t.Fatal(e)
	}
	if len(c.Normalize) == 0 || len(c.Preimage) == 0 || len(c.SAS) == 0 {
		t.Fatal("empty corpus")
	}
	for i, row := range c.Normalize {
		raw, e := base64.StdEncoding.DecodeString(row.Typed)
		if e != nil {
			t.Fatal(e)
		}
		got, ok := NormalizeCode(string(raw), row.N)
		if (row.Go != nil) != ok || (ok && got != *row.Go) {
			t.Fatalf("normalize row %d", i)
		}
	}
	for i, row := range c.Preimage {
		p, e := EnrollChallengePreimage(row.Text, row.Code)
		h := sha256.Sum256([]byte(p))
		if e != nil || p != row.Preimage || base64.RawURLEncoding.EncodeToString(h[:]) != row.Challenge {
			t.Fatalf("preimage row %d", i)
		}
	}
	for i, row := range c.SAS {
		a, b, e := derive(row)
		if e != nil || a != row.SAS || b != row.Confirm {
			t.Fatalf("sas row %d", i)
		}
	}
}
