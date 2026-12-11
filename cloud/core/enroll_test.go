package core

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"math/rand"
	"os"
	"reflect"
	"sort"
	"strings"
	"testing"

	xhkdf "golang.org/x/crypto/hkdf"
)

const fixedFullHex = "232aa75ac2682936318689c249c9c07844aa18ceb6a776582e8c0051d3a79170"
const fixedSAS = "scuba-push-mug-ship"
const fixedConfirm = "book-year-tart"
const fixedCommitHex = "b6f6e0b07e1b622b45a24c4fcfda723ca2e743cec02e44bf68d2028307eb02fb"

func enrollTestInputs() (bundle, rn, nonce, verifier []byte, vault string) {
	b := make([]byte, 176)
	for i := range b {
		b[i] = byte(i)
	}
	return b[:64], b[64:96], b[96:112], b[112:144], hex.EncodeToString(b[144:])
}

func enrollIndependent(bundle, rn, nonce, verifier []byte, vault string) []byte {
	v, _ := hex.DecodeString(vault)
	ikm := append([]byte{}, bundle...)
	ikm = append(ikm, rn...)
	ikm = append(ikm, nonce...)
	ikm = append(ikm, verifier...)
	ikm = append(ikm, v...)
	out := make([]byte, 32)
	if _, err := io.ReadFull(xhkdf.New(sha256.New, ikm, []byte("lionkey-sas-v1"), []byte("lionkey-sas-v1/full")), out); err != nil {
		panic(err)
	}
	return out
}

func TestEnrollCommitExact(t *testing.T) {
	bundle, rn, _, _, _ := enrollTestInputs()
	got, err := EnrollCommit(bundle, rn)
	if err != nil {
		t.Fatal(err)
	}
	input := append(append(append([]byte{}, bundle...), rn...), []byte("lionkey-enroll-v1")...)
	want := sha256.Sum256(input)
	if !bytes.Equal(got, want[:]) {
		t.Fatalf("commit: %x != %x", got, want)
	}
	combined, err := PKBundle(bundle[:32], bundle[32:])
	if err != nil || !bytes.Equal(combined, bundle) {
		t.Fatalf("bundle: %x %v", combined, err)
	}
}

func TestEnrollInputSizes(t *testing.T) {
	bundle, rn, nonce, verifier, vault := enrollTestInputs()
	for _, n := range []int{0, 31, 33} {
		if _, err := PKBundle(make([]byte, n), make([]byte, 32)); !errors.Is(err, errInput) {
			t.Fatal("enc size", n, err)
		}
		if _, err := PKBundle(make([]byte, 32), make([]byte, n)); !errors.Is(err, errInput) {
			t.Fatal("sign size", n, err)
		}
	}
	for _, n := range []int{0, 63, 65} {
		if _, err := EnrollCommit(make([]byte, n), rn); !errors.Is(err, errInput) {
			t.Fatal("bundle size", n, err)
		}
	}
	for _, n := range []int{0, 31, 33} {
		if _, err := EnrollCommit(bundle, make([]byte, n)); !errors.Is(err, errInput) {
			t.Fatal("rn size", n, err)
		}
	}
	cases := []struct {
		b, r, n, v []byte
		id         string
	}{
		{bundle[:63], rn, nonce, verifier, vault}, {append(append([]byte{}, bundle...), 0), rn, nonce, verifier, vault},
		{bundle, rn[:31], nonce, verifier, vault}, {bundle, append(append([]byte{}, rn...), 0), nonce, verifier, vault},
		{bundle, rn, nonce[:15], verifier, vault}, {bundle, rn, append(append([]byte{}, nonce...), 0), verifier, vault},
		{bundle, rn, nonce, verifier[:31], vault}, {bundle, rn, nonce, append(append([]byte{}, verifier...), 0), vault},
		{bundle, rn, nonce, verifier, strings.ToUpper(vault)}, {bundle, rn, nonce, verifier, vault[:63]},
	}
	for _, c := range cases {
		if _, _, _, err := EnrollSAS(c.b, c.r, c.n, c.v, c.id); !errors.Is(err, errInput) {
			t.Fatal("SAS size/id", err)
		}
	}
}

func TestEnrollSASMatchesIndependentHKDF(t *testing.T) {
	b, r, n, v, id := enrollTestInputs()
	got, _, _, err := EnrollSAS(b, r, n, v, id)
	if err != nil || !bytes.Equal(got, enrollIndependent(b, r, n, v, id)) {
		t.Fatalf("HKDF mismatch: %x %v", got, err)
	}
}

func TestEnrollSASBindsEveryInput(t *testing.T) {
	b, r, n, v, id := enrollTestInputs()
	_, want, _, err := EnrollSAS(b, r, n, v, id)
	if err != nil {
		t.Fatal(err)
	}
	for i := range 5 {
		bc, rc, nc, vc := bytes.Clone(b), bytes.Clone(r), bytes.Clone(n), bytes.Clone(v)
		ids, _ := hex.DecodeString(id)
		switch i {
		case 0:
			bc[0] ^= 1
		case 1:
			rc[0] ^= 1
		case 2:
			nc[0] ^= 1
		case 3:
			vc[0] ^= 1
		case 4:
			ids[0] ^= 1
		}
		_, got, _, err := EnrollSAS(bc, rc, nc, vc, hex.EncodeToString(ids))
		if err != nil || reflect.DeepEqual(got, want) {
			t.Fatalf("input %d: %v %v", i, got, err)
		}
	}
}

func TestConfirmUsesSecondBlock(t *testing.T) {
	b, r, n, v, id := enrollTestInputs()
	full, sas, confirm, err := EnrollSAS(b, r, n, v, id)
	if err != nil {
		t.Fatal(err)
	}
	ws, _ := Words(full[:8], 4)
	wc, _ := Words(full[8:16], 3)
	if !reflect.DeepEqual(sas, ws) || !reflect.DeepEqual(confirm, wc) {
		t.Fatal("wrong word blocks")
	}
}

func TestEnrollFixedVector(t *testing.T) {
	b, r, n, v, id := enrollTestInputs()
	full, sas, confirm, err := EnrollSAS(b, r, n, v, id)
	if err != nil {
		t.Fatal(err)
	}
	commit, err := EnrollCommit(b, r)
	if err != nil {
		t.Fatal(err)
	}
	input := append(append(append([]byte{}, b...), r...), []byte("lionkey-enroll-v1")...)
	independentCommit := sha256.Sum256(input)
	if !bytes.Equal(full, enrollIndependent(b, r, n, v, id)) || !bytes.Equal(commit, independentCommit[:]) {
		t.Fatal("independent calculation mismatch")
	}
	if fixedFullHex == "TODO-REVIEWER" || fixedSAS == "TODO-REVIEWER" || fixedConfirm == "TODO-REVIEWER" || fixedCommitHex == "TODO-REVIEWER" {
		t.Fatalf("fill fixed values: full=%x sas=%q confirm=%q commit=%x", full, JoinWords(sas), JoinWords(confirm), commit)
	}
	if hex.EncodeToString(full) != fixedFullHex || JoinWords(sas) != fixedSAS || JoinWords(confirm) != fixedConfirm || hex.EncodeToString(commit) != fixedCommitHex {
		t.Fatal("fixed vector mismatch")
	}
}

type enrollFieldRow struct {
	Field string `json:"field"`
	Value string `json:"value"`
	GoOK  bool   `json:"go_ok"`
}

func enrollValidate(field, value string) bool {
	switch field {
	case "commit":
		return ValidCommitHex(value)
	case "vault_id":
		return ValidVaultIDHex(value)
	case "nonce_m":
		return ValidNonceM(value)
	case "r_n":
		return ValidRN(value)
	}
	return false
}
func enrollFieldSamples() map[string][]string {
	b, r, n, _, id := enrollTestInputs()
	c, _ := EnrollCommit(b, r)
	commit := hex.EncodeToString(c)
	nonce := EncodeBase64(n)
	rn := EncodeBase64(r)
	return map[string][]string{
		"commit":   {commit, strings.Repeat("0", 64), strings.ToUpper(commit), commit[:63], commit + "0", strings.Repeat("g", 64), ""},
		"vault_id": {id, strings.Repeat("0", 64), strings.ToUpper(id), id[:63], id + "0", strings.Repeat("g", 64), ""},
		"nonce_m":  {nonce, EncodeBase64(make([]byte, 16)), strings.Repeat("A", 21) + "B", nonce + "=", "+" + nonce[1:], "/" + nonce[1:], nonce + "\n", ""},
		"r_n":      {rn, EncodeBase64(make([]byte, 32)), strings.Repeat("A", 42) + "B", rn + "=", "+" + rn[1:], "/" + rn[1:], rn + "\n", ""},
	}
}
func TestEnrollNegativeVectors(t *testing.T) {
	for field, values := range enrollFieldSamples() {
		for i, value := range values {
			if got := enrollValidate(field, value); got != (i < 2) {
				t.Errorf("%s %q: %v", field, value, got)
			}
		}
	}
	want := []string{Word(1), Word(2), Word(3), Word(4)}
	for _, s := range []string{JoinWords(want[:3]), JoinWords(append(append([]string{}, want...), Word(5))), "notaword-" + JoinWords(want[1:]), JoinWords([]string{want[1], want[0], want[2], want[3]})} {
		if CheckEnrollWords(s, want) {
			t.Errorf("accepted %q", s)
		}
	}
	if !CheckEnrollWords(strings.ToUpper(strings.Join(want, " ")), want) || CheckEnrollWords("", nil) || CheckEnrollWords("notaword", []string{"notaword"}) || CheckEnrollWords("", make([]string, 7)) {
		t.Fatal("word validation")
	}
}

func FuzzCheckEnrollWords(f *testing.F) {
	for _, s := range []string{"", "notaword", "notaword-" + JoinWords([]string{Word(0), Word(0), Word(0)}), JoinWords([]string{Word(0), Word(0), Word(0), Word(0)}), JoinWords([]string{Word(0), Word(1), Word(2)}), JoinWords([]string{Word(0), Word(1), Word(2), Word(3)}), JoinWords([]string{Word(1), Word(0), Word(2), Word(3)}), JoinWords([]string{Word(0), Word(1), Word(2), Word(3), Word(4)})} {
		f.Add(s, uint64(0), uint8(3))
	}
	f.Fuzz(func(t *testing.T, typed string, seed uint64, n uint8) {
		var b [8]byte
		binary.BigEndian.PutUint64(b[:], seed)
		want, err := Words(b[:], int(n%6)+1)
		if err != nil {
			t.Fatal(err)
		}
		for k := 1; k <= 6; k++ {
			if parsed, err := ParseWords(typed, k); err == nil {
				again, err := ParseWords(JoinWords(parsed), k)
				if err != nil || !reflect.DeepEqual(parsed, again) {
					t.Fatal("word round trip")
				}
			}
		}
		if CheckEnrollWords(typed, want) {
			parsed, err := ParseWords(typed, len(want))
			if err != nil || !reflect.DeepEqual(parsed, want) {
				t.Fatal("accepted mismatch")
			}
		}
	})
}
func FuzzEnrollFieldValidators(f *testing.F) {
	for _, values := range enrollFieldSamples() {
		for _, s := range values {
			f.Add(s)
		}
	}
	f.Fuzz(func(t *testing.T, s string) {
		for _, field := range []string{"commit", "vault_id", "nonce_m", "r_n"} {
			if !enrollValidate(field, s) {
				continue
			}
			if field == "commit" || field == "vault_id" {
				b, err := hex.DecodeString(s)
				if err != nil || len(b) != 32 || hex.EncodeToString(b) != s {
					t.Fatal("hex round trip")
				}
			} else {
				b, err := DecodeBase64(s)
				size := 32
				if field == "nonce_m" {
					size = 16
				}
				if err != nil || len(b) != size || EncodeBase64(b) != s {
					t.Fatal("base64 round trip")
				}
			}
		}
	})
}
func TestWriteEnrollFieldCorpus(t *testing.T) {
	if os.Getenv("LIONKEY_WRITE_VECTORS") != "1" {
		t.Skip("vector generation disabled")
	}
	samples := enrollFieldSamples()
	rows := make([]enrollFieldRow, 0)
	rng := rand.New(rand.NewSource(20261118))
	for _, field := range []string{"commit", "nonce_m", "r_n", "vault_id"} {
		values := append([]string{}, samples[field]...)
		base := samples[field][0]
		alphabet := "0123456789abcdefABCDEF-_+/= !"
		for i := 0; i < 100; i++ {
			switch i % 3 {
			case 0:
				pos := rng.Intn(len(base))
				value := []byte(base)
				value[pos] = alphabet[rng.Intn(len(alphabet))]
				values = append(values, string(value))
			case 1:
				values = append(values, base[:rng.Intn(len(base))])
			case 2:
				values = append(values, base+string(alphabet[rng.Intn(len(alphabet))]))
			}
		}
		seen := map[string]bool{}
		for _, value := range values {
			if !seen[value] {
				seen[value] = true
				rows = append(rows, enrollFieldRow{field, value, enrollValidate(field, value)})
			}
		}
	}
	sort.Slice(rows, func(i, j int) bool {
		if rows[i].Field != rows[j].Field {
			return rows[i].Field < rows[j].Field
		}
		return rows[i].Value < rows[j].Value
	})
	data, err := json.MarshalIndent(rows, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	data = append(data, '\n')
	if err := os.WriteFile("testdata/enroll-fields-corpus.json", data, 0644); err != nil {
		t.Fatal(err)
	}
}
