package core

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"math/big"
	"math/rand/v2"
	"strings"
	"testing"
)

const effShortSHA256 = "8f5ca830b8bffb6fe39c9736c024a00a6a6411adb3f83a9be8bfeeb6e067ae69"
const effFirstWord = "acid"
const effLastWord = "zoom"

func wordsEqual(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func bigWords(b []byte, n int) []string {
	v := new(big.Int).SetBytes(b)
	base := big.NewInt(WordCount)
	q := new(big.Int)
	r := new(big.Int)
	out := make([]string, n)
	for i := 0; i < n; i++ {
		q.DivMod(v, base, r)
		out[i] = Word(int(r.Int64()))
		v.Set(q)
	}
	return out
}

func TestWordListShape(t *testing.T) {
	sum := sha256.Sum256([]byte(effShortRaw))
	got := hex.EncodeToString(sum[:])
	if got != effShortSHA256 {
		t.Fatalf("wordlist sha256 = %s, want %s", got, effShortSHA256)
	}
	if len(wordList) != WordCount {
		t.Fatalf("len(wordList) = %d, want %d", len(wordList), WordCount)
	}
	if WordCount != 1296 {
		t.Fatalf("WordCount = %d, want 1296", WordCount)
	}
	if Word(0) != effFirstWord {
		t.Fatalf("Word(0) = %q, want %q", Word(0), effFirstWord)
	}
	if Word(1) != "acorn" {
		t.Fatalf("Word(1) = %q, want acorn", Word(1))
	}
	if Word(1295) != effLastWord {
		t.Fatalf("Word(1295) = %q, want %q", Word(1295), effLastWord)
	}
	if Word(1285) != "yolk" {
		t.Fatalf("Word(1285) = %q, want yolk (replacing yo-yo)", Word(1285))
	}
	if Word(1288) != "yoyo" {
		t.Fatalf("Word(1288) = %q, want yoyo", Word(1288))
	}
	if Word(-1) != "" {
		t.Fatalf("Word(-1) = %q, want empty", Word(-1))
	}
	if Word(1296) != "" {
		t.Fatalf("Word(1296) = %q, want empty", Word(1296))
	}
	seen := make(map[string]bool, WordCount)
	for i := 0; i < WordCount; i++ {
		w := Word(i)
		if strings.Contains(w, "-") {
			t.Fatalf("word %d contains a hyphen: %q", i, w)
		}
		if seen[w] {
			t.Fatalf("duplicate word %q at index %d", w, i)
		}
		seen[w] = true
		if idx, ok := wordIndex[w]; !ok || idx != i {
			t.Fatalf("wordIndex[%q] = (%d,%v), want (%d,true)", w, idx, ok, i)
		}
	}
}

func TestWordsArithmetic(t *testing.T) {
	// 8 zero bytes, n=4.
	w, err := Words(make([]byte, 8), 4)
	if err != nil {
		t.Fatalf("Words(zeros,4): %v", err)
	}
	if !wordsEqual(w, []string{Word(0), Word(0), Word(0), Word(0)}) {
		t.Fatalf("Words(zeros,4) = %v", w)
	}

	// 1297 big-endian: 1297 = 1*1296 + 1.
	b1297 := []byte{0, 0, 0, 0, 0, 0, 0x05, 0x11}
	w, err = Words(b1297, 4)
	if err != nil {
		t.Fatalf("Words(1297,4): %v", err)
	}
	if !wordsEqual(w, []string{Word(1), Word(1), Word(0), Word(0)}) {
		t.Fatalf("Words(1297,4) = %v", w)
	}

	// {0,0,0,0,0,0,0,1}.
	w, err = Words([]byte{0, 0, 0, 0, 0, 0, 0, 1}, 4)
	if err != nil {
		t.Fatalf("Words(1,4): %v", err)
	}
	if !wordsEqual(w, []string{Word(1), Word(0), Word(0), Word(0)}) {
		t.Fatalf("Words(1,4) = %v", w)
	}

	// {1,0,...} with n=6, computed with math/big.
	b1 := []byte{1, 0, 0, 0, 0, 0, 0, 0}
	w, err = Words(b1, 6)
	if err != nil {
		t.Fatalf("Words(b1,6): %v", err)
	}
	if !wordsEqual(w, bigWords(b1, 6)) {
		t.Fatalf("Words(b1,6) = %v, want %v", w, bigWords(b1, 6))
	}

	// 200 random inputs with n=6.
	rng := rand.New(rand.NewPCG(1, 2))
	for i := 0; i < 200; i++ {
		var b [8]byte
		for j := range b {
			b[j] = byte(rng.IntN(256))
		}
		got, err := Words(b[:], 6)
		if err != nil {
			t.Fatalf("random input %d: %v", i, err)
		}
		want := bigWords(b[:], 6)
		if !wordsEqual(got, want) {
			t.Fatalf("random input %d (%x): got %v, want %v", i, b[:], got, want)
		}
	}

	// Extra trailing bytes are ignored.
	b8 := []byte{0xde, 0xad, 0xbe, 0xef, 0, 1, 2, 3}
	withTrail := append(append([]byte{}, b8...), bytes.Repeat([]byte{0xff}, 5)...)
	wA, errA := Words(b8, 4)
	wB, errB := Words(withTrail, 4)
	if errA != nil || errB != nil {
		t.Fatalf("trailing bytes: %v %v", errA, errB)
	}
	if !wordsEqual(wA, wB) {
		t.Fatalf("trailing bytes changed result: %v vs %v", wA, wB)
	}

	// Errors.
	if _, err := Words(make([]byte, 8), 0); err == nil {
		t.Fatalf("Words(...,0) should error")
	}
	if _, err := Words(make([]byte, 8), 7); err == nil {
		t.Fatalf("Words(...,7) should error")
	}
	if _, err := Words(make([]byte, 7), 4); err == nil {
		t.Fatalf("Words(short,4) should error")
	}

	// Big-endian check.
	wBE, err := Words([]byte{0, 0, 0, 0, 0, 0, 0, 2}, 4)
	if err != nil {
		t.Fatalf("Words(2,4): %v", err)
	}
	if wBE[0] != Word(2) {
		t.Fatalf("little value first word = %q, want %q", wBE[0], Word(2))
	}
	wFront, err := Words([]byte{2, 0, 0, 0, 0, 0, 0, 0}, 4)
	if err != nil {
		t.Fatalf("Words(2<<56,4): %v", err)
	}
	// 2<<56 mod 1296.
	v := new(big.Int).Lsh(big.NewInt(2), 56)
	base := big.NewInt(WordCount)
	r := new(big.Int)
	v.Mod(v, base) // note: for the check we want DivMod semantics
	v2 := new(big.Int).Lsh(big.NewInt(2), 56)
	q := new(big.Int)
	q.DivMod(v2, base, r)
	expected := Word(int(r.Int64()))
	if wFront[0] != expected {
		t.Fatalf("2<<56 first word = %q, want %q (2<<56 mod 1296 = %d)", wFront[0], expected, r.Int64())
	}
	if wFront[0] == Word(2) {
		t.Fatalf("2<<56 unexpectedly gave Word(2)")
	}
}

func TestParseWords(t *testing.T) {
	// Round trip.
	b := []byte{0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf0}
	w, err := Words(b, 4)
	if err != nil {
		t.Fatalf("Words: %v", err)
	}
	joined := JoinWords(w)
	parsed, err := ParseWords(joined, 4)
	if err != nil {
		t.Fatalf("ParseWords(%q): %v", joined, err)
	}
	if !wordsEqual(parsed, w) {
		t.Fatalf("round trip: %v vs %v", parsed, w)
	}

	// Case-insensitivity.
	parsed, err = ParseWords("Acid-ACORN zoom yolk", 4)
	if err != nil {
		t.Fatalf("ParseWords mixed case: %v", err)
	}
	if !wordsEqual(parsed, []string{"acid", "acorn", "zoom", "yolk"}) {
		t.Fatalf("mixed case = %v", parsed)
	}

	// Separators.
	for _, s := range []string{"acid,acorn，zoom、yolk", "acid\tacorn  zoom - yolk"} {
		parsed, err = ParseWords(s, 4)
		if err != nil {
			t.Fatalf("ParseWords(%q): %v", s, err)
		}
		if !wordsEqual(parsed, []string{"acid", "acorn", "zoom", "yolk"}) {
			t.Fatalf("separators: %q -> %v", s, parsed)
		}
	}

	// Errors.
	bad := []struct {
		s string
		n int
	}{
		{"acid acorn zoom", 4},
		{"acid acorn zoom yolk yoyo", 4},
		{"acidd acorn zoom yolk", 4},
		{"yo-yo", 1},
		{"", 4},
		{"acid", 0},
	}
	for _, c := range bad {
		if _, err := ParseWords(c.s, c.n); err == nil {
			t.Fatalf("ParseWords(%q, %d) should error", c.s, c.n)
		}
	}

	if got := JoinWords([]string{"a", "b"}); got != "a-b" {
		t.Fatalf("JoinWords = %q, want a-b", got)
	}
}

func TestMachineWordsDomain(t *testing.T) {
	enc := bytes.Repeat([]byte{1}, 32)
	sig := bytes.Repeat([]byte{2}, 32)
	got, err := MachineWords(enc, sig)
	if err != nil {
		t.Fatalf("MachineWords: %v", err)
	}
	h := sha256.Sum256(append(append([]byte("lionkey-machine-words-v1"), sig...), enc...))
	want, err := Words(h[:8], 4)
	if err != nil {
		t.Fatalf("Words: %v", err)
	}
	if !wordsEqual(got, want) {
		t.Fatalf("MachineWords = %v, want %v", got, want)
	}

	// Swapping arguments must change the result.
	swapped, err := MachineWords(sig, enc)
	if err != nil {
		t.Fatalf("MachineWords swapped: %v", err)
	}
	if wordsEqual(swapped, got) {
		t.Fatalf("swapping encPub/signPub gave the same words %v", got)
	}

	// Without the domain prefix.
	hNoDomain := sha256.Sum256(append(append([]byte{}, sig...), enc...))
	noDomain, err := Words(hNoDomain[:8], 4)
	if err != nil {
		t.Fatalf("Words noDomain: %v", err)
	}
	if wordsEqual(noDomain, got) {
		t.Fatalf("missing domain prefix gave the same words %v", got)
	}

	// Length checks.
	if _, err := MachineWords(bytes.Repeat([]byte{1}, 31), sig); err == nil {
		t.Fatalf("len 31 encPub should error")
	}
	if _, err := MachineWords(enc, bytes.Repeat([]byte{2}, 33)); err == nil {
		t.Fatalf("len 33 signPub should error")
	}

	// Shape.
	if len(got) != 4 {
		t.Fatalf("len = %d, want 4", len(got))
	}
	for _, w := range got {
		if _, ok := wordIndex[w]; !ok {
			t.Fatalf("word %q not in wordIndex", w)
		}
	}
}
