package core

import (
	"crypto/sha256"
	_ "embed"
	"encoding/binary"
	"errors"
	"strings"
)

//go:embed eff_short_wordlist_1.txt
var effShortRaw string

// WordCount is the number of words in the list.
const WordCount = 1296

// wordReplacements maps original words to replacements applied at load time.
// The list contains "yo-yo" (index 1285), which is ambiguous when words are
// joined with "-" in signed texts (JoinWords/ParseWords would split it into
// "yo" and "yo"). It is therefore replaced by "yolk", which is not otherwise
// present in the list. This is the only deviation from the raw file.
var wordReplacements = map[string]string{"yo-yo": "yolk"}

var wordList []string        // index -> word, len WordCount
var wordIndex map[string]int // word -> index

func isLowerWord(w string) bool {
	if len(w) == 0 {
		return false
	}
	for i := 0; i < len(w); i++ {
		if w[i] < 'a' || w[i] > 'z' {
			return false
		}
	}
	return true
}

func init() {
	lines := strings.Split(effShortRaw, "\n")
	if n := len(lines); n == 0 || lines[n-1] != "" {
		panic("core: wordlist does not end with a newline")
	}
	lines = lines[:len(lines)-1] // drop the empty string after the final "\n"
	wordList = make([]string, 0, len(lines))
	wordIndex = make(map[string]int, len(lines))
	for _, line := range lines {
		parts := strings.Split(line, "\t")
		if len(parts) != 2 {
			panic("core: wordlist line is not exactly two tab-separated fields: " + line)
		}
		w := parts[1]
		if repl, ok := wordReplacements[w]; ok {
			w = repl
		}
		if !isLowerWord(w) {
			panic("core: invalid word in wordlist: " + w)
		}
		if _, dup := wordIndex[w]; dup {
			panic("core: duplicate word in wordlist: " + w)
		}
		wordIndex[w] = len(wordList)
		wordList = append(wordList, w)
	}
	if len(wordList) != WordCount {
		panic("core: wordlist has wrong length")
	}
}

// Word returns the word at index i, or "" if i is out of range.
func Word(i int) string {
	if i < 0 || i >= WordCount {
		return ""
	}
	return wordList[i]
}

// Words derives n words from the first 8 bytes of b using big-endian base-1296
// arithmetic.
func Words(b []byte, n int) ([]string, error) {
	if n < 1 || n > 6 {
		return nil, errors.New("core: word count must be between 1 and 6")
	}
	if len(b) < 8 {
		return nil, errors.New("core: need at least 8 bytes")
	}
	v := binary.BigEndian.Uint64(b[0:8])
	w := make([]string, n)
	for i := 0; i < n; i++ {
		w[i] = wordList[v%WordCount]
		v /= WordCount
	}
	return w, nil
}

// JoinWords joins words with "-".
func JoinWords(w []string) string {
	return strings.Join(w, "-")
}

// ParseWords parses a case-insensitive, separator-flexible word string into
// exactly n words.
func ParseWords(s string, n int) ([]string, error) {
	if n < 1 {
		return nil, errors.New("core: word count must be at least 1")
	}
	s = strings.ToLower(s)
	r := strings.NewReplacer("-", " ", ",", " ", "，", " ", "、", " ", "\t", " ")
	s = r.Replace(s)
	fields := strings.Fields(s)
	if len(fields) != n {
		return nil, errors.New("core: wrong number of words")
	}
	for _, f := range fields {
		if _, ok := wordIndex[f]; !ok {
			return nil, errors.New("core: unknown word: " + f)
		}
	}
	return fields, nil
}

// MachineWords derives 4 human-readable words that identify a machine from its
// public keys. Note the order: signPub comes before encPub in the hash input.
func MachineWords(encPub, signPub []byte) ([]string, error) {
	if len(encPub) != 32 {
		return nil, errors.New("core: encPub must be 32 bytes")
	}
	if len(signPub) != 32 {
		return nil, errors.New("core: signPub must be 32 bytes")
	}
	in := make([]byte, 0, len("lionkey-machine-words-v1")+len(signPub)+len(encPub))
	in = append(in, "lionkey-machine-words-v1"...)
	in = append(in, signPub...)
	in = append(in, encPub...)
	h := sha256.Sum256(in)
	return Words(h[:8], 4)
}
