package core

import (
	"bytes"
	"compress/gzip"
	_ "embed"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"
)

//go:embed pwfloor_top.txt.gz
var pwfloorTopGz []byte

// Sentinels returned by PasswordFloor.
var (
	ErrPasswordInvalid  = errors.New("core: password is not valid text")
	ErrPasswordShort    = errors.New("core: password is too short")
	ErrPasswordCommon   = errors.New("core: password is too common")
	ErrPasswordContains = errors.New("core: password contains a forbidden word")
	ErrPasswordPattern  = errors.New("core: password is a simple pattern")
)

// PasswordMinRunes is the minimum number of runes for a recovery-card password.
const PasswordMinRunes = 10

var (
	pwfloorOnce sync.Once
	pwfloorMap  map[string]struct{}
	pwfloorErr  error
)

// PasswordFloor reports whether pw is acceptable as a recovery-card password (nil) or why not.
// forbidden holds context words (machine name, vault label); "lionkey" is always forbidden.
func PasswordFloor(pw string, forbidden []string) error {
	if !utf8.ValidString(pw) {
		return ErrPasswordInvalid
	}
	for _, r := range pw {
		if unicode.IsControl(r) {
			return ErrPasswordInvalid
		}
	}
	p := norm.NFC.String(pw)
	if utf8.RuneCountInString(p) < PasswordMinRunes {
		return ErrPasswordShort
	}
	l := strings.ToLower(p)
	if allSameRune(l) {
		return ErrPasswordPattern
	}
	for _, run := range pwfloorRuns {
		if strings.Contains(run, l) || strings.Contains(pwfloorRev(run), l) {
			return ErrPasswordPattern
		}
	}
	words := append([]string{"lionkey"}, forbidden...)
	for _, w := range words {
		fw := strings.ToLower(norm.NFC.String(strings.TrimSpace(w)))
		if utf8.RuneCountInString(fw) < 4 {
			continue
		}
		if strings.Contains(l, fw) {
			return ErrPasswordContains
		}
	}
	common, err := commonPasswords()
	if err != nil {
		return fmt.Errorf("core: password list: %w", err)
	}
	if _, ok := common[l]; ok {
		return ErrPasswordCommon
	}
	core := stripNonLetters(l)
	if core != "" {
		if _, ok := common[core]; ok {
			return ErrPasswordCommon
		}
	}
	return nil
}

// pwfloorRuns are keyboard/alphabet run strings whose substrings are simple patterns.
var pwfloorRuns = []string{
	"01234567890",
	"abcdefghijklmnopqrstuvwxyz",
	"`1234567890-=",
	"qwertyuiop[]\\",
	"asdfghjkl;'",
	"zxcvbnm,./",
	"1qaz2wsx3edc4rfv5tgb6yhn7ujm8ik,9ol.0p;/",
}

// pwfloorRev returns s reversed by rune.
func pwfloorRev(s string) string {
	r := []rune(s)
	for i, j := 0, len(r)-1; i < j; i, j = i+1, j-1 {
		r[i], r[j] = r[j], r[i]
	}
	return string(r)
}

// allSameRune reports whether every rune in s is identical (s non-empty).
func allSameRune(s string) bool {
	first := true
	var prev rune
	for _, r := range s {
		if first {
			prev = r
			first = false
		} else if r != prev {
			return false
		}
	}
	return true
}

// stripNonLetters removes leading and trailing runes that are not letters.
func stripNonLetters(s string) string {
	return strings.TrimFunc(s, func(r rune) bool { return !unicode.IsLetter(r) })
}

// commonPasswords returns the lowercased set of the embedded list (decoded once with sync.Once).
func commonPasswords() (map[string]struct{}, error) {
	pwfloorOnce.Do(func() {
		zr, err := gzip.NewReader(bytes.NewReader(pwfloorTopGz))
		if err != nil {
			pwfloorErr = err
			return
		}
		data, err := io.ReadAll(zr)
		if err != nil {
			pwfloorErr = err
			return
		}
		m := make(map[string]struct{})
		for _, line := range strings.Split(string(data), "\n") {
			line = strings.ToLower(line)
			if line != "" {
				m[line] = struct{}{}
			}
		}
		pwfloorMap = m
	})
	return pwfloorMap, pwfloorErr
}
