package core

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"strings"
	"testing"
	"unicode/utf8"
)

// TestPasswordFloorListPinned pins the embedded password list by hash and line count.
func TestPasswordFloorListPinned(t *testing.T) {
	zr, err := gzip.NewReader(bytes.NewReader(pwfloorTopGz))
	if err != nil {
		t.Fatalf("gunzip: %v", err)
	}
	data, err := io.ReadAll(zr)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	sum := sha256.Sum256(data)
	got := hex.EncodeToString(sum[:])
	want := "07f876a616f08fb2cc5c3e0ce04e4a6d1123380580472b0997baebc4e8226977"
	if got != want {
		t.Fatalf("list hash mismatch: got %s", got)
	}
	if !bytes.HasSuffix(data, []byte("\n")) {
		t.Fatal("list not newline-terminated")
	}
	if n := len(strings.Split(string(data), "\n")) - 1; n != 100000 {
		t.Fatalf("line count = %d, want 100000", n)
	}
}

// TestPasswordFloorRejects checks that unacceptable passwords return the exact sentinel without leaking the password.
func TestPasswordFloorRejects(t *testing.T) {
	cases := []struct {
		pw   string
		want error
	}{
		{"password123!", ErrPasswordCommon},
		{"iloveyou2026", ErrPasswordCommon},
		{"lionkey-rocks-1", ErrPasswordContains},
		{"My LionKey vault 2026", ErrPasswordContains},
		{"aaaaaaaaaaaa", ErrPasswordPattern},
		{"1234567890", ErrPasswordPattern},
		{"qwertyuiop", ErrPasswordPattern},
		{"0987654321", ErrPasswordPattern},
		{"abc12", ErrPasswordShort},
		{"短密碼九個字而已啊", ErrPasswordShort},
		{"abc\u0000defghijk", ErrPasswordInvalid},
		{"abc\u0085defghijk", ErrPasswordInvalid},
		{string([]byte{0xff, 'a', 'b', 'c', 'd', 'e', 'f', 'g', 'h', 'i', 'j'}), ErrPasswordInvalid},
	}
	for _, c := range cases {
		err := PasswordFloor(c.pw, nil)
		if !errors.Is(err, c.want) {
			t.Errorf("PasswordFloor(%q) = %v, want %v", c.pw, err, c.want)
			continue
		}
		if err != nil && strings.Contains(err.Error(), c.pw) {
			t.Errorf("error leaks password: %q", err.Error())
		}
	}
	if err := PasswordFloor("anna-macbook-pro-x", []string{"Anna-MacBook-Pro"}); !errors.Is(err, ErrPasswordContains) {
		t.Errorf("machine-name case: err = %v, want ErrPasswordContains", err)
	}
}

// TestPasswordFloorAccepts checks that good passwords pass despite short forbidden words.
func TestPasswordFloorAccepts(t *testing.T) {
	for _, pw := range []string{"藍色 河馬 吃 西瓜", "correct horse battery", "tangerine-oboe-glacier"} {
		if err := PasswordFloor(pw, []string{"Mac", "a"}); err != nil {
			t.Errorf("PasswordFloor(%q) = %v, want nil", pw, err)
		}
	}
}

// TestPasswordFloorNFC checks that rune count is taken after NFC normalization.
func TestPasswordFloorNFC(t *testing.T) {
	decomposed := "cafe\u0301cafe\u0301x"
	if n := utf8.RuneCountInString(decomposed); n < 10 {
		t.Fatalf("precondition: NFD form has %d runes", n)
	}
	if err := PasswordFloor(decomposed, nil); !errors.Is(err, ErrPasswordShort) {
		t.Errorf("err = %v, want ErrPasswordShort", err)
	}
}

// TestPasswordFloorOrder checks that pattern and forbidden checks precede the common check.
func TestPasswordFloorOrder(t *testing.T) {
	if err := PasswordFloor("lionkeylionkey", nil); !errors.Is(err, ErrPasswordContains) {
		t.Errorf("err = %v, want ErrPasswordContains", err)
	}
	if err := PasswordFloor("aaaaaaaaaaaaaaaa", nil); !errors.Is(err, ErrPasswordPattern) {
		t.Errorf("err = %v, want ErrPasswordPattern", err)
	}
}
