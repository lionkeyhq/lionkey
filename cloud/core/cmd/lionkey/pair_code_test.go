package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"

	"lionkey.com.tw/core/client"
)

func TestPairCodeVectors(t *testing.T) {
	for _, v := range []struct{ input, code, hash string }{
		{" abcd-efgh ", "ABCDEFGH", "1ea458fdafdc74504d98fb5640633f018b37ad299c4e6a8bd70b1c82b44ebb9a"},
		{"0O1IL000", "00111000", "728c0820d1c740a3ef8833fbe26de5359f55d11ae75bcee8eb90e424abc87771"},
	} {
		code, ok := normalizePairCode(v.input)
		if !ok || code != v.code {
			t.Fatalf("normalize %q = %q, %v", v.input, code, ok)
		}
		hash := sha256.Sum256([]byte("lionkey-pair-code-v1\n" + code))
		if fmt.Sprintf("%x", hash) != v.hash {
			t.Fatalf("hash mismatch for %q", v.input)
		}
	}
	for _, input := range []string{"", "ABCDEFG", "ABCDEFGU", "ABCDEFGHH", "ß000000"} {
		if _, ok := normalizePairCode(input); ok {
			t.Fatalf("accepted %q", input)
		}
	}
}

func TestPairCodeEnrollmentProofMessage(t *testing.T) {
	got := client.EnrollmentMessageV3("name", "enc", "sign", 123, "ABCDEFGH", "commit")
	if got != "lk3/enroll|machine|name|enc|sign|123|ABCDEFGH|commit" {
		t.Fatalf("message: %q", got)
	}
}

func TestSetupPairCodeFlag(t *testing.T) {
	h := newJoinHarness(t, "ok", true)
	usePrompter(t, h.p)
	old := joinV3
	defer func() { joinV3 = old }()
	stop := errors.New("join reached")
	var got string
	joinV3 = func(_ context.Context, _, _, _ string, _ bool, code string, _ io.Writer, _ setupDeps, _ humanPrompter) error {
		got = code
		return stop
	}
	deps, _ := testSetupDeps(t.TempDir())
	var out bytes.Buffer
	err := runSetupWith(context.Background(), []string{"--api", h.s.url(), "--pair-code", "abcd-efgh"}, strings.NewReader(""), &out, deps)
	if !errors.Is(err, stop) || got != "abcd-efgh" {
		t.Fatalf("pair-code = %q, error = %v", got, err)
	}
	if err := runSetupWith(context.Background(), []string{"--ceremony", "abcd-efgh"}, strings.NewReader(""), &out, deps); err == nil {
		t.Fatal("accepted old flag")
	}
}
