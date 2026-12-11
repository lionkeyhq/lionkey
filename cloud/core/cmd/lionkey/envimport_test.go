package main

import (
	"bytes"
	"errors"
	"reflect"
	"regexp"
	"strings"
	"testing"
)

// quoteCase is one single-line .env input for the quoting table.
type quoteCase struct {
	in      string
	name    string
	want    string
	wantBad bool
}

// quoteTable holds the single-line cases shared by TestDotenvQuoting and the fuzz seeds.
var quoteTable = []quoteCase{
	{in: "A=1", name: "A", want: "1"},
	{in: "export A=1", name: "A", want: "1"},
	{in: "export\tA=1", name: "A", want: "1"},
	{in: "  A = 1  ", name: "A", want: "1"},
	{in: "A='x # y'", name: "A", want: "x # y"},
	{in: "A='it''s'", wantBad: true},
	{in: "A=\"a\\nb\\t\\\"c\\\"\\\\\"", name: "A", want: "a\nb\t\"c\"\\"},
	{in: "A=\"\\r\"", wantBad: true},
	{in: "A=\"x", wantBad: true},
	{in: "A='x", wantBad: true},
	{in: "A=x # comment", name: "A", want: "x"},
	{in: "A=x#y", name: "A", want: "x#y"},
	{in: "A= #note", name: "A", want: ""},
	{in: "A=", name: "A", want: ""},
	{in: "A=#x", name: "A", want: "#x"},
	{in: "A=  spaced  value  ", name: "A", want: "spaced  value"},
	{in: "1A=x", wantBad: true},
	{in: "A-B=x", wantBad: true},
	{in: "A", wantBad: true},
	{in: "=x", wantBad: true},
	{in: "# comment"},
	{in: ""},
	{in: "A=x\r\n", name: "A", want: "x"},
	{in: "A=x\ry", wantBad: true},
	{in: "A=x\x00", wantBad: true},
	{in: "A=\"ok\" junk", wantBad: true},
	{in: "A='ok'   # c", name: "A", want: "ok"},
	{in: strings.Repeat("K", 128) + "=v", name: strings.Repeat("K", 128), want: "v"},
	{in: strings.Repeat("K", 129) + "=v", wantBad: true},
	{in: "exportA=1", name: "exportA", want: "1"},
}

// parseOne parses a single line and returns the sole entry, or nil if none.
func parseOne(t *testing.T, in string) []EnvEntry {
	t.Helper()
	entries, bad, err := ParseDotenv([]byte(in))
	if err != nil {
		t.Fatalf("ParseDotenv(%q) error: %v", in, err)
	}
	if len(bad) > 0 {
		return nil
	}
	return entries
}

// TestDotenvQuoting checks the single-line quoting and syntax table.
func TestDotenvQuoting(t *testing.T) {
	for _, tc := range quoteTable {
		entries, bad, err := ParseDotenv([]byte(tc.in))
		if err != nil {
			t.Fatalf("ParseDotenv(%q) error: %v", tc.in, err)
		}
		if tc.wantBad {
			if len(bad) != 1 || bad[0] != 1 {
				t.Errorf("ParseDotenv(%q): want bad line 1, got entries=%v bad=%v", tc.in, entries, bad)
			}
			continue
		}
		if len(bad) != 0 {
			t.Errorf("ParseDotenv(%q): unexpected bad lines %v", tc.in, bad)
		}
		if tc.name == "" {
			if len(entries) != 0 {
				t.Errorf("ParseDotenv(%q): want no entries, got %v", tc.in, entries)
			}
			continue
		}
		if len(entries) != 1 || entries[0].Name != tc.name || string(entries[0].Value) != tc.want || entries[0].Line != 1 {
			t.Errorf("ParseDotenv(%q): want (%s,%q,1), got %v", tc.in, tc.name, tc.want, entries)
		}
	}
}

// TestDotenvLinesAndOrder checks multi-line parsing, order and 1-based line numbers.
func TestDotenvLinesAndOrder(t *testing.T) {
	in := "# top\nGOOD1=a\nBAD LINE\nGOOD2=b\nGOOD3=c\n"
	entries, bad, err := ParseDotenv([]byte(in))
	if err != nil {
		t.Fatal(err)
	}
	want := []struct {
		name string
		val  string
		line int
	}{{"GOOD1", "a", 2}, {"GOOD2", "b", 4}, {"GOOD3", "c", 5}}
	if len(entries) != 3 {
		t.Fatalf("got %d entries, want 3: %v", len(entries), entries)
	}
	for i, w := range want {
		e := entries[i]
		if e.Name != w.name || string(e.Value) != w.val || e.Line != w.line {
			t.Errorf("entry %d = (%s,%q,%d), want (%s,%q,%d)", i, e.Name, e.Value, e.Line, w.name, w.val, w.line)
		}
	}
	if !reflect.DeepEqual(bad, []int{3}) {
		t.Errorf("bad = %v, want [3]", bad)
	}
	entries, bad, err = ParseDotenv([]byte("A=1\nB=2"))
	if err != nil || len(bad) != 0 {
		t.Fatalf("no trailing newline: err=%v bad=%v", err, bad)
	}
	if len(entries) != 2 || entries[1].Name != "B" || string(entries[1].Value) != "2" || entries[1].Line != 2 {
		t.Errorf("last line unparsed: %v", entries)
	}
}

// TestDotenvDuplicate checks that the last assignment wins and earlier lines are marked bad.
func TestDotenvDuplicate(t *testing.T) {
	entries, bad, err := ParseDotenv([]byte("A=1\nB=2\nA=3\n"))
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(bad, []int{1}) {
		t.Errorf("bad = %v, want [1]", bad)
	}
	if len(entries) != 2 {
		t.Fatalf("got %d entries, want 2: %v", len(entries), entries)
	}
	if entries[0].Name != "B" || string(entries[0].Value) != "2" || entries[0].Line != 2 {
		t.Errorf("entries[0] = %v, want B,2,2", entries[0])
	}
	if entries[1].Name != "A" || string(entries[1].Value) != "3" || entries[1].Line != 3 {
		t.Errorf("entries[1] = %v, want A,3,3", entries[1])
	}
}

// TestDotenvValuesNeverInErrors verifies secrets never leak into errors or bad-line output.
func TestDotenvValuesNeverInErrors(t *testing.T) {
	inputs := [][]byte{
		[]byte("A=SECRETMARKER123\n"),
		[]byte("BAD SECRETMARKER123 LINE\n"),
		[]byte("A=\"SECRETMARKER123\" junk\n"),
		bytes.Repeat([]byte("SECRETMARKER123"), dotenvMaxBytes/15+1),
	}
	for i, in := range inputs {
		_, _, err := ParseDotenv(in)
		if err == nil && i == len(inputs)-1 {
			t.Errorf("oversized input: want error, got nil")
		}
		if err != nil && strings.Contains(err.Error(), "SECRETMARKER123") {
			t.Errorf("case %d: error leaks secret: %v", i, err)
		}
	}
	entries, bad, err := ParseDotenv([]byte("A=SECRETMARKER123\nBAD SECRETMARKER123\n"))
	if err != nil {
		t.Fatal(err)
	}
	if len(bad) != 1 || bad[0] != 2 {
		t.Errorf("bad = %v, want [2] (line numbers only)", bad)
	}
	if len(entries) != 1 || string(entries[0].Value) != "SECRETMARKER123" {
		t.Errorf("entries = %v", entries)
	}
}

// TestDotenvSizeLimit checks the byte-size boundary.
func TestDotenvSizeLimit(t *testing.T) {
	mk := func(n int) []byte {
		b := []byte("A=")
		b = append(b, bytes.Repeat([]byte("x"), n-2)...) // "A=" + filler, no newline: exactly n bytes
		return b
	}
	if _, _, err := ParseDotenv(mk(dotenvMaxBytes)); err != nil {
		t.Errorf("exactly dotenvMaxBytes: unexpected error %v", err)
	}
	entries, _, err := ParseDotenv(mk(dotenvMaxBytes + 1))
	if !errors.Is(err, errDotenvTooLarge) {
		t.Errorf("want errDotenvTooLarge, got %v", err)
	}
	if entries != nil {
		t.Errorf("oversized: want nil entries, got %v", entries)
	}
}

// TestDotenvEntryLimit checks the winning-entry count boundary.
func TestDotenvEntryLimit(t *testing.T) {
	file := func(keys []string) []byte {
		var sb strings.Builder
		for i, k := range keys {
			sb.WriteString(k)
			sb.WriteString("=v")
			sb.WriteByte('\n')
			_ = i
		}
		return []byte(sb.String())
	}
	keys := func(n int) []string {
		ks := make([]string, n)
		for i := range ks {
			ks[i] = "K" + string(rune('A'+i/26)) + string(rune('a'+i%26)) + itoa(i)
		}
		return ks
	}
	if entries, bad, err := ParseDotenv(file(keys(dotenvMaxEntries))); err != nil || len(entries) != dotenvMaxEntries || len(bad) != 0 {
		t.Errorf("500 keys: err=%v entries=%d bad=%v", err, len(entries), bad)
	}
	entries, _, err := ParseDotenv(file(keys(dotenvMaxEntries + 1)))
	if !errors.Is(err, errDotenvTooMany) {
		t.Errorf("501 keys: want errDotenvTooMany, got %v", err)
	}
	if entries != nil {
		t.Errorf("501 keys: want nil entries, got %d", len(entries))
	}
	var sb strings.Builder
	for i := 0; i < dotenvMaxEntries+1; i++ {
		sb.WriteString("A=1\n")
	}
	entries, bad, err := ParseDotenv([]byte(sb.String()))
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name != "A" || string(entries[0].Value) != "1" {
		t.Errorf("same key 501x: entries = %v", entries)
	}
	if len(bad) != dotenvMaxEntries || bad[0] != 1 || bad[len(bad)-1] != dotenvMaxEntries {
		t.Errorf("same key 501x: bad = %d lines [%d..%d], want 500 [1..500]", len(bad), bad[0], bad[len(bad)-1])
	}
}

// itoa is a tiny decimal formatter for test key generation.
func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for n > 0 {
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
	}
	return string(b)
}

// TestDotenvValueIsFreshCopy verifies returned values are independent copies.
func TestDotenvValueIsFreshCopy(t *testing.T) {
	in := []byte("A=alpha\nB=beta\n")
	entries, _, err := ParseDotenv(in)
	if err != nil {
		t.Fatal(err)
	}
	for i := range in {
		in[i] = 0
	}
	if string(entries[0].Value) != "alpha" || string(entries[1].Value) != "beta" {
		t.Errorf("values aliased input: %q %q", entries[0].Value, entries[1].Value)
	}
	for i := range entries[0].Value {
		entries[0].Value[i] = 0
	}
	if string(entries[1].Value) != "beta" {
		t.Errorf("entries share backing array: %q", entries[1].Value)
	}
}

// labelCase is one SuggestLabel expectation.
type labelCase struct {
	name   string
	taken  map[string]bool
	want   string
	wantOK bool
}

// TestSuggestLabel checks fixed labels, derived labels, collisions and limits.
func TestSuggestLabel(t *testing.T) {
	takenCopy := func(m map[string]bool) map[string]bool {
		c := make(map[string]bool, len(m))
		for k, v := range m {
			c[k] = v
		}
		return c
	}
	long := "N" + strings.Repeat("a", 127)          // 128-byte key (the maximum); "env:"+key needs truncation
	trunc := ("env:" + strings.ToLower(long))[:128] // the base label, truncated to 128 bytes
	full := map[string]bool{trunc: true}
	for i := 2; i <= 99; i++ {
		suf := "-" + itoa(i)
		full[trunc[:128-len(suf)]+suf] = true
	}
	cases := []labelCase{
		{name: "OPENAI_API_KEY", want: "openai:api", wantOK: true},
		{name: "ANTHROPIC_API_KEY", want: "anthropic:api", wantOK: true},
		{name: "AWS_ACCESS_KEY_ID", want: "aws:main:access-key-id", wantOK: true},
		{name: "AWS_SECRET_ACCESS_KEY", want: "aws:main:secret-access-key", wantOK: true},
		{name: "CLOUDFLARE_API_TOKEN", want: "cf:main:api-token", wantOK: true},
		{name: "CF_API_TOKEN", want: "cf:main:api-token", wantOK: true},
		{name: "GITHUB_TOKEN", want: "github:main:token", wantOK: true},
		{name: "MY_TOKEN", want: "env:my-token", wantOK: true},
		{name: "_X", want: "env:-x", wantOK: true},
		{name: "lower_case9", want: "env:lower-case9", wantOK: true},
		{name: ""},
		{name: "1A"},
		{name: "A-B"},
		{name: "A B"},
		{name: "OPENAI_API_KEY", taken: map[string]bool{"openai:api": true}, want: "openai:api-2", wantOK: true},
		{name: "OPENAI_API_KEY", taken: map[string]bool{"openai:api": true, "openai:api-2": true}, want: "openai:api-3", wantOK: true},
		{name: long, want: trunc, wantOK: true},
		{name: long, taken: map[string]bool{trunc: true}, want: trunc[:126] + "-2", wantOK: true},
		{name: long, taken: full},
	}
	for _, tc := range cases {
		taken := takenCopy(tc.taken)
		got, ok := SuggestLabel(tc.name, taken)
		if ok != tc.wantOK {
			t.Errorf("SuggestLabel(%q): ok=%v, want %v", tc.name, ok, tc.wantOK)
			continue
		}
		if !tc.wantOK {
			if got != "" {
				t.Errorf("SuggestLabel(%q) = %q, want empty", tc.name, got)
			}
			continue
		}
		if got != tc.want {
			t.Errorf("SuggestLabel(%q) = %q, want %q", tc.name, got, tc.want)
		}
		if len(got) > 128 {
			t.Errorf("SuggestLabel(%q): label too long: %d", tc.name, len(got))
		}
		if !validLabel(got) {
			t.Errorf("SuggestLabel(%q): label %q fails validLabel", tc.name, got)
		}
		if !reflect.DeepEqual(taken, takenCopy(tc.taken)) {
			t.Errorf("SuggestLabel(%q) modified taken map", tc.name)
		}
	}
}

// FuzzParseDotenv checks invariants of ParseDotenv on arbitrary short inputs.
func FuzzParseDotenv(f *testing.F) {
	for _, tc := range quoteTable {
		f.Add(tc.in)
	}
	f.Add("A=1\nA=2\nBAD\n")
	f.Fuzz(func(t *testing.T, in string) {
		if len(in) > 4096 {
			t.Skip()
		}
		entries, bad, err := ParseDotenv([]byte(in))
		if err != nil {
			if len(entries) != 0 || len(bad) != 0 {
				t.Fatalf("error with non-empty output: %v", err)
			}
			return
		}
		nlines := strings.Count(in, "\n") + 1
		seen := map[string]bool{}
		prev := 0
		nameRe := regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
		for _, e := range entries {
			if !nameRe.MatchString(e.Name) || len(e.Name) > dotenvMaxKey {
				t.Errorf("bad name %q", e.Name)
			}
			if seen[e.Name] {
				t.Errorf("duplicate name %q", e.Name)
			}
			seen[e.Name] = true
			if e.Line <= prev || e.Line < 1 || e.Line > nlines {
				t.Errorf("line %d out of order or range (prev %d, nlines %d)", e.Line, prev, nlines)
			}
			prev = e.Line
			if bytes.ContainsAny(e.Value, "\r\x00") {
				t.Errorf("value for %q contains CR or NUL", e.Name)
			}
		}
		if len(entries) > dotenvMaxEntries {
			t.Errorf("%d entries > %d", len(entries), dotenvMaxEntries)
		}
		prevBad := 0
		for _, ln := range bad {
			if ln <= prevBad || ln < 1 || ln > nlines {
				t.Errorf("bad line %d out of order or range (prev %d, nlines %d)", ln, prevBad, nlines)
			}
			prevBad = ln
		}
	})
}
