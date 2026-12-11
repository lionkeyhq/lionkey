package main

import (
	"bytes"
	"errors"
	"sort"
	"strconv"
	"strings"
)

// EnvEntry is one assignment from a .env file. Value is a fresh copy the caller may zero.
type EnvEntry struct {
	Name  string
	Value []byte
	Line  int // 1-based line of the winning assignment
}

const (
	dotenvMaxBytes   = 512 * 1024
	dotenvMaxEntries = 500
	dotenvMaxKey     = 128
)

var errDotenvTooLarge = errors.New("the .env file is larger than 512 KiB")
var errDotenvTooMany = errors.New("the .env file has more than 500 entries")

// ParseDotenv parses b. Invalid lines are reported only by line number in badLines (sorted, unique); values never appear in errors.
func ParseDotenv(b []byte) (entries []EnvEntry, badLines []int, err error) {
	if len(b) > dotenvMaxBytes {
		return nil, nil, errDotenvTooLarge
	}
	lines := bytes.Split(b, []byte("\n"))
	if len(lines) > 0 && len(lines[len(lines)-1]) == 0 {
		lines = lines[:len(lines)-1]
	}
	bad := make(map[int]bool)
	winning := make(map[string]EnvEntry)
	for i, raw := range lines {
		ln := i + 1
		line := bytes.TrimSuffix(raw, []byte("\r"))
		entry, ok, present := parseDotenvLine(line)
		if !ok {
			bad[ln] = true
			continue
		}
		if !present {
			continue
		}
		entry.Line = ln
		if old, dup := winning[entry.Name]; dup {
			bad[old.Line] = true
			zeroBytes(old.Value)
		}
		winning[entry.Name] = entry
	}
	if len(winning) > dotenvMaxEntries {
		for _, e := range winning {
			zeroBytes(e.Value)
		}
		return nil, nil, errDotenvTooMany
	}
	for _, e := range winning {
		entries = append(entries, e)
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Line < entries[j].Line })
	for ln := range bad {
		badLines = append(badLines, ln)
	}
	sort.Ints(badLines)
	return entries, badLines, nil
}

// parseDotenvLine parses one stripped line; ok=false marks a bad line, present=false a skipped one.
func parseDotenvLine(line []byte) (entry EnvEntry, ok bool, present bool) {
	i := 0
	for i < len(line) && (line[i] == ' ' || line[i] == '\t') {
		i++
	}
	if i >= len(line) || line[i] == '#' {
		return EnvEntry{}, true, false
	}
	if bytes.HasPrefix(line[i:], []byte("export")) && i+6 < len(line) && (line[i+6] == ' ' || line[i+6] == '\t') {
		i += 6
		for i < len(line) && (line[i] == ' ' || line[i] == '\t') {
			i++
		}
		if i >= len(line) || line[i] == '#' {
			return EnvEntry{}, true, false
		}
	}
	if i >= len(line) || !dotenvKeyStart(line[i]) {
		return EnvEntry{}, false, false
	}
	j := i + 1
	for j < len(line) && dotenvKeyChar(line[j]) {
		j++
	}
	if j-i > dotenvMaxKey {
		return EnvEntry{}, false, false
	}
	name := string(line[i:j])
	i = j
	for i < len(line) && (line[i] == ' ' || line[i] == '\t') {
		i++
	}
	if i >= len(line) || line[i] != '=' {
		return EnvEntry{}, false, false
	}
	i++
	for i < len(line) && (line[i] == ' ' || line[i] == '\t') {
		i++
	}
	if len(line) > i && line[i] == '#' && i > 0 && (line[i-1] == ' ' || line[i-1] == '\t') {
		return EnvEntry{Name: name, Value: []byte{}}, true, true
	}
	value, ok2 := parseDotenvValue(line[i:])
	if !ok2 {
		zeroBytes(value)
		return EnvEntry{}, false, false
	}
	for k := range value {
		if value[k] == '\r' || value[k] == 0 {
			zeroBytes(value)
			return EnvEntry{}, false, false
		}
	}
	return EnvEntry{Name: name, Value: value}, true, true
}

// parseDotenvValue parses the value part after "=" and any skipped spaces into a fresh buffer.
func parseDotenvValue(rest []byte) ([]byte, bool) {
	if len(rest) == 0 {
		return []byte{}, true
	}
	switch rest[0] {
	case '\'':
		end := bytes.IndexByte(rest[1:], '\'')
		if end < 0 || !dotenvTrailOK(rest[2+end:]) {
			return nil, false
		}
		return append([]byte{}, rest[1:1+end]...), true
	case '"':
		buf := make([]byte, 0, len(rest)) // no regrowth: no unzeroed copies of the value
		for k := 1; k < len(rest); k++ {
			c := rest[k]
			if c == '"' {
				if !dotenvTrailOK(rest[k+1:]) {
					zeroBytes(buf)
					return nil, false
				}
				return buf, true
			}
			if c != '\\' {
				buf = append(buf, c)
				continue
			}
			k++
			if k >= len(rest) {
				zeroBytes(buf)
				return nil, false
			}
			switch rest[k] {
			case 'n':
				buf = append(buf, '\n')
			case 't':
				buf = append(buf, '\t')
			case '"':
				buf = append(buf, '"')
			case '\\':
				buf = append(buf, '\\')
			default:
				zeroBytes(buf)
				return nil, false
			}
		}
		zeroBytes(buf)
		return nil, false
	}
	end := len(rest)
	for k := 1; k < len(rest); k++ {
		if rest[k] == '#' && (rest[k-1] == ' ' || rest[k-1] == '\t') {
			end = k
			break
		}
	}
	return append([]byte{}, bytes.TrimRight(rest[:end], " \t")...), true
}

// dotenvTrailOK reports whether text after a closing quote is only spaces/tabs and an optional comment.
func dotenvTrailOK(s []byte) bool {
	i := 0
	for i < len(s) && (s[i] == ' ' || s[i] == '\t') {
		i++
	}
	return i >= len(s) || s[i] == '#'
}

// dotenvKeyStart reports whether c may start an environment variable name.
func dotenvKeyStart(c byte) bool {
	return c == '_' || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')
}

// dotenvKeyChar reports whether c may continue an environment variable name.
func dotenvKeyChar(c byte) bool {
	return dotenvKeyStart(c) || (c >= '0' && c <= '9')
}

// dotenvFixedLabels maps well-known variable names to fixed lionkey labels.
var dotenvFixedLabels = map[string]string{
	"OPENAI_API_KEY":        "openai:api",
	"ANTHROPIC_API_KEY":     "anthropic:api",
	"AWS_ACCESS_KEY_ID":     "aws:main:access-key-id",
	"AWS_SECRET_ACCESS_KEY": "aws:main:secret-access-key",
	"CLOUDFLARE_API_TOKEN":  "cf:main:api-token",
	"CF_API_TOKEN":          "cf:main:api-token",
	"GITHUB_TOKEN":          "github:main:token",
}

// SuggestLabel proposes a lionkey label for an environment variable name that is not in taken (taken is not modified).
func SuggestLabel(name string, taken map[string]bool) (string, bool) {
	if len(name) == 0 || len(name) > dotenvMaxKey || !dotenvKeyStart(name[0]) {
		return "", false
	}
	for i := 1; i < len(name); i++ {
		if !dotenvKeyChar(name[i]) {
			return "", false
		}
	}
	base, fixed := dotenvFixedLabels[name]
	if !fixed {
		base = strings.ReplaceAll("env:"+strings.ToLower(name), "_", "-")
	}
	return dotenvPickLabel(base, taken)
}

// dotenvPickLabel returns base (or a -N suffix variant) if free and a valid label.
func dotenvPickLabel(base string, taken map[string]bool) (string, bool) {
	if len(base) > 128 {
		base = base[:128]
	}
	if !taken[base] && validLabel(base) {
		return base, true
	}
	for n := 2; n <= 99; n++ {
		suf := "-" + strconv.Itoa(n)
		cand := base
		if len(cand)+len(suf) > 128 {
			cand = cand[:128-len(suf)]
		}
		cand += suf
		if !taken[cand] && validLabel(cand) {
			return cand, true
		}
	}
	return "", false
}
