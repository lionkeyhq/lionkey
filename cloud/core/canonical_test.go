package core

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"
)

func canonicalSamples() []string {
	defaults := map[string]string{"kind": "", "transport": "lan", "card": strings.Repeat("A", 22), "card-created": "1", "item": "item", "from": "old", "to": "new", "vault": strings.Repeat("a", 64), "rp": "app.example.com", "origin": "https://app.example.com", "machine": "machine", "name-sha256": strings.Repeat("b", 64), "enc-pub": strings.Repeat("A", 43), "sign-pub": strings.Repeat("A", 43), "passkey-id": "passkey", "passkey-cose-sha256": strings.Repeat("c", 64), "registration-challenge": strings.Repeat("A", 43), "created": "1", "salt": strings.Repeat("A", 22), "recovery-pub": strings.Repeat("A", 43), "recovery-sign-pub": strings.Repeat("A", 43), "issued": "2", "revoke": "a,b", "effective": "3", "recover-seq": "4", "nonce": strings.Repeat("A", 22), "ceremony": "ceremony", "machine-words": "acid-acorn-acre-yolk", "commit": strings.Repeat("d", 64), "nonce-m": strings.Repeat("A", 22), "verifier": "verifier", "sas": "acid-acorn-acre-yolk", "expires": "5", "target": "target", "target-fp": strings.Repeat("e", 16), "target-words": "acid-acorn-acre-yolk", "items": "a=alpha,b=beta", "lasts": "until-revoked", "mode": "cap", "cap": "gmail.send", "tmpl": strings.Repeat("f", 64), "host": "api.example.com", "params": base64.RawURLEncoding.EncodeToString([]byte(`{}`)), "summary": base64.RawURLEncoding.EncodeToString([]byte("send mail")), "trust": "0", "requested_by": "machine2"}
	keys := make([]string, 0, len(CanonicalFields))
	for k := range CanonicalFields {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var samples []string
	for _, key := range keys {
		header := key
		kind := ""
		for _, h := range []string{ApprovalHeader, ApprovalHeaderV2} {
			if strings.HasPrefix(key, h+"/") {
				header = h
				kind = strings.TrimPrefix(key, h+"/")
			}
		}
		for i := 0; i < 2; i++ {
			values := map[string]string{}
			for _, field := range CanonicalFields[key] {
				values[field] = defaults[field]
			}
			if kind != "" {
				values["kind"] = kind
			}
			if i == 1 {
				if kind == "enroll2" {
					values["transport"] = "relay"
				}
				if header == "lionkey-use-v1" {
					values["mode"] = "run-optin"
					values["trust"] = "900"
					values["issued"] = "9007199254740990"
					values["expires"] = "9007199254740991"
				} else if _, ok := values["issued"]; ok {
					values["issued"] = "9007199254740991"
				} else {
					values["created"] = "0"
				}
			}
			text, err := BuildCanonical(header, values)
			if err != nil {
				panic(err)
			}
			samples = append(samples, text)
		}
	}
	useSamples := []map[string]string{
		{
			"vault":   strings.Repeat("a", 64),
			"rp":      "app.example.com",
			"machine": "machine-1",
			"mode":    "proxy",
			"cap":     "gmail.messages.send",
			"tmpl":    strings.Repeat("f", 64),
			"host":    "api.example.com",
			"items":   "a=alpha,b=beta",
			"params":  base64.RawURLEncoding.EncodeToString([]byte(`{"method":"POST","path":"/v1/messages"}`)),
			"summary": base64.RawURLEncoding.EncodeToString([]byte("通过代理发送一封测试邮件")),
			"trust":   "0",
			"issued":  "1700000000000",
			"expires": "1700000300000",
			"nonce":   strings.Repeat("A", 22),
		},
		{
			"vault":   strings.Repeat("a", 64),
			"rp":      "app.example.com",
			"machine": "machine-2",
			"mode":    "cap",
			"cap":     "gmail.send",
			"tmpl":    strings.Repeat("b", 64),
			"host":    "api.gmail.com",
			"items":   "a=alpha,b=beta",
			"params":  base64.RawURLEncoding.EncodeToString([]byte(`{"to":"alice@example.com"}`)),
			"summary": base64.RawURLEncoding.EncodeToString([]byte("给爱丽丝发送一封邮件")),
			"trust":   "900",
			"issued":  "1700000000000",
			"expires": "1700000600000",
			"nonce":   strings.Repeat("A", 22),
		},
	}
	for _, values := range useSamples {
		text, err := BuildCanonical("lionkey-use-v1", values)
		if err != nil {
			panic(err)
		}
		samples = append(samples, text)
	}
	return samples
}
func negativeCanonical() []string {
	samples := canonicalSamples()
	var grant, recover, enroll, cancel string
	for _, s := range samples {
		switch {
		case strings.HasPrefix(s, ApprovalHeader+"\n") && strings.Contains(s, "kind: grant\n"):
			grant = s
		case strings.HasPrefix(s, "lionkey-recover-machine-v1\n"):
			recover = s
		case strings.HasPrefix(s, ApprovalHeader+"\n") && strings.Contains(s, "kind: enroll\n"):
			enroll = s
		case strings.HasPrefix(s, "lionkey-cancel-recover-v1\n"):
			cancel = s
		}
	}
	many := make([]string, 51)
	for i := range many {
		many[i] = fmt.Sprintf("%02d=x", i)
	}
	bad := []string{strings.ReplaceAll(cancel, "\n", "\r\n"), strings.TrimSuffix(cancel, "\n"), strings.Replace(cancel, "machine: machine\n", "machine: machine \n", 1), strings.Replace(cancel, "rp: app.example.com\nrecover-seq: 4\n", "recover-seq: 4\nrp: app.example.com\n", 1), cancel + "nonce: x\n", cancel + "extra: x\n", strings.Replace(grant, "kind: grant", "kind: unknown", 1), strings.Replace(cancel, "lionkey-cancel-recover-v1", "lionkey-passkey-reset-v1", 1), strings.Replace(grant, "kind: grant", "kind: cancel-reset", 1), strings.Replace(grant, "a=alpha,b=beta", "b=beta,a=alpha", 1), strings.Replace(grant, "a=alpha,b=beta", strings.Join(many, ","), 1), strings.Replace(grant, "a=alpha,b=beta", "a=alpha,beta", 1), strings.Replace(enroll, "sas: acid-acorn-acre-yolk", "sas: acid-acorn-acre-nope", 1), strings.Replace(cancel, strings.Repeat("a", 64), strings.Repeat("a", 63), 1), strings.Replace(cancel, "machine: machine", "machine: é", 1), strings.Replace(cancel, "machine: machine", "machine: \x00", 1), strings.Repeat("x", 16384) + "\n", strings.Replace(cancel, "issued: 9007199254740991", "issued: 01", 1), strings.Replace(cancel, "issued: 9007199254740991", "issued: 9007199254740992", 1), strings.Replace(grant, "until-revoked", "forever", 1), strings.Replace(recover, "revoke: a,b", "revoke: b,a", 1), strings.Replace(cancel, "machine: machine", "machine: a: b", 1), strings.Replace(cancel, "machine: machine", "Machine: machine", 1)}
	for _, kind := range []string{"enroll", "grant", "revoke-machine", "revoke-grant"} {
		for _, sample := range samples {
			if strings.HasPrefix(sample, ApprovalHeader+"\n") && strings.Contains(sample, "kind: "+kind+"\n") {
				bad = append(bad, strings.Replace(sample, ApprovalHeader+"\n", ApprovalHeader+"/"+kind+"\n", 1))
				break
			}
		}
	}
	bad = append(bad, strings.Replace(grant, ApprovalHeader+"\n", ApprovalHeader+"/\n", 1), strings.Replace(grant, "kind: grant\n", "", 1), strings.Replace(cancel, "nonce: "+strings.Repeat("A", 22)+"\n", "issued: 2\n", 1), strings.Replace(cancel, "machine: machine\n", "", 1))
	bad = append(bad, negativeCanonicalE8()...)
	return bad
}
func TestCanonicalRoundTripEveryKind(t *testing.T) {
	for _, s := range canonicalSamples() {
		h, v, e := ParseCanonical(s)
		if e != nil {
			t.Fatal(e)
		}
		got, e := BuildCanonical(h, v)
		if e != nil || got != s {
			t.Fatalf("round trip: %v", e)
		}
	}
}
func TestGrantExactBytes(t *testing.T) {
	v := map[string]string{"kind": "grant", "vault": strings.Repeat("a", 64), "rp": "app.example.com", "target": "target", "target-fp": strings.Repeat("e", 16), "target-words": "acid-acorn-acre-yolk", "items": "a=alpha,b=beta", "lasts": "until-revoked", "issued": "2", "nonce": strings.Repeat("A", 22)}
	got, e := BuildCanonical(ApprovalHeader, v)
	want := "lionkey-approval-v1\nkind: grant\nvault: " + strings.Repeat("a", 64) + "\nrp: app.example.com\ntarget: target\ntarget-fp: " + strings.Repeat("e", 16) + "\ntarget-words: acid-acorn-acre-yolk\nitems: a=alpha,b=beta\nlasts: until-revoked\nissued: 2\nnonce: " + strings.Repeat("A", 22) + "\n"
	if e != nil || got != want {
		t.Fatalf("grant: %q %v", got, e)
	}
}
func TestRecoverMachineHasEffective(t *testing.T) {
	for _, s := range canonicalSamples() {
		if strings.HasPrefix(s, "lionkey-recover-machine-v1\n") && !strings.Contains(s, "effective: 3\n") {
			t.Fatal(s)
		}
	}
}
func TestCancelRecoverExactBytes(t *testing.T) {
	v := map[string]string{"vault": strings.Repeat("a", 64), "rp": "app.example.com", "recover-seq": "4", "machine": "machine", "issued": "2", "nonce": strings.Repeat("A", 22)}
	got, e := BuildCanonical("lionkey-cancel-recover-v1", v)
	want := "lionkey-cancel-recover-v1\nvault: " + strings.Repeat("a", 64) + "\nrp: app.example.com\nrecover-seq: 4\nmachine: machine\nissued: 2\nnonce: " + strings.Repeat("A", 22) + "\n"
	if e != nil || got != want {
		t.Fatalf("cancel: %q %v", got, e)
	}
}
func TestParseRejects(t *testing.T) {
	for _, kind := range []string{"enroll", "grant", "revoke-machine", "revoke-grant"} {
		for _, sample := range canonicalSamples() {
			if strings.Contains(sample, "kind: "+kind+"\n") {
				_, values, err := ParseCanonical(sample)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := BuildCanonical(ApprovalHeader+"/"+kind, values); !errors.Is(err, ErrCanonical) {
					t.Errorf("accepted alias %s", kind)
				}
				break
			}
		}
	}
	for i, s := range negativeCanonical() {
		if _, _, e := ParseCanonical(s); e == nil {
			t.Errorf("accepted negative %d", i)
		}
	}
}
func FuzzParseCanonical(f *testing.F) {
	for _, s := range append(canonicalSamples(), negativeCanonical()...) {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		h, v, e := ParseCanonical(s)
		if e == nil {
			got, err := BuildCanonical(h, v)
			if err != nil || got != s {
				t.Fatal("round trip")
			}
		}
	})
}
func FuzzBuildCanonical(f *testing.F) {
	for _, s := range append(canonicalSamples(), negativeCanonical()...) {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		samples := canonicalSamples()
		if len(b) == 0 {
			return
		}
		h, v, e := ParseCanonical(samples[int(b[0])%len(samples)])
		if e != nil {
			t.Fatal(e)
		}
		keys := make([]string, 0, len(v))
		for k := range v {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		v[keys[int(b[0])%len(keys)]] = string(b[1:])
		text, e := BuildCanonical(h, v)
		if e == nil {
			h2, v2, err := ParseCanonical(text)
			if err != nil || h2 != h || !reflect.DeepEqual(v, v2) {
				t.Fatal("round trip")
			}
		}
	})
}
func TestWriteCanonicalCorpus(t *testing.T) {
	if os.Getenv("LIONKEY_WRITE_VECTORS") != "1" {
		t.Skip("generator disabled")
	}
	type row struct {
		Text   string            `json:"text_b64"`
		OK     bool              `json:"go_ok"`
		Header string            `json:"header,omitempty"`
		Values map[string]string `json:"values,omitempty"`
	}
	samples := canonicalSamples()
	texts := append(append([]string{}, samples...), negativeCanonical()...)
	// Canonical text does not include approval, so the rejected third freeze has
	// the same canonical validity as the approved entry.
	l := seedTrustLog(t)
	texts = append(texts, l.entries[6].Text, l.entries[8].Text, l.entries[8].Text)
	for _, tc := range canonicalValueCases() {
		for _, sample := range samples {
			_, values, err := ParseCanonical(sample)
			if err != nil {
				t.Fatal(err)
			}
			old, ok := values[tc.key]
			if ok {
				texts = append(texts, strings.Replace(sample, tc.key+": "+old+"\n", tc.key+": "+tc.value+"\n", 1))
				break
			}
		}
	}
	rng := rand.New(rand.NewSource(113))
	for i := 0; i < 300; i++ {
		b := []byte(samples[i%len(samples)])
		b[rng.Intn(len(b))] = byte(rng.Intn(256))
		texts = append(texts, string(b))
	}
	sort.Strings(texts)
	// text_b64 uses standard padded base64, preserving arbitrary mutated bytes.
	rows := make([]row, 0, len(texts))
	for _, s := range texts {
		h, v, e := ParseCanonical(s)
		rows = append(rows, row{base64.StdEncoding.EncodeToString([]byte(s)), e == nil, h, v})
	}
	data, e := json.MarshalIndent(rows, "", "  ")
	if e != nil {
		t.Fatal(e)
	}
	data = append(data, '\n')
	if e = os.MkdirAll("testdata", 0755); e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(filepath.Join("testdata", "canonical-corpus.json"), data, 0644); e != nil {
		t.Fatal(e)
	}
}

func TestCanonicalValues(t *testing.T) {
	if ValidCanonicalValue("nonce", strings.Repeat("A", 21)+"B") {
		t.Fatal("accepted nonzero trailing bits")
	}
	if !ValidCanonicalValue("sas", "acid-acorn-acre-yolk") || ValidCanonicalValue("sas", "acid-acorn-acre-unknown") {
		t.Fatal("word validation")
	}
	if _, err := ParseItems("b=x,a=y"); !errors.Is(err, ErrCanonical) {
		t.Fatal("expected canonical error")
	}
	if _, err := BuildCanonical("lionkey-passkey-reset-v1", map[string]string{}); !errors.Is(err, ErrCanonical) {
		t.Fatal("expected canonical error")
	}
}

type canonicalValueCase struct {
	key, value string
	ok         bool
}

func canonicalValueCases() []canonicalValueCase {
	var cases []canonicalValueCase
	add := func(keys []string, good, bad []string) {
		for _, key := range keys {
			for _, value := range good {
				cases = append(cases, canonicalValueCase{key, value, true})
			}
			for _, value := range bad {
				cases = append(cases, canonicalValueCase{key, value, false})
			}
		}
	}
	add([]string{"vault", "name-sha256", "commit", "passkey-cose-sha256"}, []string{strings.Repeat("a", 64)}, []string{strings.Repeat("a", 63), strings.Repeat("A", 64)})
	add([]string{"target-fp"}, []string{strings.Repeat("a", 16)}, []string{strings.Repeat("a", 15), strings.Repeat("A", 16)})
	add([]string{"rp"}, []string{strings.Repeat("a", 253)}, []string{strings.Repeat("a", 254), "App.example", "app_example"})
	add([]string{"origin"}, []string{"https://app.example"}, []string{"http://app.example", "https://app.example/"})
	add([]string{"machine", "target", "verifier", "ceremony"}, []string{strings.Repeat("a", 128)}, []string{strings.Repeat("a", 129), "a.b"})
	add([]string{"passkey-id"}, []string{strings.Repeat("a", 1366)}, []string{strings.Repeat("a", 1367), "a.b"})
	add([]string{"enc-pub", "sign-pub", "recovery-pub", "recovery-sign-pub", "registration-challenge"}, []string{strings.Repeat("A", 43)}, []string{strings.Repeat("A", 42), strings.Repeat("A", 42) + "B"})
	add([]string{"nonce", "nonce-m", "salt"}, []string{strings.Repeat("A", 22)}, []string{strings.Repeat("A", 21), strings.Repeat("A", 22) + "=", strings.Repeat("A", 21) + "B"})
	add([]string{"sas", "machine-words", "target-words"}, []string{"acid-acorn-acre-yolk"}, []string{"acid-acorn-acre", "acid-acorn-acre-yolk-acid", "acid-acorn-acre-unknown", "Acid-acorn-acre-yolk", "acid-acorn-acre-yo-yo"})
	items := make([]string, 51)
	for i := range items {
		items[i] = fmt.Sprintf("%02d=x", i)
	}
	add([]string{"items"}, []string{strings.Join(items[:50], ",")}, []string{strings.Join(items, ","), "a=x,a=y", "a=X", strings.Repeat("a", 65) + "=x", "a=" + strings.Repeat("a", 129), "a=x,y"})
	add([]string{"revoke"}, []string{"-", "a,b"}, []string{"b,a", "a,a", "", strings.Repeat("a", 129)})
	add([]string{"issued", "expires", "created", "effective", "recover-seq"}, []string{"0", "9007199254740991"}, []string{"9007199254740992", "01", "-1", "1.0"})
	add([]string{"lasts"}, []string{"until-revoked"}, []string{"until-revoked ", "forever"})
	add([]string{"kind"}, []string{"enroll", "grant", "revoke-machine", "revoke-grant"}, []string{"cancel-reset", "passkey-reset"})
	add([]string{"transport"}, []string{"lan", "relay"}, []string{"LAN", "Lan", "tcp", ""})
	add([]string{"card"}, []string{strings.Repeat("A", 22)}, []string{strings.Repeat("A", 20), strings.Repeat("A", 21), strings.Repeat("A", 23), strings.Repeat("A", 21) + "B"})
	add([]string{"card-created"}, []string{"0", "9007199254740991"}, []string{"01", "9007199254740992"})
	add([]string{"from", "to"}, []string{"a", strings.Repeat("a", 128), "a._:-"}, []string{"Bad", strings.Repeat("a", 129), "-a"})
	add([]string{"item"}, []string{"a", strings.Repeat("a", 64)}, []string{strings.Repeat("a", 65), "a.b"})
	add([]string{"kind"}, []string{"enroll2", "card-unlock"}, []string{"relabel", "Enroll2"})
	add([]string{"mode"}, []string{"cap", "proxy", "run", "run-optin"}, []string{"shell", "CAP", "run_optin"})
	add([]string{"cap"}, []string{"a.b", "gmail.messages.send_1", "a." + strings.Repeat("b", 62)}, []string{"a", "a.b.c.d.e", "Gmail.send", "a." + strings.Repeat("b", 63), "a.b-c", "_a.b"})
	add([]string{"tmpl"}, []string{strings.Repeat("a", 64)}, []string{strings.Repeat("a", 63), strings.Repeat("a", 65), strings.Repeat("A", 64), strings.Repeat("g", 64)})
	add([]string{"host"}, []string{"api.example.com", strings.Repeat("a", 253)}, []string{strings.Repeat("a", 254), "Api.example.com", "api_example.com"})
	add([]string{"params"}, []string{base64.RawURLEncoding.EncodeToString([]byte(`{"a":1}`)), base64.RawURLEncoding.EncodeToString([]byte(`["` + strings.Repeat("a", 4092) + `"]`))}, []string{base64.RawStdEncoding.EncodeToString([]byte(`{"a":">>>"}`)), base64.URLEncoding.EncodeToString([]byte(`{"a":12}`)), "e31", base64.RawURLEncoding.EncodeToString([]byte(`["` + strings.Repeat("a", 4093) + `"]`)), base64.RawURLEncoding.EncodeToString([]byte("not json"))})
	add([]string{"summary"}, []string{base64.RawURLEncoding.EncodeToString([]byte("send mail")), base64.RawURLEncoding.EncodeToString([]byte(strings.Repeat("a", 600)))}, []string{base64.RawURLEncoding.EncodeToString([]byte(strings.Repeat("a", 601))), base64.RawURLEncoding.EncodeToString([]byte{0xff, 0xfe}), base64.URLEncoding.EncodeToString([]byte("a")), base64.RawStdEncoding.EncodeToString([]byte(">>>"))})
	add([]string{"trust"}, []string{"0", "900"}, []string{"60", "1", "-1", "00"})
	add([]string{"expires"}, nil, []string{"", "abc"})
	return cases
}

func TestCanonicalValueRules(t *testing.T) {
	for _, tc := range canonicalValueCases() {
		if got := ValidCanonicalValue(tc.key, tc.value); got != tc.ok {
			t.Errorf("%s value %q: got %v, want %v", tc.key, tc.value, got, tc.ok)
		}
	}
}

const (
	enroll2Text = "lionkey-approval-v1\nkind: enroll2\nvault: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\nrp: app.example.com\nceremony: ceremony\ntransport: lan\nmachine: machine\nname-sha256: bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\nenc-pub: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\nsign-pub: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\nmachine-words: acid-acorn-acre-yolk\ncommit: dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd\nnonce-m: AAAAAAAAAAAAAAAAAAAAAA\nverifier: verifier\nissued: 2\nexpires: 5\n"
	cardText    = "lionkey-approval-v1\nkind: card-unlock\nvault: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\nrp: app.example.com\ncard: AAAAAAAAAAAAAAAAAAAAAA\ncard-created: 1\nissued: 2\nnonce: AAAAAAAAAAAAAAAAAAAAAA\n"
	relabelText = "lionkey-relabel-v1\nvault: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\nitem: item\nfrom: old\nto: new\nmachine: machine\nissued: 2\n"
)

func testE8Exact(t *testing.T, header, text string, values map[string]string) {
	t.Helper()
	got, err := BuildCanonical(header, values)
	if err != nil || got != text {
		t.Fatalf("build: %q %v", got, err)
	}
	h, v, err := ParseCanonical(text)
	if err != nil || h != header || !reflect.DeepEqual(v, values) {
		t.Fatalf("parse: %q %v %v", h, v, err)
	}
}
func TestEnroll2ExactBytes(t *testing.T) {
	testE8Exact(t, ApprovalHeader, enroll2Text, map[string]string{"kind": "enroll2", "vault": strings.Repeat("a", 64), "rp": "app.example.com", "ceremony": "ceremony", "transport": "lan", "machine": "machine", "name-sha256": strings.Repeat("b", 64), "enc-pub": strings.Repeat("A", 43), "sign-pub": strings.Repeat("A", 43), "machine-words": "acid-acorn-acre-yolk", "commit": strings.Repeat("d", 64), "nonce-m": strings.Repeat("A", 22), "verifier": "verifier", "issued": "2", "expires": "5"})
}
func TestCardUnlockExactBytes(t *testing.T) {
	testE8Exact(t, ApprovalHeader, cardText, map[string]string{"kind": "card-unlock", "vault": strings.Repeat("a", 64), "rp": "app.example.com", "card": strings.Repeat("A", 22), "card-created": "1", "issued": "2", "nonce": strings.Repeat("A", 22)})
}

// TestCardRevokeExactBytes pins the W11 card-revoke approval text (same fields as card-unlock).
func TestCardRevokeExactBytes(t *testing.T) {
	text := strings.Replace(cardText, "kind: card-unlock", "kind: card-revoke", 1)
	testE8Exact(t, ApprovalHeader, text, map[string]string{"kind": "card-revoke", "vault": strings.Repeat("a", 64), "rp": "app.example.com", "card": strings.Repeat("A", 22), "card-created": "1", "issued": "2", "nonce": strings.Repeat("A", 22)})
}

func TestRelabelExactBytes(t *testing.T) {
	testE8Exact(t, "lionkey-relabel-v1", relabelText, map[string]string{"vault": strings.Repeat("a", 64), "item": "item", "from": "old", "to": "new", "machine": "machine", "issued": "2"})
}
func negativeCanonicalE8() []string {
	return []string{
		enroll2Text + "sas: acid-acorn-acre-yolk\n",
		strings.Replace(enroll2Text, "transport: lan", "transport: LAN", 1),
		strings.Replace(enroll2Text, "transport: lan", "transport: tcp", 1),
		strings.Replace(cardText, "card: "+strings.Repeat("A", 22), "card: "+strings.Repeat("A", 21), 1),
		strings.Replace(cardText, "card: "+strings.Repeat("A", 22), "card: "+strings.Repeat("A", 23), 1),
		strings.Replace(cardText, "card-created: 1", "card-created: 01", 1),
		strings.Replace(relabelText, "from: old", "from: Bad", 1),
		strings.Replace(relabelText, "item: item", "item: "+strings.Repeat("a", 65), 1),
		relabelText + "kind: relabel\n",
		strings.Replace(enroll2Text, ApprovalHeader, "lionkey-relabel-v1", 1),
		strings.Replace(enroll2Text, "kind: enroll2", "kind: relabel", 1),
	}
}
func TestParseRejectsE8(t *testing.T) {
	for i, text := range negativeCanonicalE8() {
		if _, _, err := ParseCanonical(text); !errors.Is(err, ErrCanonical) {
			t.Errorf("negative %d: expected canonical error, got %v", i, err)
		}
	}
}
func TestRelabelFromEqualsToParses(t *testing.T) {
	// ApplyEntry, not the canonical parser, rejects unchanged labels.
	_, values, err := ParseCanonical(strings.Replace(relabelText, "to: new", "to: old", 1))
	if err != nil || values["from"] != "old" || values["to"] != "old" {
		t.Fatalf("unchanged relabel: %v", err)
	}
}

func validUseValues() map[string]string {
	return map[string]string{
		"vault":   strings.Repeat("a", 64),
		"rp":      "app.example.com",
		"machine": "machine-1",
		"mode":    "cap",
		"cap":     "gmail.messages.send_1",
		"tmpl":    strings.Repeat("f", 64),
		"host":    "api.gmail.com",
		"items":   "a=alpha,b=beta",
		"params":  base64.RawURLEncoding.EncodeToString([]byte(`{"to":"a@example.com"}`)),
		"summary": base64.RawURLEncoding.EncodeToString([]byte("Send email")),
		"trust":   "0",
		"issued":  "1000",
		"expires": "2000",
		"nonce":   strings.Repeat("A", 22),
	}
}

func TestUseTextRoundTrip(t *testing.T) {
	for _, mode := range []string{"cap", "proxy", "run", "run-optin"} {
		for _, trust := range []string{"0", "900"} {
			values := validUseValues()
			values["mode"] = mode
			values["trust"] = trust
			values["expires"] = "601000"
			text, err := BuildCanonical("lionkey-use-v1", values)
			if err != nil {
				t.Fatalf("build %s/%s: %v", mode, trust, err)
			}
			header, got, err := ParseCanonical(text)
			if err != nil || header != "lionkey-use-v1" || !reflect.DeepEqual(got, values) {
				t.Fatalf("round trip %s/%s: header=%q err=%v", mode, trust, header, err)
			}
		}
	}
	values := validUseValues()
	values["params"] = base64.RawURLEncoding.EncodeToString([]byte(`["` + strings.Repeat("a", 4092) + `"]`))
	values["summary"] = base64.RawURLEncoding.EncodeToString([]byte(strings.Repeat("a", 600)))
	text, err := BuildCanonical("lionkey-use-v1", values)
	if err != nil {
		t.Fatalf("build boundary: %v", err)
	}
	header, got, err := ParseCanonical(text)
	if err != nil || header != "lionkey-use-v1" || !reflect.DeepEqual(got, values) {
		t.Fatalf("round trip boundary: header=%q err=%v", header, err)
	}
}

func TestUseTextRejects(t *testing.T) {
	base := validUseValues()
	baseText, err := BuildCanonical("lionkey-use-v1", base)
	if err != nil {
		t.Fatal(err)
	}
	replaceField := func(key, value string) string {
		old := base[key]
		return strings.Replace(baseText, key+": "+old+"\n", key+": "+value+"\n", 1)
	}
	cases := []struct {
		name string
		text string
	}{
		{"bad mode", replaceField("mode", "shell")},
		{"cap with uppercase", replaceField("cap", "Gmail.send")},
		{"cap too long", replaceField("cap", "a."+strings.Repeat("b", 63))},
		{"tmpl 63 chars", replaceField("tmpl", strings.Repeat("a", 63))},
		{"tmpl uppercase hex", replaceField("tmpl", strings.Repeat("A", 64))},
		{"params not base64url", replaceField("params", base64.RawStdEncoding.EncodeToString([]byte(`{"a":"?>?"}`)))},
		{"params padded =", replaceField("params", base64.URLEncoding.EncodeToString([]byte(`{"a":12}`)))},
		{"params decoded > 4096", replaceField("params", base64.RawURLEncoding.EncodeToString([]byte(`["`+strings.Repeat("a", 4093)+`"]`)))},
		{"params not JSON", replaceField("params", base64.RawURLEncoding.EncodeToString([]byte("not json")))},
		{"summary decoded > 600", replaceField("summary", base64.RawURLEncoding.EncodeToString([]byte(strings.Repeat("a", 601))))},
		{"summary invalid UTF-8", replaceField("summary", base64.RawURLEncoding.EncodeToString([]byte{0xff, 0xfe}))},
		{"trust 60", replaceField("trust", "60")},
		{"expires == issued", replaceField("expires", base["issued"])},
		{"expires - issued = 600001", replaceField("expires", "601001")},
		{"missing field", strings.Replace(baseText, "trust: 0\n", "", 1)},
		{"fields out of order", strings.Replace(baseText, "issued: 1000\nexpires: 2000\n", "expires: 2000\nissued: 1000\n", 1)},
	}
	for _, tc := range cases {
		if _, _, err := ParseCanonical(tc.text); !errors.Is(err, ErrCanonical) {
			t.Errorf("%s: expected ErrCanonical, got %v", tc.name, err)
		}
	}
}
