package core

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"math/rand/v2"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"
)

type fakeVerifier struct{}

func (fakeVerifier) CheckCOSE(b []byte) error {
	if !strings.HasPrefix(string(b), "cose:") {
		return errInput
	}
	return nil
}
func (fakeVerifier) VerifyAssertion(cose []byte, rpID, origin, text string, a Assertion) error {
	h := sha256.Sum256(append(append([]byte(nil), cose...), []byte(text)...))
	if a.Signature != EncodeBase64(h[:]) {
		return errInput
	}
	return nil
}
func logTestEntry() LogEntry {
	return LogEntry{Seq: 0, Prev: "-", Type: "genesis", Text: "A<&", Signer: "m", Sig: EncodeBase64(make([]byte, 64))}
}
func TestEntryHashFormat(t *testing.T) {
	e := logTestEntry()
	empty := logHash("")
	want := "lionkey-log-v1\n0\n-\ngenesis\n" + logHash("A<&") + "\n" + empty + "\n" + empty + "\n" + empty + "\nm"
	if got := EntrySigningMessage(e); got != want {
		t.Fatalf("message %q", got)
	}
	e.Passkeys = []Passkey{{ID: "z", COSE: "AA"}, {ID: "a", COSE: "AQ"}}
	e.Approval = &Assertion{CredentialID: "a", AuthenticatorData: "AA", ClientDataJSON: "AQ", Signature: "Ag"}
	e.Extra = "abc"
	want = "lionkey-log-v1\n0\n-\ngenesis\n" + logHash("A<&") + "\n" + logHash("a\nAA\nAQ\nAg") + "\n" + logHash("a=AQ\nz=AA\n") + "\n" + logHash("abc") + "\nm"
	if EntrySigningMessage(e) != want {
		t.Fatal("message with optional fields")
	}
}
func TestMarshalLogEntryJSONRoundTrip(t *testing.T) {
	e := logTestEntry()
	b, err := MarshalLogEntryJSON(e)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), `\u003c`) || !strings.HasPrefix(string(b), `{"seq":0,"prev":"-","type":"genesis","text":"A<&","signer":`) {
		t.Fatal(string(b))
	}
	got, err := ParseLogEntryJSON(b)
	if err != nil || !reflect.DeepEqual(got, e) {
		t.Fatalf("%+v %v", got, err)
	}
}
func logNegativeVectors() map[string]string {
	b, _ := MarshalLogEntryJSON(logTestEntry())
	s := string(b)
	return map[string]string{"SEQ": strings.Replace(s, `"seq"`, `"SEQ"`, 1), "Seq": strings.Replace(s, `"seq"`, `"Seq"`, 1), "Prev": strings.Replace(s, `"prev"`, `"Prev"`, 1), "unknown": strings.Replace(s, "{", `{"unknown":1,`, 1), "proto": strings.Replace(s, "{", `{"__proto__":1,`, 1), "decimal": strings.Replace(s, `"seq":0`, `"seq":1.0`, 1), "exponent": strings.Replace(s, `"seq":0`, `"seq":1e0`, 1), "dup seq decimal": strings.Replace(s, `"seq":0`, `"seq":1.0,"seq":0`, 1), "dup seq exponent": strings.Replace(s, `"seq":0`, `"seq":0e0,"seq":0`, 1), "negative": strings.Replace(s, `"seq":0`, `"seq":-1`, 1), "negative zero": strings.Replace(s, `"seq":0`, `"seq":-0`, 1), "unsafe": strings.Replace(s, `"seq":0`, `"seq":9007199254740992`, 1), "string": strings.Replace(s, `"seq":0`, `"seq":"1"`, 1), "leading zero": strings.Replace(s, `"seq":0`, `"seq":01`, 1), "null": strings.Replace(s, `"text":"A<&"`, `"text":null`, 1), "approval null": strings.Replace(s, `"signer"`, `"approval":null,"signer"`, 1), "approval extra": strings.Replace(s, `"signer"`, `"approval":{"credential_id":"a","authenticator_data":"AA","client_data_json":"AA","signature":"AA","x":"a"},"signer"`, 1), "approval missing": strings.Replace(s, `"signer"`, `"approval":{"credential_id":"a"},"signer"`, 1), "passkey extra": strings.Replace(s, `"signer"`, `"passkeys":[{"id":"a","cose":"AA","x":"a"}],"signer"`, 1), "empty passkeys": strings.Replace(s, `"signer"`, `"passkeys":[],"signer"`, 1), "empty extra": strings.Replace(s, `"signer"`, `"extra":"","signer"`, 1), "trailing": s + "{}", "bom": "\ufeff" + s, "unicode": strings.Replace(s, "A<&", "é", 1), "tab": strings.Replace(s, "A<&", `\t`, 1), "surrogate": strings.Replace(s, "A<&", `\ud800`, 1), "upper prev": strings.Replace(s, `"prev":"-"`, `"prev":"`+strings.Repeat("A", 64)+`"`, 1), "padding": strings.Replace(s, strings.Repeat("A", 86), strings.Repeat("A", 86)+"=", 1), "trailing bits": strings.Replace(s, strings.Repeat("A", 86), strings.Repeat("A", 85)+"B", 1), "size": s + strings.Repeat(" ", 65537-len(s))}
}
func TestParseLogEntryJSONRejects(t *testing.T) {
	for name, raw := range logNegativeVectors() {
		t.Run(name, func(t *testing.T) {
			if _, err := ParseLogEntryJSON([]byte(raw)); err == nil {
				t.Fatal("accepted")
			}
		})
	}
}
func TestParseLogEntryJSONAccepts(t *testing.T) {
	b, _ := MarshalLogEntryJSON(logTestEntry())
	raw := strings.Replace(string(b), `"seq":0`, `"seq":1,"seq":9007199254740991`, 1)
	raw = strings.Replace(raw, "A<&", `\u0041`, 1)
	e, err := ParseLogEntryJSON([]byte(" \n" + raw + " "))
	if err != nil || e.Seq != 9007199254740991 || e.Text != "A" {
		t.Fatalf("%+v %v", e, err)
	}
}
func TestSignEntry(t *testing.T) {
	e := logTestEntry()
	sk := ed25519.NewKeyFromSeed(make([]byte, 32))
	if SignEntry(&e, "m", sk) != nil {
		t.Fatal("sign")
	}
	sig, _ := DecodeBase64(e.Sig)
	if !ed25519.Verify(sk.Public().(ed25519.PublicKey), []byte(EntrySigningMessage(e)), sig) {
		t.Fatal("signature")
	}
}

type logCorpusRow struct {
	JSON           string `json:"json"`
	OK             bool   `json:"go_ok"`
	Serialized     string `json:"serialized,omitempty"`
	SigningMessage string `json:"signing_message,omitempty"`
	Hash           string `json:"hash,omitempty"`
}

func corpusRow(raw string) logCorpusRow {
	row := logCorpusRow{JSON: raw}
	e, err := ParseLogEntryJSON([]byte(raw))
	if err == nil {
		b, er := MarshalLogEntryJSON(e)
		if er == nil {
			row.OK = true
			row.Serialized = string(b)
			row.SigningMessage = EntrySigningMessage(e)
			row.Hash = EntryHash(e)
		}
	}
	return row
}
func seedTrustLog(t testing.TB) *testLog {
	l := newTestLog(t)
	l.mustApply(l.genesis())
	l.mustApply(l.setRecovery("m1"))
	l.mustApply(l.enroll("m1", "m2"))
	l.mustApply(l.revokeGrant("m1", "m2", "item=label", l.now))
	l.mustApply(l.revokeMachine("m1", "m2", l.now))
	l.mustApply(l.recoverMachine("r1", []string{"m1"}, l.now))
	l.mustApply(l.freezeRecover("m1", 5, "r1", false))
	l.mustApply(l.freezeRecover("m1", 5, "r1", false))
	l.mustApply(l.freezeRecover("m1", 5, "r1", true))
	l.mustApply(l.cancelRecover("m1", 5, "r1", l.now))
	l.mustApply(l.enroll2("m1", "m3", "lan"))
	l.mustApply(l.relabel("m1", "i1", "openai:api", "openai:main", l.now))
	return l
}

func TestWriteLogCorpus(t *testing.T) {
	if os.Getenv("LIONKEY_WRITE_VECTORS") != "1" {
		t.Skip("vector generation disabled")
	}
	l := seedTrustLog(t)
	var rows []logCorpusRow
	var rawEntries [][]byte
	for _, entry := range l.entries {
		b, err := MarshalLogEntryJSON(entry)
		if err != nil {
			t.Fatal(err)
		}
		rawEntries = append(rawEntries, b)
		rows = append(rows, corpusRow(string(b)))
	}
	// The third freeze without approval is codec-valid but rejected by the log rules.
	negative := l.entries[8]
	negative.Approval = nil
	negative.Sig = ""
	if err := SignEntry(&negative, "m1", l.keys["m1"]); err != nil {
		t.Fatal(err)
	}
	negativeJSON, err := MarshalLogEntryJSON(negative)
	if err != nil {
		t.Fatal(err)
	}
	rows = append(rows, corpusRow(string(negativeJSON)))
	base, err := MarshalLogEntryJSON(logTestEntry())
	if err != nil {
		t.Fatal(err)
	}
	raw := string(base)
	for _, variant := range []string{
		" \n" + raw + " ",
		strings.Replace(raw, `"seq":0`, `"seq":1,"seq":0`, 1),
		strings.Replace(raw, "A<&", `\u0041`, 1),
		strings.Replace(raw, `"seq":0`, `"seq":9007199254740991`, 1),
	} {
		rows = append(rows, corpusRow(variant))
	}
	// These entries exercise codec ordering independently of the log rules.
	for _, passkeys := range [][]Passkey{
		{{ID: "z", COSE: "AA"}, {ID: "a", COSE: "AQ"}},
		{{ID: "z", COSE: "AA"}, {ID: "a", COSE: "AQ"}, {ID: "m", COSE: "Ag"}},
	} {
		for _, withOptional := range []bool{false, true} {
			entry := logTestEntry()
			entry.Passkeys = passkeys
			if withOptional {
				entry.Approval = &Assertion{CredentialID: "a", AuthenticatorData: "AA", ClientDataJSON: "AQ", Signature: "Ag"}
				entry.Extra = "abc"
			}
			b, err := MarshalLogEntryJSON(entry)
			if err != nil {
				t.Fatal(err)
			}
			row := corpusRow(string(b))
			if !row.OK {
				t.Fatal("multi-passkey corpus entry rejected")
			}
			rows = append(rows, row)
		}
	}
	negativeVectors := logNegativeVectors()
	keys := make([]string, 0, len(negativeVectors))
	for key := range negativeVectors {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		rows = append(rows, corpusRow(negativeVectors[key]))
	}
	rng := rand.New(rand.NewPCG(42, 73))
	numbers := []string{"1.0", "1e0", "-0", "01", "9007199254740992"}
	for i := 0; i < 300; i++ {
		source := rawEntries[rng.IntN(len(rawEntries))]
		v := append([]byte(nil), source...)
		pos := rng.IntN(len(v))
		switch i % 5 {
		case 0:
			v[pos] ^= byte(1 + rng.IntN(127))
		case 1:
			v = append(v[:pos], append([]byte{byte(32 + rng.IntN(95))}, v[pos:]...)...)
		case 2:
			v = append(v[:pos], v[pos+1:]...)
		case 3:
			end := strings.IndexByte(string(v), ',')
			v = []byte(`{"seq":` + numbers[rng.IntN(len(numbers))] + string(v[end:]))
		case 4:
			v = []byte(strings.Replace(string(v), `"seq"`, `"Seq"`, 1))
		}
		rows = append(rows, corpusRow(string(v)))
	}
	out, err := json.MarshalIndent(rows, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join("testdata", "log-corpus.json"), append(out, '\n'), 0644); err != nil {
		t.Fatal(err)
	}
}
func TestLogCorpusSelfConsistent(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("testdata", "log-corpus.json"))
	if os.IsNotExist(err) {
		t.Skip("corpus not generated")
	}
	if err != nil {
		t.Fatal(err)
	}
	var rows []logCorpusRow
	if err = json.Unmarshal(b, &rows); err != nil {
		t.Fatal(err)
	}
	for _, r := range rows {
		if got := corpusRow(r.JSON); got != r {
			t.Fatalf("corpus mismatch: %+v", r)
		}
	}
}
func TestTSSerializedEntriesParse(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("testdata", "log-corpus-ts.json"))
	if os.IsNotExist(err) {
		t.Skip("TS corpus not generated")
	}
	if err != nil {
		t.Fatal(err)
	}
	var rows []struct {
		JSON       string `json:"json"`
		Serialized string `json:"ts_serialized"`
	}
	if err = json.Unmarshal(b, &rows); err != nil {
		t.Fatal(err)
	}
	for _, r := range rows {
		e, err := ParseLogEntryJSON([]byte(r.Serialized))
		if err != nil {
			t.Fatal(err)
		}
		out, err := MarshalLogEntryJSON(e)
		if err != nil || string(out) != r.Serialized {
			t.Fatalf("round trip: %v", err)
		}
	}
}
func FuzzParseLogEntryJSON(f *testing.F) {
	b, _ := MarshalLogEntryJSON(logTestEntry())
	f.Add(b)
	f.Fuzz(func(t *testing.T, b []byte) {
		e, err := ParseLogEntryJSON(b)
		if err != nil {
			return
		}
		out, err := MarshalLogEntryJSON(e)
		if err != nil {
			t.Fatal(err)
		}
		again, err := ParseLogEntryJSON(out)
		if err != nil || !reflect.DeepEqual(e, again) {
			t.Fatalf("roundtrip: %v", err)
		}
		out2, err := MarshalLogEntryJSON(again)
		if err != nil || string(out2) != string(out) {
			t.Fatal("not idempotent")
		}
	})
}
func testGenesis(t testing.TB) (TrustState, LogEntry, ed25519.PrivateKey) {
	t.Helper()
	sk := ed25519.NewKeyFromSeed(make([]byte, 32))
	cose := []byte("cose:test")
	values := map[string]string{"rp": "staging-app.lionkey.com.tw", "origin": "https://staging-app.lionkey.com.tw", "machine": "first", "name-sha256": strings.Repeat("a", 64), "enc-pub": EncodeBase64(make([]byte, 32)), "sign-pub": EncodeBase64(sk.Public().(ed25519.PublicKey)), "passkey-id": "passkey", "passkey-cose-sha256": logHash(string(cose)), "registration-challenge": EncodeBase64(make([]byte, 32)), "created": "1000"}
	text, err := BuildCanonical("lionkey-genesis-v1", values)
	if err != nil {
		t.Fatal(err)
	}
	e := LogEntry{Prev: "-", Type: "genesis", Text: text, Passkeys: []Passkey{{ID: "passkey", COSE: EncodeBase64(cose)}}}
	if err = SignEntry(&e, "first", sk); err != nil {
		t.Fatal(err)
	}
	s, err := ApplyEntry(NewTrustState(), e, fakeVerifier{}, 1000)
	if err != nil {
		t.Fatal(err)
	}
	return s, e, sk
}
func TestGenesisApplies(t *testing.T) {
	s, e, _ := testGenesis(t)
	if !s.Initialized || s.Head != EntryHash(e) || s.VaultID != logHash(e.Text) {
		t.Fatalf("bad state: %+v", s)
	}
	if _, ok := s.Active("first", 1000); !ok {
		t.Fatal("missing member")
	}
}
func TestGenesisRejects(t *testing.T) {
	_, genesis, sk := testGenesis(t)
	cases := []struct {
		name   string
		reason string
		change func(*LogEntry)
	}{
		{"bad signature", "sig", func(e *LogEntry) { e.Sig = EncodeBase64(make([]byte, 64)) }},
		{"cose hash mismatch", "cose", func(e *LogEntry) {
			e.Passkeys[0].COSE = EncodeBase64([]byte("cose:other"))
			_ = SignEntry(e, "first", sk)
		}},
		{"two passkeys", "cose", func(e *LogEntry) {
			e.Passkeys = append(e.Passkeys, e.Passkeys[0])
			_ = SignEntry(e, "first", sk)
		}},
		{"wrong prev", "prev", func(e *LogEntry) { e.Prev = strings.Repeat("a", 64) }},
		{"wrong passkey id", "cose", func(e *LogEntry) {
			e.Passkeys[0].ID = "other"
			_ = SignEntry(e, "first", sk)
		}},
		{"rejected cose", "cose", func(e *LogEntry) {
			badCOSE := []byte("invalid")
			header, values, err := ParseCanonical(e.Text)
			if err != nil {
				t.Fatal(err)
			}
			values["passkey-cose-sha256"] = logHash(string(badCOSE))
			e.Text, err = BuildCanonical(header, values)
			if err != nil {
				t.Fatal(err)
			}
			e.Passkeys[0].COSE = EncodeBase64(badCOSE)
			_ = SignEntry(e, "first", sk)
		}},
		{"approval present", "approval", func(e *LogEntry) { e.Approval = &Assertion{} }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			entry := genesis
			entry.Passkeys = append([]Passkey(nil), genesis.Passkeys...)
			tc.change(&entry)
			_, err := ApplyEntry(NewTrustState(), entry, fakeVerifier{}, 1000)
			var logErr *LogError
			if !errors.As(err, &logErr) || logErr.Reason != tc.reason {
				t.Fatalf("got %v, want reason %q", err, tc.reason)
			}
		})
	}
}
func TestApplyEntryDoesNotMutate(t *testing.T) {
	s, _, sk := testGenesis(t)
	before := s.Clone()
	text, err := BuildCanonical("lionkey-recovery-v1", map[string]string{"vault": s.VaultID, "salt": EncodeBase64(make([]byte, 16)), "recovery-pub": EncodeBase64(make([]byte, 32)), "recovery-sign-pub": EncodeBase64(make([]byte, 32)), "issued": "1000"})
	if err != nil {
		t.Fatal(err)
	}
	h := sha256.Sum256(append(append([]byte(nil), s.Passkeys["passkey"]...), []byte(text)...))
	e := LogEntry{Seq: 1, Prev: s.Head, Type: "set-recovery", Text: text, Approval: &Assertion{CredentialID: "passkey", AuthenticatorData: "AA", ClientDataJSON: "AA", Signature: EncodeBase64(h[:])}}
	_ = SignEntry(&e, "first", sk)
	_, err = ApplyEntry(s, e, fakeVerifier{}, 1000)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(s, before) {
		t.Fatal("state mutated")
	}
}
func TestApplyLogStopsAtFirstBadEntry(t *testing.T) {
	_, e, _ := testGenesis(t)
	bad := e
	bad.Seq = 4
	s, err := ApplyLog(NewTrustState(), []LogEntry{e, bad}, fakeVerifier{}, 1000)
	if err == nil || s.Head != EntryHash(e) {
		t.Fatal("did not stop at bad entry")
	}
}
func TestSeqAndPrevChecked(t *testing.T) {
	s, e, sk := testGenesis(t)
	e.Seq = 2
	e.Type = "set-recovery"
	e.Prev = s.Head
	_ = SignEntry(&e, "first", sk)
	_, err := ApplyEntry(s, e, fakeVerifier{}, 1000)
	var v *LogError
	if !errors.As(err, &v) || v.Reason != "seq" {
		t.Fatalf("%v", err)
	}
	e.Seq = 1
	e.Prev = "-"
	_, err = ApplyEntry(s, e, fakeVerifier{}, 1000)
	v = nil
	if !errors.As(err, &v) || v.Reason != "prev" {
		t.Fatalf("%v", err)
	}
}
func TestCutTypesUnknown(t *testing.T) {
	s, _, _ := testGenesis(t)
	for _, typ := range []string{"passkey-reset", "cancel-reset"} {
		_, err := ApplyEntry(s, LogEntry{Seq: 1, Prev: s.Head, Type: typ}, fakeVerifier{}, 1000)
		var v *LogError
		if !errors.As(err, &v) || v.Reason != "type" {
			t.Fatalf("%s: %v", typ, err)
		}
	}
}

func FuzzApplyEntry(f *testing.F) {
	l := seedTrustLog(f)
	raw := make([][]byte, len(l.entries))
	for i, e := range l.entries {
		var err error
		raw[i], err = MarshalLogEntryJSON(e)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(uint8(i), uint16(0), raw[i][0], uint8(0))
	}
	f.Fuzz(func(t *testing.T, index uint8, pos uint16, b byte, op uint8) {
		selected := int(index) % len(raw)
		mutated := append([]byte(nil), raw[selected]...)
		p := int(pos) % len(mutated)
		switch op % 3 {
		case 0:
			mutated[p] = b
		case 1:
			mutated = append(mutated[:p], append([]byte{b}, mutated[p:]...)...)
		case 2:
			mutated = append(mutated[:p], mutated[p+1:]...)
		}
		state := NewTrustState()
		introduced := make(map[string]bool)
		prev := "-"
		for i, original := range raw {
			data := original
			if i == selected {
				data = mutated
			}
			e, err := ParseLogEntryJSON(data)
			if err != nil {
				break
			}
			next, err := ApplyLog(state, []LogEntry{e}, fakeVerifier{}, l.now)
			if err != nil {
				break
			}
			if e.Seq != uint64(i) || e.Prev != prev {
				t.Fatal("broken accepted chain")
			}
			prev = EntryHash(e)
			if e.Type == "genesis" || e.Type == "enroll" || e.Type == "recover-machine" {
				_, values, err := ParseCanonical(e.Text)
				if err != nil {
					t.Fatal(err)
				}
				introduced[values["machine"]] = true
			}
			state = next
		}
		for id := range state.Machines {
			if !introduced[id] {
				t.Fatalf("unintroduced machine %q", id)
			}
		}
		pending := 0
		for _, recovery := range state.Recoveries {
			if !recovery.Cancelled && l.now < recovery.Effective {
				pending++
			}
		}
		if pending > 1 {
			t.Fatal("multiple pending recoveries")
		}
	})
}
