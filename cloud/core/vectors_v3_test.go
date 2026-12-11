package core

// V1 (E2E-7 plan v2): cross-language vectors for lk3. TestWriteV3Vectors writes testdata/v3-vectors.json
// (LIONKEY_WRITE_VECTORS=1); TestV3Vectors recomputes every row in Go; cloud/worker/test/v3-vectors.test.ts
// recomputes the same rows in TypeScript. See docs/hardening-20261117/v3-conformance.md.

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
)

type v3WordsRow struct {
	BytesHex string `json:"bytes_hex"`
	N        int    `json:"n"`
	Words    string `json:"words"`
}
type v3ParseRow struct {
	Typed string `json:"typed"`
	Want  string `json:"want"`
	GoOK  bool   `json:"go_ok"`
}
type v3MachineWordsRow struct {
	EncPub  string `json:"enc_pub"`
	SignPub string `json:"sign_pub"`
	Words   string `json:"words"`
}
type v3EnrollRow struct {
	EncPub          string `json:"enc_pub"`
	SignPub         string `json:"sign_pub"`
	RN              string `json:"r_n"`
	NonceM          string `json:"nonce_m"`
	VerifierSignPub string `json:"verifier_sign_pub"`
	VaultID         string `json:"vault_id"`
	Commit          string `json:"commit"`
	Full            string `json:"sas_full"`
	SAS             string `json:"sas"`
	Confirm         string `json:"confirm"`
}
type v3TextRow struct {
	Name   string            `json:"name"`
	Header string            `json:"header"`
	Values map[string]string `json:"values"`
	Text   string            `json:"text"`
}
type v3LogRow struct {
	JSON           string `json:"json"`
	SigningMessage string `json:"signing_message"`
	Hash           string `json:"hash"`
	SignerPub      string `json:"signer_pub"`
}
type v3Vectors struct {
	WordlistSHA256 string              `json:"wordlist_sha256"`
	Words          []v3WordsRow        `json:"words"`
	ParseWords     []v3ParseRow        `json:"parse_words"`
	MachineWords   []v3MachineWordsRow `json:"machine_words"`
	Enroll         []v3EnrollRow       `json:"enroll"`
	Texts          []v3TextRow         `json:"texts"`
	Log            []v3LogRow          `json:"log"`
	LogNow         int64               `json:"log_now"`
	RejectedFreeze v3LogRow            `json:"rejected_freeze"`
}

func v3WordlistSHA256() string {
	h := sha256.New()
	for i := 0; i < WordCount; i++ {
		h.Write([]byte(Word(i) + "\n"))
	}
	return hex.EncodeToString(h.Sum(nil))
}

func v3WordsRowFor(t testing.TB, b []byte, n int) v3WordsRow {
	t.Helper()
	w, err := Words(b, n)
	if err != nil {
		t.Fatal(err)
	}
	return v3WordsRow{BytesHex: hex.EncodeToString(b[:8]), N: n, Words: JoinWords(w)}
}

func v3EnrollRowFor(t testing.TB, encPub, signPub, rN, nonceM, verifier []byte, vaultID string) v3EnrollRow {
	t.Helper()
	bundle, err := PKBundle(encPub, signPub)
	if err != nil {
		t.Fatal(err)
	}
	commit, err := EnrollCommit(bundle, rN)
	if err != nil {
		t.Fatal(err)
	}
	full, sas, confirm, err := EnrollSAS(bundle, rN, nonceM, verifier, vaultID)
	if err != nil {
		t.Fatal(err)
	}
	return v3EnrollRow{
		EncPub: EncodeBase64(encPub), SignPub: EncodeBase64(signPub), RN: EncodeBase64(rN), NonceM: EncodeBase64(nonceM),
		VerifierSignPub: EncodeBase64(verifier), VaultID: vaultID, Commit: hex.EncodeToString(commit),
		Full: hex.EncodeToString(full), SAS: JoinWords(sas), Confirm: JoinWords(confirm),
	}
}

// v3ParseInputs are typed strings checked against want with CheckEnrollWords (Go) and enrollWordsMatch (TS).
func v3ParseInputs() []v3ParseRow {
	const want = "acid-acorn-zoom-yolk"
	typed := []string{
		"acid acorn zoom yolk", "acid-acorn-zoom-yolk", "ACID Acorn ZOOM yolk", "acid,acorn\uff0czoom\u3001yolk",
		"acid\tacorn  zoom - yolk", "  acid acorn zoom yolk  ", "acid\nacorn\rzoom\vyolk", "acid\facorn zoom yolk",
		"acid\u00a0acorn zoom yolk", "acid\u3000acorn zoom yolk", "acid\u2028acorn zoom yolk", "acid\u1680acorn zoom yolk",
		"acid\u0085acorn zoom yolk", "acid\ufeffacorn zoom yolk", "acid acorn zoom yo-yo", "acid acorn zoom yoyo",
		"acid acorn zoom", "acid acorn zoom yolk yolk", "acid acorn yolk zoom", "acidd acorn zoom yolk",
		"", "----", "acid;acorn;zoom;yolk", "acid.acorn.zoom.yolk", "\uff41\uff43\uff49\uff44 acorn zoom yolk",
		"AC\u0130D acorn zoom yolk", "acid acorn zoom yolK", "acid acorn zoom yol\u212a", "acid acorn zoom yolk\u200b",
		"acid_acorn_zoom_yolk", "acid\u2029acorn zoom yolk", "acid\u202facorn zoom yolk", "acid\u205facorn zoom yolk",
		"acid\u2000acorn zoom yolk", "acid\u200aacorn zoom yolk", "acid\u180eacorn zoom yolk", "acid\u0000acorn zoom yolk",
		"\u0130\u0130 acid acorn zoom yolk",
	}
	rows := make([]v3ParseRow, 0, len(typed)+1)
	for _, s := range typed {
		rows = append(rows, v3ParseRow{Typed: s, Want: want})
	}
	// "yo-yo" never appears in texts: index 1285 is "yolk" on both sides.
	first := Word(0) + "-" + Word(1) + "-" + Word(2) + "-" + Word(1285)
	rows = append(rows, v3ParseRow{Typed: strings.ReplaceAll(first, "-", " "), Want: first})
	return rows
}

func buildV3Vectors(t testing.TB) v3Vectors {
	t.Helper()
	v := v3Vectors{WordlistSHA256: v3WordlistSHA256()}

	// Words: base-1296 digits, including index 1285 ("yolk", replacing "yo-yo") in every position.
	inputs := [][]byte{make([]byte, 8), bytes.Repeat([]byte{0xff}, 8), {1, 2, 3, 4, 5, 6, 7, 8}}
	for pos := 0; pos < 4; pos++ {
		val := uint64(1285)
		for i := 0; i < pos; i++ {
			val *= WordCount
		}
		b := make([]byte, 8)
		binary.BigEndian.PutUint64(b, val)
		inputs = append(inputs, b)
	}
	for i := 0; i < 8; i++ {
		h := sha256.Sum256([]byte("v3-words:" + strconv.Itoa(i)))
		inputs = append(inputs, h[:8])
	}
	for _, b := range inputs {
		for _, n := range []int{1, 3, 4, 6} {
			v.Words = append(v.Words, v3WordsRowFor(t, b, n))
		}
	}

	for _, row := range v3ParseInputs() {
		row.GoOK = CheckEnrollWords(row.Typed, strings.Split(row.Want, "-"))
		v.ParseWords = append(v.ParseWords, row)
	}

	// Machine words: the hand-computed vector (enc=0x01×32, sign=0x02×32) first.
	pairs := [][2][]byte{{bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32)}, {bytes.Repeat([]byte{2}, 32), bytes.Repeat([]byte{1}, 32)}}
	for i := 0; i < 6; i++ {
		e := sha256.Sum256([]byte("v3-enc:" + strconv.Itoa(i)))
		s := sha256.Sum256([]byte("v3-sign:" + strconv.Itoa(i)))
		pairs = append(pairs, [2][]byte{e[:], s[:]})
	}
	for _, p := range pairs {
		w, err := MachineWords(p[0], p[1])
		if err != nil {
			t.Fatal(err)
		}
		v.MachineWords = append(v.MachineWords, v3MachineWordsRow{EncPub: EncodeBase64(p[0]), SignPub: EncodeBase64(p[1]), Words: JoinWords(w)})
	}

	// Enroll commit and SAS/confirm.
	for i := 0; i < 6; i++ {
		d := func(tag string, n int) []byte { h := sha256.Sum256([]byte(tag + ":" + strconv.Itoa(i))); return h[:n] }
		vault := hex.EncodeToString(d("v3-vault", 32))
		v.Enroll = append(v.Enroll, v3EnrollRowFor(t, d("v3-enc", 32), d("v3-sign", 32), d("v3-rn", 32), d("v3-nonce", 16), d("v3-verifier", 32), vault))
	}

	// A full log with every v1 entry type, built by the trust-log test helpers (fixed seeds and clock).
	l := seedTrustLog(t)
	v.LogNow = l.now
	pubs := map[string]string{}
	for id, k := range l.keys {
		pubs[id] = EncodeBase64(k.Public().(ed25519.PublicKey))
	}
	pubs["recovery"] = EncodeBase64(l.recovery.SignPub) // the signer "recovery" uses the recovery key, not l.keys["recovery"]
	for _, e := range l.entries {
		b, err := MarshalLogEntryJSON(e)
		if err != nil {
			t.Fatal(err)
		}
		v.Log = append(v.Log, v3LogRow{JSON: string(b), SigningMessage: EntrySigningMessage(e), Hash: EntryHash(e), SignerPub: pubs[e.Signer]})
		h, values, err := ParseCanonical(e.Text)
		if err != nil {
			t.Fatal(err)
		}
		name := e.Type
		if h == ApprovalHeader {
			name = "approval/" + values["kind"]
		}
		v.Texts = append(v.Texts, v3TextRow{Name: name + "@" + strconv.FormatUint(e.Seq, 10), Header: h, Values: values, Text: e.Text})
		if e.Type == "enroll" && values["kind"] == "enroll" {
			// The log's own enroll: its commit and SAS recomputed from the entry fields.
			rN, err := DecodeBase64(e.Extra)
			if err != nil {
				t.Fatal(err)
			}
			enc, _ := DecodeBase64(values["enc-pub"])
			sign, _ := DecodeBase64(values["sign-pub"])
			nonce, _ := DecodeBase64(values["nonce-m"])
			ver, _ := DecodeBase64(pubs[values["verifier"]])
			v.Enroll = append(v.Enroll, v3EnrollRowFor(t, enc, sign, rN, nonce, ver, values["vault"]))
		}
	}
	// Same third-freeze state, but without the required approval.
	negative := l.entries[8]
	negative.Approval = nil
	if err := SignEntry(&negative, "m1", l.keys["m1"]); err != nil {
		t.Fatal(err)
	}
	negativeJSON, err := MarshalLogEntryJSON(negative)
	if err != nil {
		t.Fatal(err)
	}
	v.RejectedFreeze = v3LogRow{JSON: string(negativeJSON), SigningMessage: EntrySigningMessage(negative), Hash: EntryHash(negative), SignerPub: pubs[negative.Signer]}
	// Approval kind "grant" never enters the log; build one over the log's vault.
	m2 := l.keys["m2"].Public().(ed25519.PublicKey)
	fp := sha256.Sum256(m2)
	mw, err := MachineWords(l.encPubs["m2"], m2)
	if err != nil {
		t.Fatal(err)
	}
	grant := map[string]string{"kind": "grant", "vault": l.state.VaultID, "rp": l.state.RPID, "target": "m2", "target-fp": hex.EncodeToString(fp[:8]),
		"target-words": JoinWords(mw), "items": "a1=openai:api,b2=line:family-channel-secret", "lasts": "until-revoked",
		"issued": strconv.FormatInt(l.now, 10), "nonce": EncodeBase64(bytes.Repeat([]byte{9}, 16))}
	text, err := BuildCanonical(ApprovalHeader, grant)
	if err != nil {
		t.Fatal(err)
	}
	v.Texts = append(v.Texts, v3TextRow{Name: "approval/grant", Header: ApprovalHeader, Values: grant, Text: text})
	return v
}

func TestWriteV3Vectors(t *testing.T) {
	if os.Getenv("LIONKEY_WRITE_VECTORS") != "1" {
		t.Skip("set LIONKEY_WRITE_VECTORS=1")
	}
	out, err := json.MarshalIndent(buildV3Vectors(t), "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join("testdata", "v3-vectors.json"), append(out, '\n'), 0644); err != nil {
		t.Fatal(err)
	}
}

// TestV3Vectors recomputes the committed file in Go, row by row, and checks the log applies.
func TestV3Vectors(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("testdata", "v3-vectors.json"))
	if err != nil {
		t.Fatal(err)
	}
	var got v3Vectors
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err = dec.Decode(&got); err != nil {
		t.Fatal(err)
	}
	if got.WordlistSHA256 != v3WordlistSHA256() || Word(1285) != "yolk" {
		t.Fatal("wordlist")
	}
	for _, r := range got.Words {
		raw, err := hex.DecodeString(r.BytesHex)
		if err != nil || v3WordsRowFor(t, raw, r.N) != r {
			t.Fatalf("words row %+v", r)
		}
	}
	for _, r := range got.ParseWords {
		if CheckEnrollWords(r.Typed, strings.Split(r.Want, "-")) != r.GoOK {
			t.Fatalf("parse row %q", r.Typed)
		}
	}
	if got.MachineWords[0].Words != "clean-lair-same-sedan" {
		t.Fatalf("hand-computed machine words vector: %s", got.MachineWords[0].Words)
	}
	for _, r := range got.MachineWords {
		enc, _ := DecodeBase64(r.EncPub)
		sign, _ := DecodeBase64(r.SignPub)
		w, err := MachineWords(enc, sign)
		if err != nil || JoinWords(w) != r.Words {
			t.Fatalf("machine words row %+v", r)
		}
	}
	for _, r := range got.Enroll {
		dec := func(s string) []byte {
			x, err := DecodeBase64(s)
			if err != nil {
				t.Fatal(err)
			}
			return x
		}
		if v3EnrollRowFor(t, dec(r.EncPub), dec(r.SignPub), dec(r.RN), dec(r.NonceM), dec(r.VerifierSignPub), r.VaultID) != r {
			t.Fatalf("enroll row %+v", r)
		}
	}
	for _, r := range got.Texts {
		text, err := BuildCanonical(r.Header, r.Values)
		if err != nil || text != r.Text {
			t.Fatalf("text %s build: %v", r.Name, err)
		}
		h, values, err := ParseCanonical(r.Text)
		if err != nil || h != r.Header || !reflect.DeepEqual(values, r.Values) {
			t.Fatalf("text %s parse: %v", r.Name, err)
		}
	}
	var entries []LogEntry
	prev := "-"
	for i, r := range got.Log {
		e, err := ParseLogEntryJSON([]byte(r.JSON))
		if err != nil {
			t.Fatalf("log %d: %v", i, err)
		}
		out, _ := MarshalLogEntryJSON(e)
		if string(out) != r.JSON || EntrySigningMessage(e) != r.SigningMessage || EntryHash(e) != r.Hash || e.Prev != prev || e.Seq != uint64(i) {
			t.Fatalf("log %d mismatch", i)
		}
		pub, _ := DecodeBase64(r.SignerPub)
		sig, _ := DecodeBase64(e.Sig)
		if len(pub) != ed25519.PublicKeySize || !ed25519.Verify(pub, []byte(r.SigningMessage), sig) {
			t.Fatalf("log %d signature", i)
		}
		prev = r.Hash
		entries = append(entries, e)
	}
	types := map[string]bool{}
	for _, e := range entries {
		types[e.Type] = true
	}
	for _, typ := range []string{"genesis", "set-recovery", "enroll", "revoke-grant", "revoke-machine", "recover-machine", "freeze-recover", "cancel-recover"} {
		if !types[typ] {
			t.Fatalf("log has no %s entry", typ)
		}
	}
	if _, err = ApplyLog(NewTrustState(), entries, fakeVerifier{}, got.LogNow); err != nil {
		t.Fatal(err)
	}
	negative, err := ParseLogEntryJSON([]byte(got.RejectedFreeze.JSON))
	if err != nil {
		t.Fatal(err)
	}
	beforeThird, err := ApplyLog(NewTrustState(), entries[:8], fakeVerifier{}, got.LogNow)
	if err != nil {
		t.Fatal(err)
	}
	_, err = ApplyEntry(beforeThird, negative, fakeVerifier{}, got.LogNow)
	wantReason(t, err, "approval")
	// The file must be exactly what the generator writes today (no hand edits, no stale rows).
	want, err := json.MarshalIndent(buildV3Vectors(t), "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(append(want, '\n'), b) {
		t.Fatal("testdata/v3-vectors.json is stale: regenerate with LIONKEY_WRITE_VECTORS=1 go test -run TestWriteV3Vectors")
	}
}

// TestV3CorpusRows re-checks every committed row of the two codex2 corpora that have no other Go reader, so a
// hand-edited or stale row fails in Go as well as in the TS differential tests (log-corpus.json and
// webauthn-corpus.json are re-checked by TestLogCorpusSelfConsistent and client.TestWebAuthnCorpusSelfConsistent).
func TestV3CorpusRows(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("testdata", "canonical-corpus.json"))
	if err != nil {
		t.Fatal(err)
	}
	var canon []struct {
		Text   string            `json:"text_b64"`
		OK     bool              `json:"go_ok"`
		Header string            `json:"header,omitempty"`
		Values map[string]string `json:"values,omitempty"`
	}
	if err = json.Unmarshal(b, &canon); err != nil || len(canon) == 0 {
		t.Fatal("canonical corpus", err)
	}
	for i, r := range canon {
		raw, err := base64.StdEncoding.DecodeString(r.Text)
		if err != nil {
			t.Fatal(err)
		}
		h, values, err := ParseCanonical(string(raw))
		if (err == nil) != r.OK || h != r.Header || (r.OK && !reflect.DeepEqual(values, r.Values)) {
			t.Fatalf("canonical corpus row %d disagrees with Go", i)
		}
	}
	b, err = os.ReadFile(filepath.Join("testdata", "enroll-fields-corpus.json"))
	if err != nil {
		t.Fatal(err)
	}
	var fields []enrollFieldRow
	if err = json.Unmarshal(b, &fields); err != nil || len(fields) == 0 {
		t.Fatal("enroll fields corpus", err)
	}
	for _, r := range fields {
		if enrollValidate(r.Field, r.Value) != r.GoOK {
			t.Fatalf("enroll fields corpus row %+v disagrees with Go", r)
		}
	}
}
