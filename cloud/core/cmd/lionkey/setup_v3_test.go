// Package main: tests for the v3 setup flow (genesis) and browser opening.
package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	cbor "github.com/fxamacker/cbor/v2"

	core "lionkey.com.tw/core"
	"lionkey.com.tw/core/client"
	"lionkey.com.tw/core/internal/qr"
)

// usePrompter replaces humanPrompterFor with a stub returning p for the test.
func usePrompter(t *testing.T, p *fakePrompter) {
	t.Helper()
	old := humanPrompterFor
	humanPrompterFor = func(string, io.Reader, io.Writer, dialogRunner, func(string) string, func(string) (string, error)) (humanPrompter, error) {
		return p, nil
	}
	t.Cleanup(func() { humanPrompterFor = old })
}

// regResponse builds a none-attestation registration response for the challenge.
func regResponse(t *testing.T, challenge string, flags byte, cose []byte) (att, cdj []byte) {
	t.Helper()
	rpHash := sha256.Sum256([]byte(fxRP))
	authData := make([]byte, 0, 37+len(cose)+2)
	authData = append(authData, rpHash[:]...)
	authData = append(authData, flags)
	authData = append(authData, make([]byte, 4)...)  // signature counter
	authData = append(authData, make([]byte, 16)...) // AAGUID
	var n [2]byte
	binary.BigEndian.PutUint16(n[:], 3)
	authData = append(authData, n[:]...)
	authData = append(authData, 1, 2, 3)
	authData = append(authData, cose...)
	em, err := cbor.CoreDetEncOptions().EncMode()
	if err != nil {
		t.Fatal(err)
	}
	att, err = em.Marshal(map[string]any{"fmt": "none", "attStmt": map[string]any{}, "authData": authData})
	if err != nil {
		t.Fatal(err)
	}
	cdj, err = json.Marshal(map[string]any{"type": "webauthn.create", "challenge": challenge, "origin": fxOrigin})
	if err != nil {
		t.Fatal(err)
	}
	return att, cdj
}

// genesisServer is a minimal fake v3 Worker for the genesis setup flow.
type genesisServer struct {
	srv            *httptest.Server
	mu             sync.Mutex
	flags          byte
	wrongChallenge bool
	forbidden      bool
	started        client.GenesisStartRequestV3
	entries        []core.LogEntry
	regCalls       int
	cose           []byte
	hits           int32
	approval       client.DutyApprovalV3
}

// newGenesisServer starts a fake Worker that reports an uninitialized vault.
func newGenesisServer(t *testing.T, flags byte) *genesisServer {
	t.Helper()
	g := &genesisServer{flags: flags, cose: testCOSE(t)}
	mux := http.NewServeMux()
	writeJSON := func(w http.ResponseWriter, v any) {
		b, _ := json.Marshal(v)
		w.Header().Set("Content-Type", "application/json")
		w.Write(b)
	}
	mux.HandleFunc("GET /v3/vault", func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&g.hits, 1)
		writeJSON(w, map[string]any{"initialized": false, "armed": false, "rp_id": fxRP, "recovery_kit": false})
	})
	mux.HandleFunc("POST /v3/genesis", func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&g.hits, 1)
		body, _ := io.ReadAll(r.Body)
		g.mu.Lock()
		decodeJSON(t, body, &g.started)
		st := g.started
		forbidden := g.forbidden
		g.mu.Unlock()
		if forbidden {
			w.WriteHeader(http.StatusForbidden)
			fmt.Fprintf(w, `{"error":%q}`, st.GenesisCode)
			return
		}
		writeJSON(w, map[string]any{"device_id": "g1", "ceremony_id": "cer1", "url": "https://evil.example/#/c/cer1"})
		_ = st
	})
	mux.HandleFunc("GET /v3/registrations/cer1", func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&g.hits, 1)
		g.mu.Lock()
		regCalls := g.regCalls
		g.regCalls++
		challenge := g.started.RegistrationChallenge
		flags := g.flags
		wrong := g.wrongChallenge
		cose := g.cose
		g.mu.Unlock()
		if regCalls == 0 {
			writeJSON(w, map[string]any{"state": "waiting"})
			return
		}
		if wrong {
			challenge = "wrong-challenge-" + challenge
		}
		att, cdj := regResponse(t, challenge, flags, cose)
		writeJSON(w, map[string]any{
			"state":              "registered",
			"credential_id":      core.EncodeBase64([]byte{1, 2, 3}),
			"attestation_object": core.EncodeBase64(att),
			"client_data_json":   core.EncodeBase64(cdj),
		})
	})
	mux.HandleFunc("POST /v3/log", func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&g.hits, 1)
		body, _ := io.ReadAll(r.Body)
		var wrap struct {
			Entry string `json:"entry"`
		}
		_ = json.Unmarshal(body, &wrap)
		e, err := core.ParseLogEntryJSON([]byte(wrap.Entry))
		if err != nil {
			w.WriteHeader(400)
			writeJSON(w, map[string]any{"error": "bad_entry"})
			return
		}
		g.mu.Lock()
		g.entries = append(g.entries, e)
		g.mu.Unlock()
		writeJSON(w, map[string]any{"ok": true, "seq": e.Seq, "hash": core.EntryHash(e)})
	})
	mux.HandleFunc("GET /v3/log", func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&g.hits, 1)
		g.mu.Lock()
		entries := append([]core.LogEntry(nil), g.entries...)
		g.mu.Unlock()
		strs := make([]string, len(entries))
		headSeq := int64(-1)
		for i, e := range entries {
			b, err := core.MarshalLogEntryJSON(e)
			if err != nil {
				t.Error(err)
			}
			strs[i] = string(b)
			headSeq = int64(e.Seq)
		}
		writeJSON(w, map[string]any{"entries": strs, "head_seq": headSeq})
	})
	mux.HandleFunc("POST /v3/requests", func(w http.ResponseWriter, r *http.Request) {
		var req client.ApprovalRequestV3
		_ = json.NewDecoder(r.Body).Decode(&req)
		g.mu.Lock()
		g.approval = client.DutyApprovalV3{ID: "appr1", Kind: req.Kind, Text: req.Text, CredentialID: core.EncodeBase64([]byte{1, 2, 3}), AuthenticatorData: "AQ", ClientDataJSON: "AQ", Signature: fakeSig(g.cose, fxRP, fxOrigin, req.Text)}
		g.mu.Unlock()
		writeJSON(w, map[string]any{"approval_id": "appr1", "url": "https://app.test/#/a/appr1"})
	})
	mux.HandleFunc("GET /v3/machine/duties", func(w http.ResponseWriter, r *http.Request) {
		g.mu.Lock()
		row := g.approval
		g.mu.Unlock()
		writeJSON(w, map[string]any{"approvals": []client.DutyApprovalV3{row}, "ceremonies": []any{}, "recovery_wraps_needed": []any{}, "pending_recoveries": []any{}})
	})
	mux.HandleFunc("POST /v3/approvals/appr1/executed", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, map[string]bool{"ok": true})
	})
	mux.HandleFunc("GET /v3/machine/sync", func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&g.hits, 1)
		writeJSON(w, map[string]any{"log_head": nil, "items": []any{}})
	})
	g.srv = httptest.NewServer(mux)
	t.Cleanup(g.srv.Close)
	return g
}

// setupGenesisCommon prepares a fresh LIONKEY_HOME, fake server, deps and prompter.
func setupGenesisCommon(t *testing.T, flags byte) (*genesisServer, []string, setupDeps, *fakeRunner, *fakePrompter, string) {
	t.Helper()
	setRPEnv(t)
	home := filepath.Join(t.TempDir(), "lk")
	t.Setenv("LIONKEY_HOME", home)
	g := newGenesisServer(t, flags)
	args := []string{"--api", g.srv.URL, "--name", "mac", "--no-browser"}
	deps, runner := testSetupDeps(t.TempDir())
	p := &fakePrompter{gui: true, yesno: []bool{false}, secrets: []string{" test-code "}}
	usePrompter(t, p)
	return g, args, deps, runner, p, home
}

// fileExists reports whether path exists.
func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

// TestSetupGenesisPinsRegisteredPasskey verifies a full genesis setup pins the passkey.
func TestSetupGenesisPinsRegisteredPasskey(t *testing.T) {
	g, args, deps, _, p, home := setupGenesisCommon(t, 0x5d)
	var out bytes.Buffer
	if err := runSetupWith(context.Background(), args, strings.NewReader(""), &out, deps); err != nil {
		t.Fatal(err)
	}
	s := out.String()
	if !strings.Contains(s, "TELL THE USER: "+T_GENESIS) {
		t.Errorf("missing genesis tell-user text; got %q", s)
	}
	if !strings.Contains(s, "https://app.test/#/c/cer1") {
		t.Errorf("missing ceremony link; got %q", s)
	}
	if strings.Contains(s, "evil.example") {
		t.Error("server-supplied URL leaked into output")
	}
	if !strings.Contains(s, "記錄：seq 0 · ") {
		t.Errorf("missing log head line; got %q", s)
	}
	entries, err := (&client.TrustStore{Dir: home}).Load()
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 {
		t.Fatalf("want 1 trust entry, got %d", len(entries))
	}
	e := entries[0]
	if e.Type != "genesis" {
		t.Errorf("entry type = %q, want genesis", e.Type)
	}
	if len(e.Passkeys) != 1 || e.Passkeys[0].COSE != core.EncodeBase64(g.cose) || e.Passkeys[0].ID != core.EncodeBase64([]byte{1, 2, 3}) {
		t.Errorf("passkey not pinned correctly: %+v", e.Passkeys)
	}
	_, values, err := core.ParseCanonical(e.Text)
	if err != nil {
		t.Fatal(err)
	}
	if values["registration-challenge"] != g.started.RegistrationChallenge {
		t.Errorf("challenge mismatch: %q vs %q", values["registration-challenge"], g.started.RegistrationChallenge)
	}
	if values["machine"] != "g1" {
		t.Errorf("machine = %q, want g1", values["machine"])
	}
	dev, err := client.NewFileKeyStore(home).Load()
	if err != nil {
		t.Fatal(err)
	}
	if dev.DeviceID != "g1" {
		t.Errorf("device id = %q, want g1", dev.DeviceID)
	}
	_ = p
}

// TestSetupGenesisRejectsWrongChallenge verifies a mismatched challenge aborts with nothing saved.
func TestSetupGenesisRejectsWrongChallenge(t *testing.T) {
	g, args, deps, _, _, home := setupGenesisCommon(t, 0x5d)
	g.wrongChallenge = true
	var out bytes.Buffer
	if err := runSetupWith(context.Background(), args, strings.NewReader(""), &out, deps); err == nil {
		t.Fatal("expected an error for a wrong registration challenge")
	}
	if fileExists(filepath.Join(home, client.TrustFileName)) {
		t.Error("trust.json was saved despite failure")
	}
	if fileExists(filepath.Join(home, "device.json")) {
		t.Error("device.json was saved despite failure")
	}
	if len(g.entries) != 0 {
		t.Errorf("server log has %d entries, want 0", len(g.entries))
	}
}

// TestSetupGenesisRejectsUnsyncedPasskey verifies a passkey without backup eligibility is refused.
func TestSetupGenesisRejectsUnsyncedPasskey(t *testing.T) {
	g, args, deps, _, _, home := setupGenesisCommon(t, 0x45)
	var out bytes.Buffer
	if err := runSetupWith(context.Background(), args, strings.NewReader(""), &out, deps); err == nil {
		t.Fatal("expected an error for an unsynced passkey")
	}
	s := out.String()
	if !strings.Contains(s, T_NOT_SYNCED) {
		t.Errorf("missing T_NOT_SYNCED; got %q", s)
	}
	if fileExists(filepath.Join(home, client.TrustFileName)) || fileExists(filepath.Join(home, "device.json")) {
		t.Error("files were saved despite unsynced passkey")
	}
	if len(g.entries) != 0 {
		t.Errorf("server log has %d entries, want 0", len(g.entries))
	}
}

// TestSetupGenesisNeverPrintsRecoveryCode verifies the recovery code only appears in the dialog, never stdout.
func TestSetupGenesisNeverPrintsRecoveryCode(t *testing.T) {
	useFakeVerifier(t)
	g, args, deps, _, p, _ := setupGenesisCommon(t, 0x5d)
	p.choices = []string{"紙本恢復碼"} // E2E-8 R1: T_E8_RECOVERY_CHOICE replaces the YesNo
	code := fxRecoveryCode(t)
	plain := strings.ReplaceAll(code, "-", "")
	p.secrets = []string{"test-code", plain[len(plain)-4:]}
	oldRand := recoveryRand
	buf := append(append([]byte{}, bytes.Repeat([]byte{3}, 16)...), bytes.Repeat([]byte{4}, 16)...)
	recoveryRand = bytes.NewReader(buf)
	t.Cleanup(func() { recoveryRand = oldRand })
	var out bytes.Buffer
	if err := runSetupWith(context.Background(), args, strings.NewReader(""), &out, deps); err != nil {
		t.Fatal(err)
	}
	s := out.String()
	if strings.Contains(s, code) || strings.Contains(s, plain) {
		t.Errorf("recovery code leaked to stdout: %q", s)
	}
	found := false
	for _, show := range p.shows {
		if strings.Contains(show, code) {
			found = true
		}
	}
	if !found {
		t.Errorf("recovery code not shown in dialog; shows = %v", p.shows)
	}
	g.mu.Lock()
	n := len(g.entries)
	second := core.LogEntry{}
	if n >= 2 {
		second = g.entries[1]
	}
	g.mu.Unlock()
	if n != 2 {
		t.Fatalf("want 2 log entries, got %d", n)
	}
	if second.Type != "set-recovery" {
		t.Errorf("second entry type = %q, want set-recovery", second.Type)
	}
}

// TestSetupGenesisKitSkippable verifies the recovery kit can be deferred.
func TestSetupGenesisKitSkippable(t *testing.T) {
	g, args, deps, _, p, _ := setupGenesisCommon(t, 0x5d)
	p.choices = []string{"稍後"}
	var out bytes.Buffer
	if err := runSetupWith(context.Background(), args, strings.NewReader(""), &out, deps); err != nil {
		t.Fatal(err)
	}
	s := out.String()
	if !strings.Contains(s, "lionkey recovery-kit") {
		t.Errorf("missing deferral hint; got %q", s)
	}
	g.mu.Lock()
	n := len(g.entries)
	g.mu.Unlock()
	if n != 1 {
		t.Errorf("want 1 log entry, got %d", n)
	}
}

// TestSetupRefusesConfirmFlag verifies --confirm in argv never reaches the server.
func TestSetupRefusesConfirmFlag(t *testing.T) {
	setRPEnv(t)
	home := filepath.Join(t.TempDir(), "lk")
	t.Setenv("LIONKEY_HOME", home)
	g := newGenesisServer(t, 0x5d)
	deps, _ := testSetupDeps(t.TempDir())
	for _, args := range [][]string{
		{"--api", g.srv.URL, "--confirm", "a b c"},
		{"--api=" + g.srv.URL, "--confirm=a-b-c"},
	} {
		var out bytes.Buffer
		err := runSetupWith(context.Background(), args, strings.NewReader(""), &out, deps)
		if err == nil {
			t.Fatalf("expected usage error for %v", args)
		}
		if classifyError(err) != exitUsage {
			t.Errorf("args %v: classifyError = %v, want exitUsage", args, classifyError(err))
		}
	}
	if atomic.LoadInt32(&g.hits) != 0 {
		t.Errorf("server saw %d requests, want 0", g.hits)
	}
}

// TestOpenBrowserCommandPerOS verifies the browser command per platform.
func TestOpenBrowserCommandPerOS(t *testing.T) {
	ctx := context.Background()
	link := "https://app.test/#/c/cer1"
	for _, tc := range []struct {
		goos string
		want []string
	}{
		{"darwin", []string{"open", link}},
		{"linux", []string{"xdg-open", link}},
		{"windows", []string{"rundll32", "url.dll,FileProtocolHandler", link}},
	} {
		deps, runner := testSetupDeps(t.TempDir(), strings.TrimSuffix(tc.want[0], ".exe"))
		if err := openBrowser(ctx, tc.goos, deps, link); err != nil {
			t.Fatalf("%s: %v", tc.goos, err)
		}
		if len(runner.calls) != 1 {
			t.Fatalf("%s: %d calls, want 1", tc.goos, len(runner.calls))
		}
		if fmt.Sprint(runner.calls[0]) != fmt.Sprint(tc.want) {
			t.Errorf("%s: call = %v, want %v", tc.goos, runner.calls[0], tc.want)
		}
	}
	deps, runner := testSetupDeps(t.TempDir(), "xdg-open")
	if err := openBrowser(ctx, "linux", deps, "http://x"); err == nil {
		t.Error("http link must be refused")
	}
	if len(runner.calls) != 0 {
		t.Errorf("refused link still opened a browser: %v", runner.calls)
	}
}

// TestSetupGenesisOpensBrowserUnlessDisabled verifies the browser opens without --no-browser.
func TestSetupGenesisOpensBrowserUnlessDisabled(t *testing.T) {
	_, args, deps, runner, _, _ := setupGenesisCommon(t, 0x5d)
	args = args[:len(args)-1] // drop --no-browser
	var out bytes.Buffer
	if err := runSetupWith(context.Background(), args, strings.NewReader(""), &out, deps); err != nil {
		t.Fatal(err)
	}
	want := []string{"xdg-open", "https://app.test/#/c/cer1"}
	found := false
	for _, call := range runner.calls {
		if fmt.Sprint(call) == fmt.Sprint(want) {
			found = true
		}
	}
	if !found {
		t.Errorf("no xdg-open call for the link; calls = %v", runner.calls)
	}
}

func TestSetupGenesisCodePromptAndFlag(t *testing.T) {
	for _, mode := range []string{"prompt", "stdin", "file"} {
		t.Run(mode, func(t *testing.T) {
			g, args, deps, _, p, _ := setupGenesisCommon(t, 0x5d)
			in := strings.NewReader("")
			switch mode {
			case "stdin":
				args = append(args, "--genesis-code", "-")
				in = strings.NewReader(" flag-code \n")
			case "file":
				f := filepath.Join(t.TempDir(), "code")
				if err := os.WriteFile(f, []byte(" flag-code \n"), 0o600); err != nil {
					t.Fatal(err)
				}
				args = append(args, "--genesis-code-file", f)
			}
			var out bytes.Buffer
			if err := runSetupWith(context.Background(), args, in, &out, deps); err != nil {
				t.Fatal(err)
			}
			want := "test-code"
			if mode != "prompt" {
				want = "flag-code"
			}
			if g.started.GenesisCode != want {
				t.Error("wrong genesis code sent")
			}
			asked := strings.Join(p.asked, "\n")
			prompt := "請輸入開通碼（購買後寄到你信箱的那一組）："
			if strings.Contains(asked, prompt) != (mode == "prompt") {
				t.Errorf("unexpected secret prompt: %q", asked)
			}
			if strings.Contains(out.String(), want) {
				t.Error("code appeared in output")
			}
		})
	}
}

// TestSetupGenesisCodeNotOnCommandLine: a code typed on the command line (argv) is refused, and a
// code file readable by others is refused (12/02 review: argv leaks to ps and shell history).
func TestSetupGenesisCodeNotOnCommandLine(t *testing.T) {
	g, args, deps, _, _, _ := setupGenesisCommon(t, 0x5d)
	var out bytes.Buffer
	err := runSetupWith(context.Background(), append(args, "--genesis-code", "flag-code"), strings.NewReader(""), &out, deps)
	if err == nil || !strings.Contains(err.Error(), "不能直接寫在指令上") {
		t.Fatalf("argv code must be refused, got %v", err)
	}
	if g.started.GenesisCode != "" {
		t.Fatal("genesis must not start with an argv code")
	}
	f := filepath.Join(t.TempDir(), "code")
	if err := os.WriteFile(f, []byte("flag-code"), 0o644); err != nil {
		t.Fatal(err)
	}
	err = runSetupWith(context.Background(), append(args, "--genesis-code-file", f), strings.NewReader(""), &out, deps)
	if err == nil || !strings.Contains(err.Error(), "chmod 600") {
		t.Fatalf("world-readable code file must be refused, got %v", err)
	}
	if strings.Contains(out.String(), "flag-code") {
		t.Fatal("code leaked to output")
	}
}

func TestSetupGenesisForbiddenDoesNotLeakCode(t *testing.T) {
	g, args, deps, _, _, _ := setupGenesisCommon(t, 0x5d)
	g.forbidden = true
	var out bytes.Buffer
	err := runSetupWith(context.Background(), args, strings.NewReader(""), &out, deps)
	var ve *verificationError
	if !errors.As(err, &ve) {
		t.Fatalf("expected verificationError, got %v", err)
	}
	msg := "開通碼不對、已過期或已經用過。"
	if !strings.Contains(err.Error(), msg) {
		t.Errorf("unexpected error: %v", err)
	}
	if strings.Contains(out.String()+err.Error(), "test-code") {
		t.Error("code leaked")
	}
}

func TestSetupGenesisNoHumanAndEmptyCode(t *testing.T) {
	for _, tc := range []struct {
		name     string
		p        humanPrompter
		code     string
		supplied bool
		noHuman  bool
	}{
		{name: "no human", noHuman: true},
		{name: "empty flag", code: "  ", supplied: true},
		{name: "empty input", p: &fakePrompter{secrets: []string{"  "}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, _, err := setupGenesis(context.Background(), t.TempDir(), "https://example.com", "mac", io.Discard, setupDeps{}, true, tc.code, tc.supplied, tc.p)
			if tc.noHuman {
				if !errors.Is(err, errNoHuman) {
					t.Fatalf("expected errNoHuman, got %v", err)
				}
				return
			}
			var ce *cliError
			if !errors.As(err, &ce) || ce.code != exitUsage {
				t.Fatalf("expected cancellation usage error, got %v", err)
			}
		})
	}
}

func TestSetupJoinDoesNotAskForGenesisCode(t *testing.T) {
	setRPEnv(t)
	t.Setenv("LIONKEY_HOME", filepath.Join(t.TempDir(), "lk"))
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v3/vault" {
			t.Errorf("unexpected path: %s", r.URL.Path)
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"initialized":true,"armed":false,"rp_id":"example.com","recovery_kit":false}`)
	}))
	defer srv.Close()
	p := &fakePrompter{gui: true}
	usePrompter(t, p)
	old := joinV3
	called := false
	joinV3 = func(ctx context.Context, dir, base, name string, strict bool, pairCode string, out io.Writer, deps setupDeps, prompter humanPrompter) error {
		called = true
		return nil
	}
	t.Cleanup(func() { joinV3 = old })
	deps, _ := testSetupDeps(t.TempDir())
	var out bytes.Buffer
	if err := runSetupWith(context.Background(), []string{"--api", srv.URL, "--name", "mac", "--yes"}, strings.NewReader(""), &out, deps); err != nil {
		t.Fatal(err)
	}
	if !called {
		t.Fatal("join was not called")
	}
	if len(p.asked) != 0 {
		t.Errorf("unexpected prompt: %q", p.asked)
	}
}

func TestPrintApprovalLinkFormat(t *testing.T) {
	link := "https://app.lionkey.com.tw/#/c/abcdefghijklmnopqrstuvwxyz"
	code, err := qr.Encode([]byte(link))
	if err != nil {
		t.Fatal(err)
	}
	var colorBuf bytes.Buffer
	printApprovalLink(&colorBuf, link, false)
	out := colorBuf.String()
	if strings.Contains(out, "\x1b[30;47m") {
		t.Fatal("printApprovalLink must not use gray SGR 47 background")
	}
	if !strings.Contains(out, "\x1b[30;107m") {
		t.Fatal("printApprovalLink must use bright-white SGR 107 background")
	}
	firstURL := strings.Index(out, link)
	firstQR := strings.Index(out, "\x1b[30;107m")
	lastURL := strings.LastIndex(out, link)
	if firstURL < 0 || firstQR < 0 || !(firstURL < firstQR && firstQR < lastURL) {
		t.Fatalf("expected URL before and after QR block (firstURL=%d, firstQR=%d, lastURL=%d)", firstURL, firstQR, lastURL)
	}
	wantWidth := code.Size() + 2*qr.DefaultQuietZone
	qrLines := 0
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(line, "\x1b[30;107m") {
			qrLines++
			inner := strings.TrimSuffix(strings.TrimPrefix(line, "\x1b[30;107m"), "\x1b[0m")
			if got := len([]rune(inner)); got != wantWidth {
				t.Fatalf("QR line width = %d, want %d (size=%d, quiet=%d)", got, wantWidth, code.Size(), qr.DefaultQuietZone)
			}
		}
	}
	if wantLines := (wantWidth + 1) / 2; qrLines != wantLines {
		t.Fatalf("QR line count = %d, want %d", qrLines, wantLines)
	}

	var plainBuf bytes.Buffer
	printApprovalLink(&plainBuf, link, true)
	plain := plainBuf.String()
	if strings.Contains(plain, "\x1b[") {
		t.Fatal("noColor printApprovalLink must not contain ANSI escapes")
	}
	if strings.Count(plain, link) != 2 {
		t.Fatalf("noColor output should include URL twice, got %d", strings.Count(plain, link))
	}
}
