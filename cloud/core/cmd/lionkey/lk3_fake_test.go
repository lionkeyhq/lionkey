package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"

	core "lionkey.com.tw/core"
	"lionkey.com.tw/core/client"
)

// fakeV3 is an in-memory v3 Worker for tests.
type fakeV3 struct {
	t        *testing.T
	mu       sync.Mutex
	srv      *httptest.Server
	fx       *vaultFixture
	vault    client.VaultStatusV3
	sync     client.MachineSyncResponseV3
	duties   client.DutiesV3
	reqResp  client.ApprovalRequestResponseV3
	calls    []string
	bodies   map[string][][]byte
	handlers map[string]http.HandlerFunc
	fails    map[string]fakeFail
}

// fakeFail is a forced error reply.
type fakeFail struct {
	code    int
	errCode string
}

// newFakeV3 starts a fake v3 Worker backed by fx.
func newFakeV3(t *testing.T, fx *vaultFixture) *fakeV3 {
	s := &fakeV3{
		t:        t,
		fx:       fx,
		reqResp:  client.ApprovalRequestResponseV3{ApprovalID: "appr1", URL: "https://app.test/#/a/appr1"},
		bodies:   map[string][][]byte{},
		handlers: map[string]http.HandlerFunc{},
		fails:    map[string]fakeFail{},
	}
	// P16: the agent asks the cloud whether a grant target finished confirming. By default every
	// machine in these fixtures is confirmed; tests that need another state override this handler.
	s.handlers["GET /v3/devices/status"] = func(w http.ResponseWriter, r *http.Request) {
		var rows []map[string]string
		for i := 1; i <= 9; i++ {
			rows = append(rows, map[string]string{"id": "m" + strconv.Itoa(i), "status": "active"})
		}
		_ = json.NewEncoder(w).Encode(rows)
	}
	s.srv = httptest.NewServer(http.HandlerFunc(s.serve))
	t.Cleanup(s.srv.Close)
	return s
}

// url returns the fake server's base URL.
func (s *fakeV3) url() string { return s.srv.URL }

// count returns the number of recorded calls for key.
func (s *fakeV3) count(key string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, c := range s.calls {
		if c == key {
			n++
		}
	}
	return n
}

// body returns the i-th recorded request body for key.
func (s *fakeV3) body(key string, i int) []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	bs := s.bodies[key]
	if i < 0 || i >= len(bs) {
		return nil
	}
	return bs[i]
}

// handle installs an overriding handler for key.
func (s *fakeV3) handle(key string, h http.HandlerFunc) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.handlers[key] = h
}

// fail forces an error reply for key.
func (s *fakeV3) fail(key string, code int, errCode string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.fails[key] = fakeFail{code: code, errCode: errCode}
}

// unfail removes a forced error for key.
func (s *fakeV3) unfail(key string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.fails, key)
}

// logLen returns the current number of log entries.
func (s *fakeV3) logLen() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.fx.entries)
}

// serve dispatches one request: record, then fail override, handler override, or default route.
func (s *fakeV3) serve(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	r.Body = io.NopCloser(bytes.NewReader(body))
	key := r.Method + " " + r.URL.Path
	if r.Method == "POST" && strings.HasPrefix(r.URL.Path, "/v3/approvals/") && strings.HasSuffix(r.URL.Path, "/executed") {
		key = "POST /v3/approvals/executed"
	}
	s.mu.Lock()
	s.calls = append(s.calls, key)
	s.bodies[key] = append(s.bodies[key], body)
	var fh http.HandlerFunc
	if h, ok := s.handlers[key]; ok {
		fh = h
	}
	var ff fakeFail
	hasFail := false
	if f, ok := s.fails[key]; ok {
		ff, hasFail = f, true
	}
	s.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	if hasFail {
		w.WriteHeader(ff.code)
		writeJSON(w, map[string]string{"error": ff.errCode})
		return
	}
	if fh != nil {
		fh(w, r)
		return
	}
	s.defaultRoute(w, r)
}

// defaultRoute handles the built-in v3 endpoints while holding mu.
func (s *fakeV3) defaultRoute(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	path := r.URL.Path
	switch {
	case r.Method == "GET" && path == "/v3/vault":
		writeJSON(w, s.vault)
	case r.Method == "GET" && path == "/v3/log":
		after := int64(-1)
		if a := r.URL.Query().Get("after"); a != "" {
			if n, err := strconv.ParseInt(a, 10, 64); err == nil {
				after = n
			}
		}
		entries := []string{}
		for _, e := range s.fx.entries {
			if int64(e.Seq) <= after {
				continue
			}
			b, err := core.MarshalLogEntryJSON(e)
			if err != nil {
				s.t.Fatalf("marshal log entry: %v", err)
			}
			entries = append(entries, string(b))
			if len(entries) >= 500 {
				break
			}
		}
		writeJSON(w, map[string]any{"entries": entries, "head_seq": len(s.fx.entries) - 1})
	case r.Method == "POST" && path == "/v3/log":
		var req struct {
			Entry string `json:"entry"`
		}
		decodeBody(s.t, s.bodyLocked("POST /v3/log"), &req)
		e, err := core.ParseLogEntryJSON([]byte(req.Entry))
		if err != nil {
			writeErr(w, http.StatusBadRequest, "bad_entry")
			return
		}
		if e.Seq != uint64(len(s.fx.entries)) || (len(s.fx.entries) > 0 && e.Prev != core.EntryHash(s.fx.entries[len(s.fx.entries)-1])) {
			writeErr(w, http.StatusConflict, "conflict")
			return
		}
		s.fx.entries = append(s.fx.entries, e)
		writeJSON(w, map[string]any{"ok": true, "seq": e.Seq, "hash": core.EntryHash(e)})
	case r.Method == "GET" && path == "/v3/machine/sync":
		writeJSON(w, s.sync)
	case r.Method == "GET" && path == "/v3/machine/duties":
		d := s.duties
		if d.Approvals == nil {
			d.Approvals = []client.DutyApprovalV3{}
		}
		if d.Ceremonies == nil {
			d.Ceremonies = []client.DutyCeremonyV3{}
		}
		if d.RecoveryWrapsNeeded == nil {
			d.RecoveryWrapsNeeded = []client.RecoveryWrapNeedV3{}
		}
		if d.PendingRecoveries == nil {
			d.PendingRecoveries = []client.PendingRecoveryV3{}
		}
		writeJSON(w, d)
	case r.Method == "POST" && path == "/v3/requests":
		var req client.ApprovalRequestV3
		body, _ := io.ReadAll(r.Body)
		if json.Unmarshal(body, &req) == nil && req.Kind == "set-recovery" {
			a := s.fx.assert(req.Text)
			s.duties.Approvals = append(s.duties.Approvals, client.DutyApprovalV3{ID: s.reqResp.ApprovalID, Kind: req.Kind, Text: req.Text, CredentialID: a.CredentialID, AuthenticatorData: a.AuthenticatorData, ClientDataJSON: a.ClientDataJSON, Signature: a.Signature})
		}
		writeJSON(w, s.reqResp)
	case r.Method == "PUT" && path == "/v3/items":
		writeJSON(w, map[string]bool{"ok": true})
	case r.Method == "POST" && path == "/v3/grants":
		writeJSON(w, map[string]bool{"ok": true})
	case r.Method == "POST" && path == "/v3/items/recovery-wrap":
		writeJSON(w, map[string]bool{"ok": true})
	case r.Method == "POST" && strings.HasPrefix(path, "/v3/approvals/") && strings.HasSuffix(path, "/executed"):
		writeJSON(w, map[string]bool{"ok": true})
	default:
		writeErr(w, http.StatusNotFound, "not_found")
	}
}

// bodyLocked returns the newest recorded body for key; the caller holds mu.
func (s *fakeV3) bodyLocked(key string) []byte {
	bs := s.bodies[key]
	if len(bs) == 0 {
		return nil
	}
	return bs[len(bs)-1]
}

// writeJSON writes v as JSON or fails the test.
func writeJSON(w io.Writer, v any) {
	enc := json.NewEncoder(w)
	if err := enc.Encode(v); err != nil {
		panic(err)
	}
}

// writeErr writes a JSON error reply with a status code.
func writeErr(w http.ResponseWriter, code int, errCode string) {
	w.WriteHeader(code)
	writeJSON(w, map[string]string{"error": errCode})
}

// decodeBody unmarshals b into v or fails the test.
func decodeBody(t *testing.T, b []byte, v any) {
	if err := json.Unmarshal(b, v); err != nil {
		t.Fatalf("decode request body: %v", err)
	}
}

// fakePrompter scripts human answers for tests.
type fakePrompter struct {
	mu         sync.Mutex
	gui        bool
	texts      []string
	secrets    []string
	secretHook func(prompt string, shows []string) ([]byte, bool, error)
	yesno      []bool
	noHuman    bool
	shows      []string
	asked      []string
	showCh     chan struct{}
	choices    []string
	files      []string
}

// Secret pops the next scripted secret answer.
func (p *fakePrompter) Secret(ctx context.Context, title, prompt string) ([]byte, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.asked = append(p.asked, title+"\n"+prompt)
	if p.noHuman {
		return nil, errNoHuman
	}
	if p.secretHook != nil {
		if answer, handled, err := p.secretHook(prompt, p.shows); handled {
			return answer, err
		}
	}
	if len(p.secrets) == 0 {
		return nil, errCancelled
	}
	s := p.secrets[0]
	p.secrets = p.secrets[1:]
	return []byte(s), nil
}

// Text pops the next scripted text answer.
func (p *fakePrompter) Text(ctx context.Context, title, prompt string) (string, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.asked = append(p.asked, title+"\n"+prompt)
	if p.noHuman {
		return "", errNoHuman
	}
	if len(p.texts) == 0 {
		return "", errCancelled
	}
	s := p.texts[0]
	p.texts = p.texts[1:]
	return s, nil
}

// YesNo pops the next scripted yes/no answer.
func (p *fakePrompter) YesNo(ctx context.Context, title, prompt, yes, no string) (bool, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.asked = append(p.asked, title+"\n"+prompt)
	if p.noHuman {
		return false, errNoHuman
	}
	if len(p.yesno) == 0 {
		return false, errCancelled
	}
	b := p.yesno[0]
	p.yesno = p.yesno[1:]
	return b, nil
}

// Show records a shown dialog and optionally signals showCh.
func (p *fakePrompter) Show(ctx context.Context, title, text, button string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.noHuman {
		return errNoHuman
	}
	p.shows = append(p.shows, title+"\n"+text)
	if p.showCh != nil {
		select {
		case p.showCh <- struct{}{}:
		default:
		}
	}
	return nil
}

// HasGUI reports whether the fake prompter claims GUI support.
func (p *fakePrompter) HasGUI() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.gui
}

// showCount returns the number of recorded Show calls.
func (p *fakePrompter) showCount() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.shows)
}

// askedCount returns the number of recorded Text/Secret/YesNo prompts.
func (p *fakePrompter) askedCount() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.asked)
}

// installMember installs device id of fx as a v3 member for this test process.
func installMember(t *testing.T, s *fakeV3, id string) (string, client.Device) {
	d, ok := s.fx.devices[id]
	if !ok {
		t.Fatalf("fixture has no device %q", id)
	}
	d.API = s.url()
	dir := filepath.Join(t.TempDir(), "home")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	t.Setenv("LIONKEY_HOME", dir)
	if err := client.NewFileKeyStore(dir).Save(d); err != nil {
		t.Fatalf("save device: %v", err)
	}
	if err := client.NewFileStateStore(dir).Save(client.NewEnrollmentState("", false)); err != nil {
		t.Fatalf("save state: %v", err)
	}
	if err := (&client.TrustStore{Dir: dir}).Save(s.fx.entries); err != nil {
		t.Fatalf("save trust: %v", err)
	}
	setRPEnv(t)
	return dir, d
}

// decodeJSON unmarshals b into v or fails the test.
func decodeJSON(t *testing.T, b []byte, v any) {
	t.Helper()
	if err := json.Unmarshal(b, v); err != nil {
		t.Fatalf("decode JSON: %v", err)
	}
}
