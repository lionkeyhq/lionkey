package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// dashTestPrompter is a local humanPrompter fake recording prompts and answers.
type dashTestPrompter struct {
	mu                 sync.Mutex
	sleep              time.Duration
	secret, button, ch string
	yes                []bool
	files              []string
	asked              []string
	active, maxActive  int
}

// enter records dialog entry for concurrency measurement.
func (p *dashTestPrompter) enter() {
	p.mu.Lock()
	p.active++
	if p.active > p.maxActive {
		p.maxActive = p.active
	}
	p.mu.Unlock()
	if p.sleep > 0 {
		time.Sleep(p.sleep)
	}
}

// exit records dialog exit.
func (p *dashTestPrompter) exit() {
	p.mu.Lock()
	p.active--
	p.mu.Unlock()
}

// note appends a dialog title and prompt to the asked log.
func (p *dashTestPrompter) note(title, prompt string) {
	p.mu.Lock()
	p.asked = append(p.asked, title+"\n"+prompt)
	p.mu.Unlock()
}

// askedCount returns how many dialogs were shown.
func (p *dashTestPrompter) askedCount() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.asked)
}

// Secret records the dialog and returns the configured secret.
func (p *dashTestPrompter) Secret(ctx context.Context, title, prompt string) ([]byte, error) {
	p.enter()
	defer p.exit()
	p.note(title, prompt)
	return []byte(p.secret), nil
}

// Text is unused.
func (p *dashTestPrompter) Text(ctx context.Context, title, prompt string) (string, error) {
	return "", errCancelled
}

// HasGUI reports a GUI.
func (p *dashTestPrompter) HasGUI() bool { return true }

// SecretChoice records the dialog and returns the configured secret and button.
func (p *dashTestPrompter) SecretChoice(ctx context.Context, title, prompt string, buttons []string) ([]byte, string, error) {
	p.enter()
	defer p.exit()
	p.note(title, prompt)
	return []byte(p.secret), p.button, nil
}

// YesNo records the dialog and pops the next answer.
func (p *dashTestPrompter) YesNo(ctx context.Context, title, prompt, yes, no string) (bool, error) {
	p.enter()
	defer p.exit()
	p.note(title, prompt)
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.yes) == 0 {
		return false, errCancelled
	}
	v := p.yes[0]
	p.yes = p.yes[1:]
	return v, nil
}

// Choice3 records the dialog and returns the configured button.
func (p *dashTestPrompter) Choice3(ctx context.Context, title, prompt string, buttons [3]string) (string, error) {
	p.enter()
	defer p.exit()
	p.note(title, prompt)
	return p.ch, nil
}

// Choose records the dialog and returns the configured choice.
func (p *dashTestPrompter) Choose(ctx context.Context, title, prompt string, items []string, ok, cancel string) (string, error) {
	p.enter()
	defer p.exit()
	p.note(title, prompt)
	return p.ch, nil
}

// ChooseFile records the dialog and pops the next file path.
func (p *dashTestPrompter) ChooseFile(ctx context.Context, prompt string) (string, error) {
	p.enter()
	defer p.exit()
	p.note("file", prompt)
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.files) == 0 {
		return "", errCancelled
	}
	f := p.files[0]
	p.files = p.files[1:]
	return f, nil
}

// ChooseSaveFile is unused.
func (p *dashTestPrompter) ChooseSaveFile(ctx context.Context, prompt, defaultName string) (string, error) {
	return "", errCancelled
}

// Show records the dialog.
func (p *dashTestPrompter) Show(ctx context.Context, title, text, button string) error {
	p.enter()
	defer p.exit()
	p.note(title, text)
	return nil
}

// dashCalls records every dashAPIDeps call made during a test.
type dashCalls struct {
	mu                        sync.Mutex
	now                       *time.Time
	added                     map[string][]byte
	allow                     map[string]bool
	setAllow                  []string
	renamed, deleted, removed []string
	armed                     int
}

// dashBool renders a bool as the tests expect in recorded strings.
func dashBoolStr(b bool) string {
	if b {
		return "true"
	}
	return "false"
}

// dashAPISetup wires a dash server with the dash API and recording deps.
func dashAPISetup(t *testing.T, p humanPrompter) (*dashServer, *http.Cookie, *dashAPI, *dashCalls) {
	t.Helper()
	base := time.Unix(1700000000, 0)
	c := &dashCalls{now: &base, added: map[string][]byte{}, allow: map[string]bool{}}
	items := map[string]dashItem{
		"i1": {ID: "i1", Label: "openai:api", AuthorHere: true},
		"i2": {ID: "i2", Label: "x:y"},
	}
	d := dashAPIDeps{
		Now:      func() time.Time { return *c.now },
		Prompter: p,
		State: func(context.Context) (any, error) {
			return map[string]any{"items": []map[string]any{
				{"id": "i1", "label": "openai:api", "allow_ai": items["i1"].AllowAI},
				{"id": "i2", "label": "x:y", "allow_ai": items["i2"].AllowAI},
			}}, nil
		},
		Items: func(context.Context) (map[string]dashItem, error) { return items, nil },
		AddItem: func(_ context.Context, label string, value []byte, allowAI bool) error {
			c.mu.Lock()
			defer c.mu.Unlock()
			v := make([]byte, len(value))
			copy(v, value)
			c.added[label] = v
			c.allow[label] = allowAI
			return nil
		},
		SetAllowAI: func(_ context.Context, id string, on bool) error {
			c.mu.Lock()
			defer c.mu.Unlock()
			c.setAllow = append(c.setAllow, id+":"+dashBoolStr(on))
			return nil
		},
		Rename: func(_ context.Context, id, label string) error {
			c.mu.Lock()
			defer c.mu.Unlock()
			c.renamed = append(c.renamed, id+":"+label)
			return nil
		},
		Delete: func(_ context.Context, id string) error {
			c.mu.Lock()
			defer c.mu.Unlock()
			c.deleted = append(c.deleted, id)
			return nil
		},
		RemoveHere: func(_ context.Context, id string) error {
			c.mu.Lock()
			defer c.mu.Unlock()
			c.removed = append(c.removed, id)
			return nil
		},
		PairStart: func(context.Context) error {
			c.mu.Lock()
			defer c.mu.Unlock()
			c.armed++
			return nil
		},
	}
	s := newDashServer(dashDeps{Now: func() time.Time { return *c.now }})
	s.port = 4242
	a := registerDashAPI(s, d)
	ck := dashLogin(s, *c.now)
	return s, ck, a, c
}

// dashGet issues an authenticated GET against the dash server.
func dashGet(s *dashServer, ck *http.Cookie, path string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodGet, path, nil)
	r.Host = "127.0.0.1:4242"
	r.AddCookie(ck)
	return dashDo(s, r)
}

// dashAPIPost posts an operation body, requires 202 and returns the op id.
func dashAPIPost(t *testing.T, s *dashServer, ck *http.Cookie, target, body string) string {
	t.Helper()
	rr := dashPost(s, ck, target, body)
	if rr.Code != http.StatusAccepted {
		t.Fatalf("POST %s: code %d, body %s", target, rr.Code, rr.Body.String())
	}
	var res struct {
		Op string `json:"op"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &res); err != nil {
		t.Fatalf("POST %s: bad op response: %v", target, err)
	}
	if res.Op == "" {
		t.Fatalf("POST %s: empty op id", target)
	}
	return res.Op
}

// dashWriteEnv writes a temp .env file and returns its path.
func dashWriteEnv(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), ".env")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// dashZeroed reports whether every value byte in the entries is zero.
func dashZeroed(entries []EnvEntry) bool {
	for _, e := range entries {
		for _, b := range e.Value {
			if b != 0 {
				return false
			}
		}
	}
	return true
}

func TestDashAPIAllowOnNeedsDialogOffDoesNot(t *testing.T) {
	p := &dashTestPrompter{}
	s, ck, _, c := dashAPISetup(t, p)
	id := dashAPIPost(t, s, ck, "/api/items/i1/allow-ai", `{"on":false}`)
	if m := dashWaitOp(t, s, ck, id, "done"); m != "ai_off" {
		t.Fatalf("allow-ai off: message %q", m)
	}
	if n := p.askedCount(); n != 0 {
		t.Fatalf("allow-ai off asked %d dialogs, want 0", n)
	}
	if len(c.setAllow) != 1 || c.setAllow[0] != "i1:false" {
		t.Fatalf("setAllow %v, want [i1:false]", c.setAllow)
	}
	p.yes = []bool{true}
	id = dashAPIPost(t, s, ck, "/api/items/i1/allow-ai", `{"on":true}`)
	if m := dashWaitOp(t, s, ck, id, "done"); m != "ai_on" {
		t.Fatalf("allow-ai on: message %q", m)
	}
	if n := p.askedCount(); n != 1 {
		t.Fatalf("allow-ai on asked %d dialogs, want 1", n)
	}
	if !strings.Contains(p.asked[0], "openai:api") {
		t.Fatalf("dialog prompt %q missing label", p.asked[0])
	}
	if len(c.setAllow) != 2 || c.setAllow[1] != "i1:true" {
		t.Fatalf("setAllow %v, want second i1:true", c.setAllow)
	}
	p.yes = []bool{false}
	id = dashAPIPost(t, s, ck, "/api/items/i1/allow-ai", `{"on":true}`)
	dashWaitOp(t, s, ck, id, "cancelled")
	if len(c.setAllow) != 2 {
		t.Fatalf("declined allow-ai still recorded: %v", c.setAllow)
	}
}

func TestDashAPIDeleteNeedsDialog(t *testing.T) {
	p := &dashTestPrompter{yes: []bool{true, true, true}}
	s, ck, _, c := dashAPISetup(t, p)
	id := dashAPIPost(t, s, ck, "/api/items/i1/delete", `{}`)
	if m := dashWaitOp(t, s, ck, id, "done"); m != "deleted" {
		t.Fatalf("delete i1: message %q", m)
	}
	if !strings.Contains(p.asked[0], "要刪除「openai:api」") {
		t.Fatalf("delete prompt %q missing 要刪除「openai:api」", p.asked[0])
	}
	if len(c.deleted) != 1 || c.deleted[0] != "i1" {
		t.Fatalf("deleted %v, want [i1]", c.deleted)
	}
	id = dashAPIPost(t, s, ck, "/api/items/i2/delete", `{}`)
	if m := dashWaitOp(t, s, ck, id, "done"); m != "removed" {
		t.Fatalf("delete i2: message %q", m)
	}
	if !strings.Contains(p.asked[1], "要從這台電腦移除「x:y」") {
		t.Fatalf("remove prompt %q missing 要從這台電腦移除「x:y」", p.asked[1])
	}
	if len(c.removed) != 1 || c.removed[0] != "i2" {
		t.Fatalf("removed %v, want [i2]", c.removed)
	}
	p.yes = []bool{false}
	id = dashAPIPost(t, s, ck, "/api/items/i1/delete", `{}`)
	dashWaitOp(t, s, ck, id, "cancelled")
	if len(c.deleted) != 1 {
		t.Fatalf("declined delete still deleted: %v", c.deleted)
	}
}

func TestDashAPIRenameNeedsDialog(t *testing.T) {
	p := &dashTestPrompter{yes: []bool{true, true}}
	s, ck, _, c := dashAPISetup(t, p)
	id := dashAPIPost(t, s, ck, "/api/items/i1/rename", `{"label":"openai:work"}`)
	if m := dashWaitOp(t, s, ck, id, "done"); m != "renamed" {
		t.Fatalf("rename: message %q", m)
	}
	if !strings.Contains(p.asked[0], "要把「openai:api」改名為「openai:work」") {
		t.Fatalf("rename prompt %q missing rename text", p.asked[0])
	}
	if len(c.renamed) != 1 || c.renamed[0] != "i1:openai:work" {
		t.Fatalf("renamed %v, want [i1:openai:work]", c.renamed)
	}
	p.yes = []bool{false}
	id = dashAPIPost(t, s, ck, "/api/items/i1/rename", `{"label":"openai:other"}`)
	dashWaitOp(t, s, ck, id, "cancelled")
	if len(c.renamed) != 1 {
		t.Fatalf("declined rename still renamed: %v", c.renamed)
	}
	id = dashAPIPost(t, s, ck, "/api/items/i1/rename", `{"label":"Bad Label"}`)
	if m := dashWaitOp(t, s, ck, id, "error"); m != "invalid" {
		t.Fatalf("bad label: message %q, want invalid", m)
	}
}

func TestDashAPIImportNeverReturnsValues(t *testing.T) {
	path := dashWriteEnv(t, "OPENAI_API_KEY=sk-SECRET-AAA\nGITHUB_TOKEN=ghp-SECRET-BBB\n")
	p := &dashTestPrompter{files: []string{path}, ch: "加入並允許 AI 使用"}
	s, ck, a, c := dashAPISetup(t, p)
	id := dashAPIPost(t, s, ck, "/api/items/import/pick", `{}`)
	msg := dashWaitOp(t, s, ck, id, "done")
	if !strings.HasPrefix(msg, "import:") {
		t.Fatalf("pick message %q, want import:<id>", msg)
	}
	imp := strings.TrimPrefix(msg, "import:")
	a.mu.Lock()
	entries := a.imports[imp].entries
	a.mu.Unlock()
	if len(entries) != 2 {
		t.Fatalf("import has %d entries, want 2", len(entries))
	}
	rr := dashGet(s, ck, "/api/imports/"+imp)
	body := rr.Body.String()
	if strings.Contains(body, "SECRET-AAA") || strings.Contains(body, "SECRET-BBB") {
		t.Fatalf("import listing leaked secret values: %s", body)
	}
	var g struct {
		Names []struct {
			Name  string `json:"name"`
			Label string `json:"label"`
		} `json:"names"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &g); err != nil {
		t.Fatalf("imports response: %v", err)
	}
	var found bool
	for _, n := range g.Names {
		// i1 already uses openai:api, so the suggestion gets the collision suffix.
		if n.Name == "OPENAI_API_KEY" && n.Label == "openai:api-2" {
			found = true
		}
	}
	if !found {
		t.Fatalf("names missing OPENAI_API_KEY/openai:api-2: %v", g.Names)
	}
	cid := dashAPIPost(t, s, ck, "/api/items/import/commit", `{"import":"`+imp+`","rows":[
		{"name":"OPENAI_API_KEY","label":"openai:api2"},
		{"name":"GITHUB_TOKEN","label":"github:main:token"}]}`)
	if m := dashWaitOp(t, s, ck, cid, "done"); m != "imported:2" {
		t.Fatalf("commit message %q, want imported:2", m)
	}
	if !strings.Contains(p.asked[1], "OPENAI_API_KEY → openai:api2") ||
		!strings.Contains(p.asked[1], "GITHUB_TOKEN → github:main:token") {
		t.Fatalf("commit prompt missing row lines: %q", p.asked[1])
	}
	if string(c.added["openai:api2"]) != "sk-SECRET-AAA" || !c.allow["openai:api2"] {
		t.Fatalf("added[openai:api2]=%q allow=%v", c.added["openai:api2"], c.allow["openai:api2"])
	}
	if string(c.added["github:main:token"]) != "ghp-SECRET-BBB" || !c.allow["github:main:token"] {
		t.Fatalf("added[github:main:token]=%q allow=%v", c.added["github:main:token"], c.allow["github:main:token"])
	}
	a.mu.Lock()
	_, still := a.imports[imp]
	a.mu.Unlock()
	if still {
		t.Fatal("import still present after commit")
	}
	if !dashZeroed(entries) {
		t.Fatal("import values not zeroed after commit")
	}
}

func TestDashAPIImportTimeoutZeroes(t *testing.T) {
	path := dashWriteEnv(t, "OPENAI_API_KEY=sk-SECRET-CCC\n")
	p := &dashTestPrompter{files: []string{path}}
	s, ck, a, c := dashAPISetup(t, p)
	id := dashAPIPost(t, s, ck, "/api/items/import/pick", `{}`)
	imp := strings.TrimPrefix(dashWaitOp(t, s, ck, id, "done"), "import:")
	a.mu.Lock()
	entries := a.imports[imp].entries
	a.mu.Unlock()
	a.pruneImports(c.now.Add(dashImportTTL + time.Second))
	a.mu.Lock()
	_, still := a.imports[imp]
	a.mu.Unlock()
	if still {
		t.Fatal("import not pruned after expiry")
	}
	if !dashZeroed(entries) {
		t.Fatal("import values not zeroed on prune")
	}
	if rr := dashGet(s, ck, "/api/imports/"+imp); rr.Code != http.StatusNotFound {
		t.Fatalf("GET imports after prune: code %d, want 404", rr.Code)
	}
}

func TestDashAPIImportRejectsUnconfirmedRows(t *testing.T) {
	path := dashWriteEnv(t, "K=v\n")
	p := &dashTestPrompter{files: []string{path}}
	s, ck, _, c := dashAPISetup(t, p)
	id := dashAPIPost(t, s, ck, "/api/items/import/pick", `{}`)
	imp := strings.TrimPrefix(dashWaitOp(t, s, ck, id, "done"), "import:")
	cid := dashAPIPost(t, s, ck, "/api/items/import/commit", `{"import":"`+imp+`","rows":[{"name":"MISSING","label":"z:z"}]}`)
	if m := dashWaitOp(t, s, ck, cid, "error"); m != "invalid" {
		t.Fatalf("unknown row: message %q, want invalid", m)
	}
	if len(c.added) != 0 {
		t.Fatalf("unknown row still added items: %v", c.added)
	}
	cid = dashAPIPost(t, s, ck, "/api/items/import/commit", `{"import":"`+imp+`","rows":[{"name":"K","label":"k:v","value":"x"}]}`)
	if m := dashWaitOp(t, s, ck, cid, "error"); m != "invalid" {
		t.Fatalf("extra key row: message %q, want invalid", m)
	}
	if len(c.added) != 0 {
		t.Fatalf("extra key row still added items: %v", c.added)
	}
}

func TestDashAPINoValueLeaks(t *testing.T) {
	path := dashWriteEnv(t, "K=sk-LEAK-456\n")
	p := &dashTestPrompter{secret: "sk-LEAK-123", button: "儲存並允許 AI 使用", files: []string{path}}
	s, ck, _, c := dashAPISetup(t, p)
	var bodies []string
	addID := dashAPIPost(t, s, ck, "/api/items/add", `{"label":"leak:one"}`)
	if m := dashWaitOp(t, s, ck, addID, "done"); m == "" {
		t.Fatal("add op finished without a message")
	}
	if string(c.added["leak:one"]) != "sk-LEAK-123" {
		t.Fatalf("AddItem not called with secret: %q", c.added["leak:one"])
	}
	pickID := dashAPIPost(t, s, ck, "/api/items/import/pick", `{}`)
	imp := strings.TrimPrefix(dashWaitOp(t, s, ck, pickID, "done"), "import:")
	bodies = append(bodies, dashGet(s, ck, "/api/state").Body.String())
	bodies = append(bodies, dashGet(s, ck, "/api/imports/"+imp).Body.String())
	bodies = append(bodies, dashGet(s, ck, "/api/ops/"+addID).Body.String())
	bodies = append(bodies, dashGet(s, ck, "/api/ops/"+pickID).Body.String())
	for _, b := range bodies {
		if strings.Contains(b, "LEAK-123") || strings.Contains(b, "LEAK-456") {
			t.Fatalf("response leaked a secret value: %s", b)
		}
	}
}

func TestDashAPIOpsSerializeDialogs(t *testing.T) {
	p := &dashTestPrompter{sleep: 20 * time.Millisecond, yes: []bool{true, true, true}}
	s, ck, _, _ := dashAPISetup(t, p)
	ids := []string{
		dashAPIPost(t, s, ck, "/api/items/i1/allow-ai", `{"on":true}`),
		dashAPIPost(t, s, ck, "/api/items/i2/delete", `{}`),
		dashAPIPost(t, s, ck, "/api/pair/start", `{}`),
	}
	want := []string{"ai_on", "removed", "armed"}
	for i, id := range ids {
		if m := dashWaitOp(t, s, ck, id, "done"); m != want[i] {
			t.Fatalf("op %d message %q, want %q", i, m, want[i])
		}
	}
	p.mu.Lock()
	max := p.maxActive
	p.mu.Unlock()
	if max != 1 {
		t.Fatalf("dialogs ran concurrently: maxActive=%d, want 1", max)
	}
}
