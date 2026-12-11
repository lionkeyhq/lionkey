package main

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

type noLeakRoute struct{ method, pattern string }

// Discover registrations in the dashboard source, including direct mux.Handle calls.
// Fail on non-literal registrations so a refactor cannot silently omit a route.
func noLeakRoutes(t *testing.T) []noLeakRoute {
	t.Helper()
	files, err := filepath.Glob("dash*.go")
	if err != nil {
		t.Fatal(err)
	}
	var routes []noLeakRoute
	literal := func(e ast.Expr) string {
		v, ok := e.(*ast.BasicLit)
		if !ok || v.Kind != token.STRING {
			t.Fatalf("non-literal dashboard route at %v", e.Pos())
		}
		s, err := strconv.Unquote(v.Value)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(token.NewFileSet(), name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, decl := range f.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			// These three wrappers implement the registrations collected at their call sites.
			if fn.Name.Name == "Handle" || fn.Name.Name == "HandleOp" || fn.Name.Name == "addNoMethod" {
				continue
			}
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				sel, ok := call.Fun.(*ast.SelectorExpr)
				if !ok {
					return true
				}
				if id, ok := sel.X.(*ast.Ident); ok && id.Name == "s" {
					switch sel.Sel.Name {
					case "Handle":
						routes = append(routes, noLeakRoute{literal(call.Args[0]), literal(call.Args[1])})
					case "HandleOp":
						routes = append(routes, noLeakRoute{"POST", literal(call.Args[0])})
					}
				} else if mux, ok := sel.X.(*ast.SelectorExpr); ok && sel.Sel.Name == "Handle" && mux.Sel.Name == "mux" {
					if id, ok := mux.X.(*ast.Ident); ok && id.Name == "s" {
						parts := strings.SplitN(literal(call.Args[0]), " ", 2)
						if len(parts) != 2 {
							t.Fatalf("unexpected mux registration in %s", name)
						}
						routes = append(routes, noLeakRoute{parts[0], parts[1]})
					}
				}
				return true
			})
		}
	}
	if len(routes) == 0 {
		t.Fatal("no dashboard routes discovered")
	}
	return routes
}

func TestDashboardResponsesNeverExposeValues(t *testing.T) {
	const secret = "sk-live-NOLEAK-7f3a9c2e1b+/="
	const imported = "import-NOLEAK-4d8e+/="
	var forbidden []string
	for _, value := range []string{secret, imported} {
		b := []byte(value)
		forbidden = append(forbidden, value, base64.StdEncoding.EncodeToString(b), base64.RawStdEncoding.EncodeToString(b),
			base64.URLEncoding.EncodeToString(b), base64.RawURLEncoding.EncodeToString(b),
			hex.EncodeToString(b), strings.ToUpper(hex.EncodeToString(b)), url.QueryEscape(value), url.PathEscape(value))
	}
	check := func(label string, rr *httptest.ResponseRecorder) {
		t.Helper()
		for _, needle := range forbidden {
			if strings.Contains(rr.Body.String(), needle) {
				t.Errorf("%s leaked a value in body", label)
			}
			for k, values := range rr.Result().Header {
				if strings.Contains(k, needle) {
					t.Errorf("%s leaked a value in header name", label)
				}
				for _, v := range values {
					if strings.Contains(v, needle) {
						t.Errorf("%s leaked a value in header %s", label, k)
					}
				}
			}
		}
	}
	now := time.Unix(1700000000, 0)
	path := dashWriteEnv(t, "IMPORT_KEY="+imported+"\n")
	for _, route := range noLeakRoutes(t) {
		route := route
		t.Run(route.method+" "+route.pattern, func(t *testing.T) {
			// The fake vault retains a value, while State and Items expose only its metadata.
			vault := map[string]struct {
				item  dashItem
				value []byte
			}{"i1": {dashItem{ID: "i1", Label: "openai:api", AuthorHere: true}, []byte(secret)}}
			items := func(context.Context) (map[string]dashItem, error) {
				out := map[string]dashItem{}
				for id, v := range vault {
					out[id] = v.item
				}
				return out, nil
			}
			p := &dashTestPrompter{secret: secret, button: "儲存並允許 AI 使用", ch: "加入並允許 AI 使用", yes: []bool{true}, files: []string{path}}
			noop := func(context.Context) error { return nil }
			d := dashAPIDeps{Now: func() time.Time { return now }, Prompter: p, Items: items,
				State:   func(ctx context.Context) (any, error) { m, err := items(ctx); return map[string]any{"items": m}, err },
				AddItem: func(context.Context, string, []byte, bool) error { return nil }, SetAllowAI: func(context.Context, string, bool) error { return nil },
				RequestAI: func(context.Context, string) (string, error) { return "https://example.com/approval", nil },
				Rename:    func(context.Context, string, string) error { return nil }, Delete: func(context.Context, string) error { return nil }, RemoveHere: func(context.Context, string) error { return nil },
				PairStart: noop, PairCancel: noop, CardCreate: noop, CardTest: noop, CardRevoke: noop,
				RemoveMachine:  func(context.Context, string) (string, error) { return "https://example.com/approval", nil },
				RecoveryCancel: func(context.Context, int64) error { return nil }, PairURL: func(context.Context, string) (string, error) { return "https://example.com/pair", nil },
			}
			s := newDashServer(dashDeps{Now: d.Now, Static: dashUIFS()})
			s.port = 4242
			a := registerDashAPI(s, d)
			a.imports["import1"] = &dashImport{entries: []EnvEntry{{Name: "IMPORT_KEY", Value: []byte(imported)}}, names: []dashImportName{{Name: "IMPORT_KEY", Label: "env:import-key", OK: true}}, expires: now.Add(dashImportTTL)}
			a.approvals.m["approval1"] = dashApproval{URL: "https://example.com/approval", Expires: now.Add(time.Hour)}
			s.ops["op1"] = &dashOp{State: "done", Message: "done"}
			s.tokens["tok"] = now.Add(dashTokenTTL)
			login := httptest.NewRequest("GET", "/login?t=tok", nil)
			login.Host = "127.0.0.1:4242"
			lr := dashDo(s, login)
			check("login", lr)
			if lr.Code != http.StatusSeeOther || len(lr.Result().Cookies()) == 0 {
				t.Fatal("login failed")
			}
			ck := lr.Result().Cookies()[0]
			target := strings.ReplaceAll(route.pattern, "{op}", "op1")
			id := "i1"
			if strings.Contains(target, "/imports/") {
				id = "import1"
			}
			if strings.Contains(target, "/approvals/") {
				id = "approval1"
			}
			target = strings.ReplaceAll(target, "{id}", id)
			if route.pattern == "/api/qr.svg" {
				target += "?for=pair&id=pair1"
			}
			body := "{}"
			switch route.pattern {
			case "/api/items/add":
				body = `{"label":"new:key"}`
			case "/api/items/import/commit":
				body = `{"import":"import1","rows":[{"name":"IMPORT_KEY","label":"env:import-key"}]}`
			case "/api/items/{id}/allow-ai":
				body = `{"on":true}`
			case "/api/items/{id}/rename":
				body = `{"label":"new:name"}`
			case "/api/recovery/cancel":
				body = `{"recover_seq":1}`
			case "/api/ai-profiles/save":
				body = `{"name":"leakcheck","command":["claude"],"chat":"","keys":{},"replace":true}`
			case "/api/ai-profiles/delete":
				body = `{"name":"leakcheck"}`
			}
			if strings.HasPrefix(route.pattern, "/api/ai-profiles") {
				profDir := t.TempDir()
				origProfDir := aiProfileStateDir
				aiProfileStateDir = func() (string, error) { return profDir, nil }
				t.Cleanup(func() { aiProfileStateDir = origProfDir })
				if route.pattern == "/api/ai-profiles/delete" {
					if err := saveAIProfiles(filepath.Join(profDir, aiProfilesFilename), aiProfileStore{Version: aiProfilesVersion, Profiles: []aiProfile{{Name: "leakcheck", Command: []string{"claude"}}}}); err != nil {
						t.Fatal(err)
					}
				}
			}
			r := httptest.NewRequest(route.method, target, strings.NewReader(body))
			r.Host = "127.0.0.1:4242"
			r.AddCookie(ck)
			r.Header.Set("Sec-Fetch-Site", "same-origin")
			r.Header.Set("Content-Type", "application/json")
			r.Header.Set("X-Lionkey", "1")
			r.Header.Set("Origin", "http://127.0.0.1:4242")
			if _, pattern := s.mux.Handler(r); pattern != route.method+" "+route.pattern {
				t.Fatalf("route matched %q, want %q", pattern, route.method+" "+route.pattern)
			}
			rr := dashDo(s, r)
			check(target, rr)
			if rr.Code != http.StatusOK && rr.Code != http.StatusAccepted {
				t.Fatalf("%s returned %d: %s", target, rr.Code, rr.Body.String())
			}
			if rr.Code == http.StatusAccepted {
				var result struct {
					Op string `json:"op"`
				}
				if err := json.Unmarshal(rr.Body.Bytes(), &result); err != nil || result.Op == "" {
					t.Fatal("invalid op response")
				}
				deadline := time.Now().Add(5 * time.Second)
				for {
					or := dashGet(s, ck, "/api/ops/"+result.Op)
					check("op status", or)
					var status struct {
						State string `json:"state"`
					}
					if err := json.Unmarshal(or.Body.Bytes(), &status); err != nil {
						t.Fatal(err)
					}
					if status.State == "done" {
						break
					}
					if status.State != "pending" || time.Now().After(deadline) {
						t.Fatalf("operation state %q", status.State)
					}
					time.Sleep(2 * time.Millisecond)
				}
			}
		})
	}
	s := newDashServer(dashDeps{Static: dashUIFS()})
	s.port = 4242
	ck := dashLogin(s, time.Now())
	if ck == nil {
		t.Fatal("static login failed")
	}
	if err := fs.WalkDir(dashUIFS(), ".", func(name string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			return nil
		}
		target := "/"
		if name != "index.html" {
			target = "/" + name
		}
		r := httptest.NewRequest("GET", target, nil)
		r.Host = "127.0.0.1:4242"
		r.AddCookie(ck)
		rr := dashDo(s, r)
		check(target, rr)
		if rr.Code != http.StatusOK {
			t.Errorf("static %s: status %d", name, rr.Code)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}
