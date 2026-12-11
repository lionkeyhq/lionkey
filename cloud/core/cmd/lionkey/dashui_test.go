package main

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"lionkey.com.tw/core/internal/qr"
)

func readUIFile(t *testing.T, name string) string {
	t.Helper()
	f, err := dashUIFS().Open(name)
	if err != nil {
		t.Fatalf("open %s: %v", name, err)
	}
	defer f.Close()
	b, err := io.ReadAll(f)
	if err != nil {
		t.Fatalf("read %s: %v", name, err)
	}
	if len(b) == 0 {
		t.Fatalf("%s is empty", name)
	}
	return string(b)
}

func TestDashUIEmbeddedFiles(t *testing.T) {
	for _, name := range []string{"index.html", "static/app.js", "static/app.css", "static/lion-template.png"} {
		readUIFile(t, name)
	}
	var all []string
	err := fs.WalkDir(dashUIFS(), ".", func(p string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			all = append(all, p)
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(all) < 3 {
		t.Fatalf("expected embedded files, got %v", all)
	}
}

func TestDashUINoExternalOrigins(t *testing.T) {
	for _, name := range []string{"index.html", "static/app.js", "static/app.css"} {
		s := readUIFile(t, name)
		if strings.Contains(s, "http://") || strings.Contains(s, "https://") {
			t.Errorf("%s references an external origin", name)
		}
	}
	h := readUIFile(t, "index.html")
	if !strings.Contains(h, `src="/static/app.js"`) {
		t.Error("index.html must load /static/app.js")
	}
	if !strings.Contains(h, `href="/static/app.css"`) {
		t.Error("index.html must load /static/app.css")
	}
	const footer = "這個頁面只在你的電腦上，金鑰的值永遠不會出現在這裡。"
	if !strings.Contains(h, footer) {
		t.Error("index.html missing the exact footer text")
	}
	if !strings.Contains(h, `<html lang="zh-Hant">`) {
		t.Error("index.html missing lang")
	}
}

func TestDashUIForbiddenAPIs(t *testing.T) {
	js := readUIFile(t, "static/app.js")
	for _, bad := range []string{"innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "new Function", "javascript:"} {
		if strings.Contains(js, bad) {
			t.Errorf("app.js contains forbidden API %q", bad)
		}
	}
	h := readUIFile(t, "index.html")
	for _, bad := range []string{"<style", " style="} {
		if strings.Contains(h, bad) {
			t.Errorf("index.html contains %q", bad)
		}
	}
	if re := regexp.MustCompile(`\son[a-z]+\s*=`); re.MatchString(h) {
		t.Error("index.html has an inline event handler attribute")
	}
	if n := strings.Count(h, "<script"); n != 1 {
		t.Errorf("index.html has %d script tags, want 1", n)
	}
	if !strings.Contains(h, `<script src="/static/app.js" defer></script>`) {
		t.Error("index.html script tag must be the deferred external one")
	}
	css := readUIFile(t, "static/app.css")
	if strings.Contains(css, "@import") || strings.Contains(css, "url(") {
		t.Error("app.css must not import or reference external resources")
	}
}

func TestDashUIPostPaths(t *testing.T) {
	js := readUIFile(t, "static/app.js")
	if strings.Contains(strings.ToLower(js), "password") {
		t.Error("app.js must never mention password values")
	}
	re := regexp.MustCompile("post\\(\\s*(\"[^\"]*\"|`[^`]*`)")
	matches := re.FindAllStringSubmatch(js, -1)
	if len(matches) < 10 {
		t.Fatalf("found only %d post calls", len(matches))
	}
	if got := strings.Count(js, "post("); got != len(matches)+1 {
		t.Fatalf("every post call must take a literal path: %d occurrences vs %d literal calls (1 is the definition)", got, len(matches))
	}
	idSeg := regexp.MustCompile(`\$\{[^}]*\}`)
	allowed := map[string]bool{
		"/api/items/add": true, "/api/items/import/pick": true, "/api/items/import/commit": true,
		"/api/items/${id}/allow-ai": true, "/api/items/${id}/rename": true, "/api/items/${id}/delete": true,
		"/api/pair/start": true, "/api/pair/cancel": true, "/api/machines/${id}/remove": true,
		"/api/recovery/card/create": true, "/api/recovery/card/test": true, "/api/recovery/card/revoke": true,
		"/api/recovery/cancel": true, "/api/logout": true,
		"/api/ai-profiles/save": true, "/api/ai-profiles/delete": true,
	}
	seen := map[string]bool{}
	for _, m := range matches {
		arg := m[1]
		arg = strings.TrimSuffix(strings.TrimPrefix(arg, string(arg[0])), string(arg[0]))
		norm := idSeg.ReplaceAllLiteralString(arg, "${id}")
		if !allowed[norm] {
			t.Errorf("post called with unexpected path %q (normalized %q)", arg, norm)
		}
		seen[norm] = true
	}
	for _, want := range []string{"/api/items/add", "/api/items/import/pick", "/api/items/import/commit", "/api/pair/start", "/api/logout"} {
		if !seen[want] {
			t.Errorf("expected a post call for %s", want)
		}
	}
}

func TestDashUIServedWithCSP(t *testing.T) {
	s := newDashServer(dashDeps{Static: dashUIFS(), Now: time.Now, Rand: rand.Reader, Listen: net.Listen})
	port, err := s.Start()
	if err != nil {
		t.Fatal(err)
	}
	defer s.Stop()
	lu, err := s.LoginURL()
	if err != nil {
		t.Fatal(err)
	}
	pu, err := url.Parse(lu)
	if err != nil {
		t.Fatal(err)
	}
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	r, err := client.Get(lu)
	if err != nil {
		t.Fatal(err)
	}
	r.Body.Close()
	if r.StatusCode != http.StatusSeeOther {
		t.Fatalf("login status = %d", r.StatusCode)
	}
	get := func(path string) *http.Response {
		t.Helper()
		req, err := http.NewRequest("GET", "http://127.0.0.1:"+fmt.Sprint(port)+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Host = pu.Host
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}
	r = get("/")
	if r.StatusCode != 200 {
		t.Fatalf("/ status = %d", r.StatusCode)
	}
	if ct := r.Header.Get("Content-Type"); !strings.Contains(ct, "text/html") {
		t.Errorf("/ content-type = %q", ct)
	}
	csp := r.Header.Get("Content-Security-Policy")
	if !strings.Contains(csp, "script-src 'self'") {
		t.Errorf("missing CSP script-src: %q", csp)
	}
	r.Body.Close()
	r = get("/static/app.js")
	if r.StatusCode != 200 {
		t.Fatalf("/static/app.js status = %d", r.StatusCode)
	}
	if ct := r.Header.Get("Content-Type"); !strings.Contains(ct, "text/javascript") {
		t.Errorf("/static/app.js content-type = %q", ct)
	}
	if r.Header.Get("Content-Security-Policy") == "" {
		t.Error("app.js response missing CSP header")
	}
	r.Body.Close()
}

func TestDashQRStore(t *testing.T) {
	now := time.Now()
	st := newDashApprovalStore(func() time.Time { return now })
	for _, bad := range []string{"http://x", "", "https://a b"} {
		if _, err := st.Put(bad); err == nil {
			t.Errorf("Put(%q) should fail", bad)
		}
	}
	id, err := st.Put("https://a.example/x")
	if err != nil {
		t.Fatal(err)
	}
	if len(id) != 32 {
		t.Fatalf("id length = %d", len(id))
	}
	u, ok := st.Get(id)
	if !ok || u != "https://a.example/x" {
		t.Fatalf("Get round trip failed: %q %v", u, ok)
	}
	if _, ok := st.Get("nope"); ok {
		t.Error("Get of unknown id should fail")
	}
	now = now.Add(dashApprovalTTL + time.Second)
	if _, ok := st.Get(id); ok {
		t.Error("expired entry should not be returned")
	}
}

func TestDashQRSVG(t *testing.T) {
	text := "https://app.lionkey.com.tw/#/c/abc"
	svg, err := qrSVG(text)
	if err != nil {
		t.Fatal(err)
	}
	s := string(svg)
	if !strings.HasPrefix(s, "<svg") {
		t.Fatal("svg must start with <svg")
	}
	if !strings.Contains(s, `viewBox="0 0 `) || !strings.Contains(s, "<path") {
		t.Fatal("svg must have a viewBox and a path")
	}
	c, err := qr.Encode([]byte(text))
	if err != nil {
		t.Fatal(err)
	}
	n := c.Size() + 8
	if !strings.Contains(s, fmt.Sprintf(`viewBox="0 0 %d %d"`, n, n)) {
		t.Errorf("viewBox must be %d, got: %s", n, s[:60])
	}
	if !strings.Contains(s, "crispEdges") {
		t.Error("missing shape-rendering crispEdges")
	}
}

func TestDashQREndpoint(t *testing.T) {
	st := newDashApprovalStore(time.Now)
	pairURL := func(ctx context.Context, id string) (string, error) {
		switch id {
		case "cer1":
			return "https://p.example/pair/cer1", nil
		case "bad1":
			return "http://evil.example", nil
		}
		return "", fmt.Errorf("unknown pairing %s", id)
	}
	s := newDashServer(dashDeps{Static: dashUIFS(), Now: time.Now, Rand: rand.Reader, Listen: net.Listen})
	registerDashQR(s, st, pairURL)
	port, err := s.Start()
	if err != nil {
		t.Fatal(err)
	}
	defer s.Stop()
	lu, err := s.LoginURL()
	if err != nil {
		t.Fatal(err)
	}
	pu, _ := url.Parse(lu)
	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	r, err := client.Get(lu)
	if err != nil {
		t.Fatal(err)
	}
	r.Body.Close()
	base := "http://127.0.0.1:" + fmt.Sprint(port)
	get := func(path string) *http.Response {
		t.Helper()
		req, _ := http.NewRequest("GET", base+path, nil)
		req.Host = pu.Host
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}
	aid, err := st.Put("https://m.example/approve/a1")
	if err != nil {
		t.Fatal(err)
	}
	r = get("/api/qr.svg?for=approval&id=" + aid)
	if r.StatusCode != 200 || r.Header.Get("Content-Type") != "image/svg+xml" {
		t.Fatalf("approval qr status=%d ct=%q", r.StatusCode, r.Header.Get("Content-Type"))
	}
	b, _ := io.ReadAll(r.Body)
	r.Body.Close()
	if !strings.HasPrefix(string(b), "<svg") {
		t.Error("qr body is not svg")
	}
	if r = get("/api/qr.svg?for=approval&id=deadbeef"); r.StatusCode != 404 {
		t.Errorf("unknown approval id status = %d", r.StatusCode)
	}
	r.Body.Close()
	if r = get("/api/qr.svg?for=pair&id=cer1"); r.StatusCode != 200 {
		t.Errorf("pair cer1 status = %d", r.StatusCode)
	}
	r.Body.Close()
	if r = get("/api/qr.svg?for=pair&id=cer2"); r.StatusCode != 404 {
		t.Errorf("pair cer2 status = %d", r.StatusCode)
	}
	r.Body.Close()
	if r = get("/api/qr.svg?for=pair&id=bad1"); r.StatusCode != 404 {
		t.Errorf("insecure pair url status = %d", r.StatusCode)
	}
	r.Body.Close()
	if r = get("/api/qr.svg?for=pair&id=cer1&x=1"); r.StatusCode != 400 {
		t.Errorf("extra query key status = %d", r.StatusCode)
	}
	r.Body.Close()
	if r = get("/api/qr.svg?for=bogus&id=cer1"); r.StatusCode != 400 {
		t.Errorf("bad for value status = %d", r.StatusCode)
	}
	r.Body.Close()
	r = get("/api/approvals/" + aid)
	if r.StatusCode != 200 {
		t.Fatalf("approvals endpoint status = %d", r.StatusCode)
	}
	var m map[string]string
	if err := json.NewDecoder(r.Body).Decode(&m); err != nil {
		t.Fatal(err)
	}
	r.Body.Close()
	if m["url"] != "https://m.example/approve/a1" {
		t.Errorf("approvals url = %q", m["url"])
	}
	// Without a session cookie the API must reject with 401.
	resp, err := http.Get(base + "/api/qr.svg?for=approval&id=" + aid)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 401 {
		t.Errorf("no-cookie status = %d, want 401", resp.StatusCode)
	}
	resp, err = http.Get(base + "/api/approvals/" + aid)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 401 {
		t.Errorf("no-cookie approvals status = %d, want 401", resp.StatusCode)
	}
}

func TestDashUITemplatesAndPendingLabel(t *testing.T) {
	js := readUIFile(t, "static/app.js")
	for _, want := range []string{
		`"aws:" + nick + ":access-key-id"`,
		`"aws:" + nick + ":secret-access-key"`,
		`name.textContent = it.label`,
		`li.append(name, lab)`,
	} {
		if !strings.Contains(js, want) {
			t.Errorf("dashboard missing %q", want)
		}
	}
	if len(menubarIcon) == 0 {
		t.Fatal("menu bar icon was not embedded")
	}
}
