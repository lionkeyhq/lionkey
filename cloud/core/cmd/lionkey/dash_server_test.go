package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"testing/fstest"
	"time"
)

// dashDo runs one request through s and returns the recorder.
func dashDo(s *dashServer, r *http.Request) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, r)
	return rec
}

// dashPostRaw builds a POST request with the default state-change headers for port 4242.
func dashPostRaw(ck *http.Cookie, target, body string) *http.Request {
	r := httptest.NewRequest("POST", target, strings.NewReader(body))
	r.Host = "127.0.0.1:4242"
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("X-Lionkey", "1")
	r.Header.Set("Origin", "http://127.0.0.1:4242")
	if ck != nil {
		r.AddCookie(ck)
	}
	return r
}

// dashPost sends a POST with the default state-change headers for port 4242.
func dashPost(s *dashServer, ck *http.Cookie, target, body string) *httptest.ResponseRecorder {
	return dashDo(s, dashPostRaw(ck, target, body))
}

// dashLogin mints token "tok" valid at now, performs the /login GET and returns the session cookie.
func dashLogin(s *dashServer, now time.Time) *http.Cookie {
	s.mu.Lock()
	s.tokens["tok"] = now.Add(dashTokenTTL)
	s.mu.Unlock()
	r := httptest.NewRequest("GET", "/login?t=tok", nil)
	r.Host = "127.0.0.1:" + strconv.Itoa(s.port)
	rec := dashDo(s, r)
	if rec.Code != http.StatusSeeOther {
		return nil
	}
	for _, ck := range rec.Result().Cookies() {
		if ck.Name == "lk_dash_"+strconv.Itoa(s.port) {
			return ck
		}
	}
	return nil
}

// dashOpGet reports the state and message of one op as seen by the API.
func dashOpGet(s *dashServer, ck *http.Cookie, id string) (string, string) {
	r := httptest.NewRequest("GET", "/api/ops/"+id, nil)
	r.Host = "127.0.0.1:4242"
	r.AddCookie(ck)
	var m map[string]string
	json.Unmarshal(dashDo(s, r).Body.Bytes(), &m)
	return m["state"], m["message"]
}

// dashStartOp posts to an op endpoint and returns the op id.
func dashStartOp(t *testing.T, s *dashServer, ck *http.Cookie, target string) string {
	t.Helper()
	rec := dashPost(s, ck, target, "{}")
	if rec.Code != http.StatusAccepted {
		t.Fatalf("POST %s: got status %d, want 202", target, rec.Code)
	}
	var m map[string]string
	if err := json.Unmarshal(rec.Body.Bytes(), &m); err != nil || m["op"] == "" {
		t.Fatalf("POST %s: bad response %q", target, rec.Body.String())
	}
	return m["op"]
}

// dashWaitOp polls an op until it reaches the wanted state and returns its message.
func dashWaitOp(t *testing.T, s *dashServer, ck *http.Cookie, id, want string) string {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		st, msg := dashOpGet(s, ck, id)
		if st == want {
			return msg
		}
		time.Sleep(2 * time.Millisecond)
	}
	t.Fatalf("op %q never reached state %q", id, want)
	return ""
}

// TestDashHostVariants checks that only Host "127.0.0.1:<port>" is accepted.
func TestDashHostVariants(t *testing.T) {
	now := time.Unix(1700000000, 0)
	s := newDashServer(dashDeps{Now: func() time.Time { return now }})
	s.port = 4242
	for _, h := range []string{"localhost:4242", "127.0.0.1:4243", "[::1]:4242", "evil.test", "127.0.0.1", "127.0.0.1:42420", "127.0.0.1:4242.evil.test"} {
		r := httptest.NewRequest("GET", "/login?t=x", nil)
		r.Host = h
		if rec := dashDo(s, r); rec.Code != http.StatusForbidden {
			t.Errorf("Host %q: got status %d, want 403", h, rec.Code)
		}
	}
	r := httptest.NewRequest("GET", "/login?t=x", nil)
	r.Host = "127.0.0.1:4242"
	if rec := dashDo(s, r); rec.Code == http.StatusForbidden {
		t.Errorf("Host 127.0.0.1:4242: got status %d, want not 403", rec.Code)
	}
}

// TestDashStateChangeChecks exercises the POST envelope: custom header, origin, media type, size and body strictness.
func TestDashStateChangeChecks(t *testing.T) {
	now := time.Unix(1700000000, 0)
	s := newDashServer(dashDeps{Now: func() time.Time { return now }})
	s.port = 4242
	s.Handle("POST", "/api/echo", []string{"a"}, func(ctx context.Context, c dashCall) (any, error) {
		return map[string]bool{"ok": true}, nil
	})
	ck := dashLogin(s, now)
	if ck == nil {
		t.Fatal("login failed")
	}
	check := func(mut func(*http.Request), body string, want int) {
		t.Helper()
		r := dashPostRaw(ck, "/api/echo", body)
		if mut != nil {
			mut(r)
		}
		if rec := dashDo(s, r); rec.Code != want {
			t.Errorf("got status %d, want %d (body %q)", rec.Code, want, body)
		}
	}
	check(func(r *http.Request) { r.Header.Del("X-Lionkey") }, "{}", http.StatusForbidden)
	check(func(r *http.Request) { r.Header.Set("X-Lionkey", "2") }, "{}", http.StatusForbidden)
	check(func(r *http.Request) { r.Header.Set("Origin", "null") }, "{}", http.StatusForbidden)
	check(func(r *http.Request) { r.Header.Del("Origin") }, "{}", http.StatusForbidden)
	check(func(r *http.Request) { r.Header.Set("Origin", "http://127.0.0.1:4243") }, "{}", http.StatusForbidden)
	check(func(r *http.Request) { r.Header.Set("Content-Type", "text/plain") }, "{}", http.StatusUnsupportedMediaType)
	check(func(r *http.Request) { r.Header.Set("Sec-Fetch-Site", "cross-site") }, "{}", http.StatusForbidden)
	okBody := `{"a":"` + strings.Repeat("x", 16376) + `"}`
	if len(okBody) != dashMaxBody {
		t.Fatalf("padded body is %d bytes, want %d", len(okBody), dashMaxBody)
	}
	check(nil, okBody, http.StatusOK)
	check(nil, `{"a":"`+strings.Repeat("x", 16377)+`"}`, http.StatusRequestEntityTooLarge)
	check(nil, `{"b":1}`, http.StatusBadRequest)
	check(nil, `{"a":1,"a":2}`, http.StatusBadRequest)
}

// TestDashLoginToken checks one-time tokens, cookie attributes, token burning and expiry.
func TestDashLoginToken(t *testing.T) {
	now := time.Unix(1700000000, 0)
	s := newDashServer(dashDeps{Now: func() time.Time { return now }})
	defer s.Stop()
	tokOf := func(u string) string {
		p, err := url.Parse(u)
		if err != nil {
			t.Fatalf("bad login URL: %v", err)
		}
		return p.Query().Get("t")
	}
	get := func(tok string, hdr map[string]string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("GET", "/login?t="+tok, nil)
		r.Host = "127.0.0.1:" + strconv.Itoa(s.port)
		for k, v := range hdr {
			r.Header.Set(k, v)
		}
		return dashDo(s, r)
	}
	u1, err := s.LoginURL()
	if err != nil {
		t.Fatalf("LoginURL: %v", err)
	}
	rec := get(tokOf(u1), nil)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("first login: got status %d, want 303", rec.Code)
	}
	if loc := rec.Header().Get("Location"); loc != "/" {
		t.Errorf("Location = %q, want \"/\"", loc)
	}
	var ck *http.Cookie
	name := "lk_dash_" + strconv.Itoa(s.port)
	for _, c := range rec.Result().Cookies() {
		if c.Name == name {
			ck = c
		}
	}
	if ck == nil {
		t.Fatalf("no cookie %q set", name)
	}
	if !ck.HttpOnly || ck.SameSite != http.SameSiteStrictMode || ck.Path != "/" {
		t.Errorf("cookie attrs: HttpOnly=%v SameSite=%v Path=%q", ck.HttpOnly, ck.SameSite, ck.Path)
	}
	if rec := get(tokOf(u1), nil); rec.Code != http.StatusUnauthorized {
		t.Errorf("token reuse: got status %d, want 401", rec.Code)
	}
	u2, err := s.LoginURL()
	if err != nil {
		t.Fatalf("LoginURL 2: %v", err)
	}
	if rec := get("wrong", nil); rec.Code != http.StatusUnauthorized {
		t.Errorf("wrong token: got status %d, want 401", rec.Code)
	}
	if rec := get(tokOf(u2), nil); rec.Code != http.StatusUnauthorized {
		t.Errorf("fresh token after failed attempt: got status %d, want 401 (any /login use burns all tokens)", rec.Code)
	}
	u3, err := s.LoginURL()
	if err != nil {
		t.Fatalf("LoginURL 3: %v", err)
	}
	now = now.Add(61 * time.Second)
	if rec := get(tokOf(u3), nil); rec.Code != http.StatusUnauthorized {
		t.Errorf("expired token: got status %d, want 401", rec.Code)
	}
	u4, err := s.LoginURL()
	if err != nil {
		t.Fatalf("LoginURL 4: %v", err)
	}
	if rec := get(tokOf(u4), map[string]string{"Sec-Fetch-Site": "same-origin"}); rec.Code != http.StatusForbidden {
		t.Errorf("same-origin Sec-Fetch on /login: got status %d, want 403", rec.Code)
	}
}

// TestDashSessions checks session idle timeout, max lifetime and logout.
func TestDashSessions(t *testing.T) {
	now := time.Unix(1700000000, 0)
	s := newDashServer(dashDeps{Now: func() time.Time { return now }})
	s.port = 4242
	probe := func(ck *http.Cookie) int {
		r := httptest.NewRequest("GET", "/api/ops/x", nil)
		r.Host = "127.0.0.1:4242"
		if ck != nil {
			r.AddCookie(ck)
		}
		return dashDo(s, r).Code
	}
	if c := probe(nil); c != http.StatusUnauthorized {
		t.Fatalf("no cookie: got status %d, want 401", c)
	}
	ck := dashLogin(s, now)
	if ck == nil {
		t.Fatal("login failed")
	}
	if c := probe(ck); c != http.StatusNotFound {
		t.Fatalf("fresh session: got status %d, want 404", c)
	}
	now = now.Add(31 * time.Minute)
	if c := probe(ck); c != http.StatusUnauthorized {
		t.Errorf("after 31 min idle: got status %d, want 401", c)
	}
	ck = dashLogin(s, now)
	if ck == nil {
		t.Fatal("re-login failed")
	}
	for i := 0; i < 24; i++ {
		now = now.Add(20 * time.Minute)
		if c := probe(ck); c != http.StatusNotFound {
			t.Fatalf("step %d (20 min activity): got status %d, want 404", i, c)
		}
	}
	now = now.Add(time.Second)
	if c := probe(ck); c != http.StatusUnauthorized {
		t.Errorf("after 8 h + 1 s: got status %d, want 401", c)
	}
	ck = dashLogin(s, now)
	if ck == nil {
		t.Fatal("re-login 2 failed")
	}
	rec := dashPost(s, ck, "/api/logout", "{}")
	if rec.Code != http.StatusOK {
		t.Fatalf("logout: got status %d, want 200", rec.Code)
	}
	if c := probe(ck); c != http.StatusUnauthorized {
		t.Errorf("after logout: got status %d, want 401", c)
	}
}

// TestDashSecurityHeaders checks the fixed security headers and the absence of CORS headers.
func TestDashSecurityHeaders(t *testing.T) {
	now := time.Unix(1700000000, 0)
	s := newDashServer(dashDeps{Now: func() time.Time { return now }})
	s.port = 4242
	s.Handle("POST", "/api/echo", nil, func(ctx context.Context, c dashCall) (any, error) {
		return map[string]bool{"ok": true}, nil
	})
	ck := dashLogin(s, now)
	get200 := dashPost(s, ck, "/api/echo", "{}")
	r := httptest.NewRequest("GET", "/api/ops/x", nil)
	r.Host = "127.0.0.1:4242"
	get401 := dashDo(s, r)
	r = httptest.NewRequest("GET", "/", nil)
	r.Host = "evil.test"
	get403 := dashDo(s, r)
	r = httptest.NewRequest("GET", "/missing", nil)
	r.Host = "127.0.0.1:4242"
	get404 := dashDo(s, r)
	reqEvil := dashPostRaw(ck, "/api/echo", "{}")
	reqEvil.Header.Set("Origin", "http://evil.test")
	getEvil := dashDo(s, reqEvil)
	if getEvil.Code != http.StatusForbidden {
		t.Fatalf("evil origin: got status %d, want 403", getEvil.Code)
	}
	for _, rec := range []*httptest.ResponseRecorder{get200, get401, get403, get404, getEvil} {
		h := rec.Header()
		if h.Get("Content-Security-Policy") != dashCSP {
			t.Errorf("status %d: CSP = %q, want dashCSP", rec.Code, h.Get("Content-Security-Policy"))
		}
		for k, want := range map[string]string{
			"X-Frame-Options":        "DENY",
			"Referrer-Policy":        "no-referrer",
			"Cache-Control":          "no-store",
			"X-Content-Type-Options": "nosniff",
		} {
			if h.Get(k) != want {
				t.Errorf("status %d: %s = %q, want %q", rec.Code, k, h.Get(k), want)
			}
		}
		for k := range h {
			if strings.HasPrefix(k, "Access-Control-") {
				t.Errorf("status %d: unexpected CORS header %q", rec.Code, k)
			}
		}
	}
}

// TestDashListener127 checks that Start binds loopback IPv4 only and that Stop closes the listener.
func TestDashListener127(t *testing.T) {
	s := newDashServer(dashDeps{})
	p, err := s.Start()
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	a, ok := s.ln.Addr().(*net.TCPAddr)
	if !ok || a.IP.To4() == nil || !a.IP.Equal(net.IPv4(127, 0, 0, 1)) {
		t.Fatalf("listener address %v is not 127.0.0.1 IPv4", s.ln.Addr())
	}
	if p != a.Port {
		t.Errorf("Start returned port %d, listener has %d", p, a.Port)
	}
	if p2, _ := s.Start(); p2 != p {
		t.Errorf("second Start returned port %d, want %d", p2, p)
	}
	if err := s.Stop(); err != nil {
		t.Fatalf("Stop: %v", err)
	}
	if s.ln != nil {
		t.Fatal("Stop left the listener open")
	}
	if _, err := net.Dial("tcp", a.String()); err == nil {
		t.Error("connection to the stopped listener succeeded")
	}
}

// TestDashOps checks op lifecycle, error mapping and that ops never run concurrently.
func TestDashOps(t *testing.T) {
	now := time.Unix(1700000000, 0)
	s := newDashServer(dashDeps{Now: func() time.Time { return now }})
	s.port = 4242
	ck := dashLogin(s, now)
	if ck == nil {
		t.Fatal("login failed")
	}
	started := make(chan struct{}, 1)
	release := make(chan struct{})
	s.HandleOp("/api/block", nil, func(ctx context.Context, c dashCall) (string, error) {
		started <- struct{}{}
		<-release
		return "unblocked", nil
	})
	s.HandleOp("/api/cancel", nil, func(ctx context.Context, c dashCall) (string, error) {
		return "", errCancelled
	})
	s.HandleOp("/api/derr", nil, func(ctx context.Context, c dashCall) (string, error) {
		return "", &dashError{Status: http.StatusBadRequest, Code: "boom"}
	})
	s.HandleOp("/api/plain", nil, func(ctx context.Context, c dashCall) (string, error) {
		return "", errors.New("nope")
	})
	var inflight, maxInflight int64
	s.HandleOp("/api/slow", nil, func(ctx context.Context, c dashCall) (string, error) {
		cur := atomic.AddInt64(&inflight, 1)
		for {
			m := atomic.LoadInt64(&maxInflight)
			if cur <= m || atomic.CompareAndSwapInt64(&maxInflight, m, cur) {
				break
			}
		}
		time.Sleep(100 * time.Millisecond)
		atomic.AddInt64(&inflight, -1)
		return "ok", nil
	})
	id := dashStartOp(t, s, ck, "/api/block")
	if st, _ := dashOpGet(s, ck, id); st != "pending" {
		t.Fatalf("blocked op state = %q, want pending", st)
	}
	<-started
	close(release)
	if msg := dashWaitOp(t, s, ck, id, "done"); msg != "unblocked" {
		t.Errorf("done message = %q, want \"unblocked\"", msg)
	}
	id = dashStartOp(t, s, ck, "/api/cancel")
	if msg := dashWaitOp(t, s, ck, id, "cancelled"); msg != "" {
		t.Errorf("cancelled message = %q, want empty", msg)
	}
	id = dashStartOp(t, s, ck, "/api/derr")
	if msg := dashWaitOp(t, s, ck, id, "error"); msg != "boom" {
		t.Errorf("dashError message = %q, want \"boom\"", msg)
	}
	id = dashStartOp(t, s, ck, "/api/plain")
	if msg := dashWaitOp(t, s, ck, id, "error"); msg != "internal" {
		t.Errorf("plain error message = %q, want \"internal\"", msg)
	}
	id1 := dashStartOp(t, s, ck, "/api/slow")
	id2 := dashStartOp(t, s, ck, "/api/slow")
	dashWaitOp(t, s, ck, id1, "done")
	dashWaitOp(t, s, ck, id2, "done")
	if m := atomic.LoadInt64(&maxInflight); m != 1 {
		t.Errorf("max concurrent ops = %d, want 1", m)
	}
}

// TestDashSweepStopsIdleServer checks that the sweeper stops a server idle for over 30 minutes.
func TestDashSweepStopsIdleServer(t *testing.T) {
	now := time.Unix(1700000000, 0)
	s := newDashServer(dashDeps{Now: func() time.Time { return now }})
	defer s.Stop()
	p, err := s.Start()
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	if s.sweep() {
		t.Fatal("fresh server reported as idle")
	}
	now = now.Add(31 * time.Minute)
	if !s.sweep() {
		t.Fatal("sweep did not report stopping the idle server")
	}
	if s.ln != nil {
		t.Error("idle server was not stopped")
	}
	if _, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", p)); err == nil {
		t.Error("listener still open after idle stop")
	}
	if s.sweep() {
		t.Error("sweep reported stopping an already-stopped server")
	}
}

// TestDashStatic checks embedded UI serving and refusals for nil FS, traversal and directory paths.
func TestDashStatic(t *testing.T) {
	now := time.Unix(1700000000, 0)
	s := newDashServer(dashDeps{Now: func() time.Time { return now }})
	s.port = 4242
	r := httptest.NewRequest("GET", "/", nil)
	r.Host = "127.0.0.1:4242"
	if rec := dashDo(s, r); rec.Code != http.StatusNotFound {
		t.Errorf("nil Static: got status %d, want 404", rec.Code)
	}
	f := fstest.MapFS{
		"index.html":    &fstest.MapFile{Data: []byte("<html>hi</html>")},
		"static/app.js": &fstest.MapFile{Data: []byte("console.log(1)")},
	}
	s2 := newDashServer(dashDeps{Now: func() time.Time { return now }, Static: f})
	s2.port = 4242
	get := func(path string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("GET", path, nil)
		r.Host = "127.0.0.1:4242"
		return dashDo(s2, r)
	}
	rec := get("/")
	if rec.Code != http.StatusOK || rec.Header().Get("Content-Type") != "text/html; charset=utf-8" || !strings.Contains(rec.Body.String(), "hi") {
		t.Errorf("/ = status %d ct %q body %q", rec.Code, rec.Header().Get("Content-Type"), rec.Body.String())
	}
	rec = get("/static/app.js")
	if rec.Code != http.StatusOK || rec.Header().Get("Content-Type") != "text/javascript; charset=utf-8" {
		t.Errorf("/static/app.js = status %d ct %q", rec.Code, rec.Header().Get("Content-Type"))
	}
	if rec := get("/static/../index.html"); rec.Code != http.StatusNotFound {
		t.Errorf("traversal path: got status %d, want 404", rec.Code)
	}
	if rec := get("/static/"); rec.Code != http.StatusNotFound {
		t.Errorf("/static/: got status %d, want 404", rec.Code)
	}
}
