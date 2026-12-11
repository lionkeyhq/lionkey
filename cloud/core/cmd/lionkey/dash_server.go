package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"mime"
	"net"
	"net/http"
	"path"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Dashboard timing, size and security constants.
const (
	dashTokenTTL    = 60 * time.Second
	dashSessionIdle = 30 * time.Minute
	dashSessionMax  = 8 * time.Hour
	dashServerIdle  = 30 * time.Minute // stop the server after this long with no session activity
	dashMaxBody     = 16 * 1024
	dashOpTimeout   = 5 * time.Minute
	dashOpKeep      = time.Hour // finished ops are forgotten after this
	dashCSP         = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
)

// dashDeps are the dashboard server's injectable dependencies.
type dashDeps struct {
	Now    func() time.Time                                    // nil → time.Now
	Rand   io.Reader                                           // nil → crypto/rand.Reader
	Static fs.FS                                               // embedded UI ("index.html", "static/..."); nil → "/" and "/static/" answer 404
	Listen func(network, address string) (net.Listener, error) // nil → net.Listen
}

// dashCall is one authenticated API request; path values are available through Req.PathValue.
type dashCall struct {
	Req  *http.Request
	Body map[string]json.RawMessage // strict JSON object for POST (keys already checked), nil for GET
}

// dashFunc answers synchronously; the result is JSON-encoded with status 200.
type dashFunc func(ctx context.Context, c dashCall) (any, error)

// dashOpFunc runs as an asynchronous op (native dialogs); it returns a short human message (never a secret).
type dashOpFunc func(ctx context.Context, c dashCall) (string, error)

// dashError is an API error with an HTTP status and a short code sent as {"error": Code}.
type dashError struct {
	Status int
	Code   string
}

// Error returns the short error code, never any secret or request data.
func (e *dashError) Error() string { return e.Code }

// dashSession tracks one logged-in browser session.
type dashSession struct{ created, lastSeen time.Time }

// dashOp tracks one asynchronous operation.
type dashOp struct {
	State, Message string
	finished       time.Time
} // State: "pending" | "done" | "cancelled" | "error"

// dashServer serves the dashboard on 127.0.0.1 only.
type dashServer struct {
	mu           sync.Mutex
	deps         dashDeps
	port         int
	ln           net.Listener
	srv          *http.Server
	mux          *http.ServeMux
	noMethod     map[string]bool
	tokens       map[string]time.Time // login token → expiry
	sessions     map[string]*dashSession
	ops          map[string]*dashOp
	dialogMu     sync.Mutex // one native dialog at a time
	lastActivity time.Time
	sweeperDone  chan struct{}
}

// newDashServer creates a dashboard server with its built-in endpoints registered.
func newDashServer(d dashDeps) *dashServer {
	s := &dashServer{
		deps:     d,
		mux:      http.NewServeMux(),
		noMethod: map[string]bool{},
		tokens:   map[string]time.Time{},
		sessions: map[string]*dashSession{},
		ops:      map[string]*dashOp{},
	}
	s.Handle("POST", "/api/logout", nil, s.callLogout)
	s.Handle("GET", "/api/ops/{op}", nil, s.callOps)
	return s
}

// Handle registers a synchronous API endpoint; keys lists allowed top-level JSON keys for POST (nil → only {}).
func (s *dashServer) Handle(method, pattern string, keys []string, f dashFunc) {
	s.mux.Handle(method+" "+pattern, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.callAPI(w, r, keys, f)
	}))
	s.addNoMethod(pattern)
}

// HandleOp registers a POST endpoint that starts an asynchronous op and replies 202 {"op": id}.
func (s *dashServer) HandleOp(pattern string, keys []string, f dashOpFunc) {
	s.mux.Handle("POST "+pattern, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.callOp(w, r, keys, f)
	}))
	s.addNoMethod(pattern)
}

// addNoMethod registers a method-less fallback so a known path with the wrong method answers 405.
func (s *dashServer) addNoMethod(pattern string) {
	if !s.noMethod[pattern] {
		s.noMethod[pattern] = true
		s.mux.Handle(pattern, dashMethodMismatch{})
	}
}

// callAPI runs a synchronous endpoint after the security envelope has been enforced.
func (s *dashServer) callAPI(w http.ResponseWriter, r *http.Request, keys []string, f dashFunc) {
	var body map[string]json.RawMessage
	if r.Method == http.MethodPost {
		if e := checkStateChange(r, s.port); e != nil {
			writeDashErr(w, e)
			return
		}
		b, e := s.readBody(r, keys)
		if e != nil {
			writeDashErr(w, e)
			return
		}
		body = b
	}
	v, err := f(r.Context(), dashCall{Req: r, Body: body})
	if err != nil {
		var de *dashError
		switch {
		case errors.Is(err, errCancelled):
			dashAPIErr(w, http.StatusConflict, "cancelled")
		case errors.As(err, &de):
			dashAPIErr(w, de.Status, de.Code)
		default:
			dashAPIErr(w, http.StatusInternalServerError, "internal")
		}
		return
	}
	dashWriteJSON(w, http.StatusOK, v)
}

// callOp validates an op-starting POST, replies 202 and runs the op in the background.
func (s *dashServer) callOp(w http.ResponseWriter, r *http.Request, keys []string, f dashOpFunc) {
	if e := checkStateChange(r, s.port); e != nil {
		writeDashErr(w, e)
		return
	}
	body, e := s.readBody(r, keys)
	if e != nil {
		writeDashErr(w, e)
		return
	}
	id, err := s.newID(16)
	if err != nil {
		dashAPIErr(w, http.StatusInternalServerError, "internal")
		return
	}
	s.mu.Lock()
	s.ops[id] = &dashOp{State: "pending"}
	s.mu.Unlock()
	dashWriteJSON(w, http.StatusAccepted, map[string]string{"op": id})
	req := r.Clone(context.Background())
	go func() {
		s.dialogMu.Lock()
		defer s.dialogMu.Unlock()
		ctx, cancel := context.WithTimeout(req.Context(), dashOpTimeout)
		defer cancel()
		msg, err := f(ctx, dashCall{Req: req, Body: body})
		st, m := "done", msg
		if err != nil {
			var de *dashError
			switch {
			case errors.Is(err, errCancelled):
				st, m = "cancelled", ""
			case errors.As(err, &de):
				st, m = "error", de.Code
			default:
				st, m = "error", "internal"
			}
		}
		s.mu.Lock()
		if op := s.ops[id]; op != nil {
			op.State, op.Message, op.finished = st, m, s.now()
		}
		s.mu.Unlock()
	}()
}

// callLogout deletes the caller's session.
func (s *dashServer) callLogout(ctx context.Context, c dashCall) (any, error) {
	if ck, err := c.Req.Cookie("lk_dash_" + strconv.Itoa(s.port)); err == nil {
		s.mu.Lock()
		delete(s.sessions, ck.Value)
		s.mu.Unlock()
	}
	return map[string]bool{"ok": true}, nil
}

// callOps reports the state and message of one asynchronous op.
func (s *dashServer) callOps(ctx context.Context, c dashCall) (any, error) {
	id := c.Req.PathValue("op")
	// Copy the fields under the lock: the op's goroutine updates State/Message under s.mu.
	s.mu.Lock()
	op := s.ops[id]
	var state, message string
	if op != nil {
		state, message = op.State, op.Message
	}
	s.mu.Unlock()
	if op == nil {
		return nil, &dashError{Status: http.StatusNotFound, Code: "not_found"}
	}
	return map[string]string{"state": state, "message": message}, nil
}

// Start binds "tcp4" "127.0.0.1:0", serves in a goroutine and returns the port; a second call returns the same port.
func (s *dashServer) Start() (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ln != nil {
		return s.port, nil
	}
	listen := s.deps.Listen
	if listen == nil {
		listen = net.Listen
	}
	ln, err := listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	s.ln = ln
	if a, ok := ln.Addr().(*net.TCPAddr); ok {
		s.port = a.Port
	} else {
		_, p, err := net.SplitHostPort(ln.Addr().String())
		if err != nil {
			ln.Close()
			return 0, err
		}
		s.port, _ = strconv.Atoi(p)
	}
	s.srv = &http.Server{Handler: s}
	s.lastActivity = s.now()
	go s.srv.Serve(ln)
	if s.sweeperDone == nil {
		s.sweeperDone = make(chan struct{})
		go s.sweepLoop(s.sweeperDone)
	}
	return s.port, nil
}

// LoginURL starts the server if needed, mints a fresh one-time token and returns the login URL.
func (s *dashServer) LoginURL() (string, error) {
	if _, err := s.Start(); err != nil {
		return "", err
	}
	tok, err := s.newID(32)
	if err != nil {
		return "", err
	}
	s.mu.Lock()
	s.tokens = map[string]time.Time{tok: s.now().Add(dashTokenTTL)} // only the newest token is kept
	s.lastActivity = s.now()                                        // a fresh login link keeps an idle server alive
	s.mu.Unlock()
	return "http://127.0.0.1:" + strconv.Itoa(s.port) + "/login?t=" + tok, nil
}

// Stop closes the listener and forgets every token, session and op.
func (s *dashServer) Stop() error {
	s.mu.Lock()
	var err error
	if s.ln != nil {
		err = s.ln.Close()
		s.ln = nil
	}
	if s.srv != nil {
		s.srv.Close()
		s.srv = nil
	}
	if s.sweeperDone != nil {
		close(s.sweeperDone)
		s.sweeperDone = nil
	}
	s.tokens = map[string]time.Time{}
	s.sessions = map[string]*dashSession{}
	s.ops = map[string]*dashOp{}
	s.mu.Unlock()
	return err
}

// sweepLoop runs the periodic sweep until the server is stopped.
func (s *dashServer) sweepLoop(done <-chan struct{}) {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-done:
			return
		case <-t.C:
			s.sweep()
		}
	}
}

// sweep expires tokens, sessions and finished ops and stops an idle server; it reports whether it stopped the server.
func (s *dashServer) sweep() bool {
	s.mu.Lock()
	now := s.now()
	for k, exp := range s.tokens {
		if now.After(exp) {
			delete(s.tokens, k)
		}
	}
	for k, sess := range s.sessions {
		if now.Sub(sess.lastSeen) > dashSessionIdle || now.Sub(sess.created) > dashSessionMax {
			delete(s.sessions, k)
		}
	}
	for k, op := range s.ops {
		if !op.finished.IsZero() && now.Sub(op.finished) > dashOpKeep {
			delete(s.ops, k)
		}
	}
	idle := s.ln != nil && now.Sub(s.lastActivity) > dashServerIdle
	s.mu.Unlock()
	if idle {
		s.Stop()
		return true
	}
	return false
}

// ServeHTTP applies the security envelope and routes login, static and API requests.
func (s *dashServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	securityHeaders(w.Header())
	if !checkHost(r, s.port) {
		dashAPIErr(w, http.StatusForbidden, "forbidden")
		return
	}
	sfs := r.Header.Get("Sec-Fetch-Site")
	if r.URL.Path == "/login" {
		if sfs != "" && sfs != "none" {
			dashAPIErr(w, http.StatusForbidden, "forbidden")
			return
		}
	} else if sfs != "" && sfs != "same-origin" && sfs != "none" {
		dashAPIErr(w, http.StatusForbidden, "forbidden")
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		dashAPIErr(w, http.StatusMethodNotAllowed, "method_not_allowed")
		return
	}
	if r.URL.Path == "/login" {
		s.handleLogin(w, r)
		return
	}
	if strings.HasPrefix(r.URL.Path, "/api/") {
		if s.sessionAuth(r) == nil {
			dashAPIErr(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		if _, pat := s.mux.Handler(r); pat == "" {
			dashAPIErr(w, http.StatusNotFound, "not_found")
		} else {
			s.mux.ServeHTTP(w, r) // through the mux so r.PathValue is populated
		}
		return
	}
	s.serveStatic(w, r)
}

// handleLogin consumes every outstanding token and, on success, creates a session and redirects to "/".
func (s *dashServer) handleLogin(w http.ResponseWriter, r *http.Request) {
	now := s.now()
	q := r.URL.Query()
	s.mu.Lock()
	old := s.tokens
	s.tokens = map[string]time.Time{} // a login attempt can never be retried
	var sid, mintErr string
	valid := r.Method == http.MethodGet && len(q) == 1 && len(q["t"]) == 1 && q["t"][0] != ""
	if valid {
		p := q["t"][0]
		for k, exp := range old {
			if subtle.ConstantTimeCompare([]byte(k), []byte(p)) == 1 && now.Before(exp) && sid == "" {
				id, err := s.newID(32)
				if err != nil {
					mintErr = "internal"
					valid = false
				} else {
					sid = id
				}
			}
		}
	}
	if valid && sid != "" {
		s.sessions[sid] = &dashSession{created: now, lastSeen: now}
		s.lastActivity = now
	}
	s.mu.Unlock()
	if mintErr != "" {
		dashAPIErr(w, http.StatusInternalServerError, mintErr)
		return
	}
	if !valid || sid == "" {
		dashAPIErr(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	http.SetCookie(w, &http.Cookie{Name: "lk_dash_" + strconv.Itoa(s.port), Value: sid, Path: "/", HttpOnly: true, SameSite: http.SameSiteStrictMode})
	w.Header().Set("Location", "/")
	w.WriteHeader(http.StatusSeeOther)
}

// sessionAuth returns the request's live session (updating lastSeen) or nil.
func (s *dashServer) sessionAuth(r *http.Request) *dashSession {
	ck, err := r.Cookie("lk_dash_" + strconv.Itoa(s.port))
	if err != nil || ck.Value == "" {
		return nil
	}
	now := s.now()
	s.mu.Lock()
	sess := s.sessions[ck.Value]
	if sess == nil || now.Sub(sess.lastSeen) > dashSessionIdle || now.Sub(sess.created) > dashSessionMax {
		sess = nil
	} else {
		sess.lastSeen = now
		s.lastActivity = now
	}
	s.mu.Unlock()
	return sess
}

// serveStatic serves the embedded UI files, refusing anything that is not a plain existing file.
func (s *dashServer) serveStatic(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		dashAPIErr(w, http.StatusNotFound, "not_found")
		return
	}
	name := ""
	switch {
	case r.URL.Path == "/":
		name = "index.html"
	case strings.HasPrefix(r.URL.Path, "/static/"):
		name = strings.TrimPrefix(r.URL.Path, "/static/")
	default:
		dashAPIErr(w, http.StatusNotFound, "not_found")
		return
	}
	if s.deps.Static == nil || name == "" || strings.Contains(name, "..") || strings.HasPrefix(name, "/") || strings.HasSuffix(name, "/") {
		dashAPIErr(w, http.StatusNotFound, "not_found")
		return
	}
	if r.URL.Path != "/" {
		name = "static/" + name
	}
	f, err := s.deps.Static.Open(name)
	if err != nil {
		dashAPIErr(w, http.StatusNotFound, "not_found")
		return
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || st.IsDir() {
		dashAPIErr(w, http.StatusNotFound, "not_found")
		return
	}
	w.Header().Set("Content-Type", staticType(name))
	io.Copy(w, f)
}

// staticType maps a file extension to the response content type.
func staticType(name string) string {
	switch path.Ext(name) {
	case ".html":
		return "text/html; charset=utf-8"
	case ".js":
		return "text/javascript; charset=utf-8"
	case ".css":
		return "text/css; charset=utf-8"
	case ".png":
		return "image/png"
	case ".svg":
		return "image/svg+xml"
	default:
		return "application/octet-stream"
	}
}

// checkHost reports whether r.Host is exactly "127.0.0.1:<port>".
func checkHost(r *http.Request, port int) bool {
	return r.Host == "127.0.0.1:"+strconv.Itoa(port)
}

// checkStateChange enforces the POST content-type, custom-header, origin and size rules.
func checkStateChange(r *http.Request, port int) error {
	mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mt != "application/json" {
		return &dashError{Status: http.StatusUnsupportedMediaType, Code: "unsupported_media_type"}
	}
	if r.Header.Get("X-Lionkey") != "1" {
		return &dashError{Status: http.StatusForbidden, Code: "forbidden"}
	}
	if r.Header.Get("Origin") != "http://127.0.0.1:"+strconv.Itoa(port) {
		return &dashError{Status: http.StatusForbidden, Code: "forbidden"}
	}
	return nil
}

// securityHeaders sets the fixed security response headers.
func securityHeaders(h http.Header) {
	h.Set("Content-Security-Policy", dashCSP)
	h.Set("X-Frame-Options", "DENY")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
}

// readBody reads and strictly parses a POST body as a JSON object with only allowed, unique keys.
func (s *dashServer) readBody(r *http.Request, keys []string) (map[string]json.RawMessage, error) {
	data, _ := io.ReadAll(io.LimitReader(r.Body, dashMaxBody+1))
	if len(data) > dashMaxBody {
		return nil, &dashError{Status: http.StatusRequestEntityTooLarge, Code: "too_large"}
	}
	m, err := parseJSONObject(data, keys)
	if err != nil {
		return nil, &dashError{Status: http.StatusBadRequest, Code: "bad_request"}
	}
	return m, nil
}

// parseJSONObject decodes one strict JSON object (empty input counts as {}) with only allowed, unique keys.
func parseJSONObject(data []byte, keys []string) (map[string]json.RawMessage, error) {
	allowed := make(map[string]bool, len(keys))
	for _, k := range keys {
		allowed[k] = true
	}
	m := map[string]json.RawMessage{}
	data = bytes.TrimSpace(data)
	if len(data) == 0 {
		return m, nil
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	if d, ok := tok.(json.Delim); !ok || d != '{' {
		return nil, errors.New("not an object")
	}
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return nil, err
		}
		key, ok := tok.(string)
		if !ok {
			return nil, errors.New("bad key")
		}
		if !allowed[key] {
			return nil, errors.New("unknown key")
		}
		if _, dup := m[key]; dup {
			return nil, errors.New("duplicate key")
		}
		var raw json.RawMessage
		if err := dec.Decode(&raw); err != nil {
			return nil, err
		}
		m[key] = raw
	}
	if _, err := dec.Token(); err != nil { // closing '}'
		return nil, err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("trailing data")
	}
	return m, nil
}

// dashWriteJSON writes a JSON response with the given status.
func dashWriteJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

// dashAPIErr writes {"error": code} with the given status.
func dashAPIErr(w http.ResponseWriter, status int, code string) {
	dashWriteJSON(w, status, map[string]string{"error": code})
}

// writeDashErr writes a *dashError as its JSON API error.
func writeDashErr(w http.ResponseWriter, e error) {
	de := e.(*dashError)
	dashAPIErr(w, de.Status, de.Code)
}

// dashMethodMismatch answers 405 for a known path requested with the wrong method.
type dashMethodMismatch struct{}

// ServeHTTP writes the JSON 405 response.
func (dashMethodMismatch) ServeHTTP(w http.ResponseWriter, _ *http.Request) {
	dashAPIErr(w, http.StatusMethodNotAllowed, "method_not_allowed")
}

// now returns the current time, honoring an injected clock.
func (s *dashServer) now() time.Time {
	if s.deps.Now != nil {
		return s.deps.Now()
	}
	return time.Now()
}

// newID returns n random bytes, base64url-encoded without padding.
func (s *dashServer) newID(n int) (string, error) {
	rnd := s.deps.Rand
	if rnd == nil {
		rnd = rand.Reader
	}
	b := make([]byte, n)
	if _, err := io.ReadFull(rnd, b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}
