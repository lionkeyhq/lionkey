package client

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func assertSessionSignedHeaders(t *testing.T, h http.Header) {
	t.Helper()
	for _, k := range v3SignedHeaders {
		if h.Get(k) == "" {
			t.Errorf("missing signed header %s", k)
		}
	}
}

func TestSessionStatus(t *testing.T) {
	dev := v3TestDevice(t)
	var gotMethod, gotPath, gotQuery string
	var gotHeaders http.Header
	wantBody := `{"active":true}`

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotMethod = r.Method
		gotPath = r.URL.Path
		gotQuery = r.URL.RawQuery
		gotHeaders = r.Header.Clone()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(wantBody))
	}))
	defer srv.Close()

	dev.API = srv.URL
	c := v3Client(t, srv.URL, &dev)

	hash := strings.Repeat("a", 64)
	active, err := c.SessionStatus(context.Background(), hash)
	if err != nil {
		t.Fatalf("SessionStatus(true): %v", err)
	}
	if !active {
		t.Error("active = false, want true")
	}
	if gotMethod != http.MethodGet {
		t.Errorf("method = %q, want %q", gotMethod, http.MethodGet)
	}
	if gotPath != "/v3/sessions/"+hash {
		t.Errorf("path = %q, want %q", gotPath, "/v3/sessions/"+hash)
	}
	if gotQuery != "" {
		t.Errorf("query = %q, want empty", gotQuery)
	}
	assertSessionSignedHeaders(t, gotHeaders)

	wantBody = `{"active":false}`
	active, err = c.SessionStatus(context.Background(), hash)
	if err != nil {
		t.Fatalf("SessionStatus(false): %v", err)
	}
	if active {
		t.Error("active = true, want false")
	}
}

func TestSessionStatusStrictJSONAndHTTPStatus(t *testing.T) {
	dev := v3TestDevice(t)
	statusCode := http.StatusOK
	respBody := `{"active":true,"extra":1}`

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(statusCode)
		_, _ = w.Write([]byte(respBody))
	}))
	defer srv.Close()

	dev.API = srv.URL
	c := v3Client(t, srv.URL, &dev)
	hash := strings.Repeat("b", 64)

	if _, err := c.SessionStatus(context.Background(), hash); err == nil {
		t.Fatal("expected error for unknown JSON field")
	}

	respBody = `{}`
	if _, err := c.SessionStatus(context.Background(), hash); err == nil {
		t.Fatal("expected error for missing active field")
	}

	statusCode = http.StatusInternalServerError
	respBody = `{"error":"boom"}`
	if _, err := c.SessionStatus(context.Background(), hash); err == nil {
		t.Fatal("expected error for non-200 status")
	}
}

func TestSessionStatusInvalidHash(t *testing.T) {
	dev := v3TestDevice(t)
	called := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	dev.API = srv.URL
	c := v3Client(t, srv.URL, &dev)

	badHashes := []string{
		"",
		strings.Repeat("a", 63),
		strings.Repeat("a", 65),
		strings.Repeat("A", 64),
		strings.Repeat("g", 64),
		"../" + strings.Repeat("a", 61),
	}
	for _, h := range badHashes {
		if _, err := c.SessionStatus(context.Background(), h); err == nil {
			t.Errorf("SessionStatus(%q) succeeded, want error", h)
		}
	}
	if called {
		t.Error("HTTP handler was called for invalid hash")
	}
}

func TestRecordSession(t *testing.T) {
	dev := v3TestDevice(t)
	var gotMethod, gotPath string
	var gotHeaders http.Header
	var gotBody []byte
	statusCode := http.StatusOK

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotMethod = r.Method
		gotPath = r.URL.Path
		gotHeaders = r.Header.Clone()
		gotBody, _ = io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(statusCode)
		_, _ = w.Write([]byte(`{}`))
	}))
	defer srv.Close()

	dev.API = srv.URL
	c := v3Client(t, srv.URL, &dev)

	if err := c.RecordSession(context.Background(), "apv-123", "canonical-session-text"); err != nil {
		t.Fatalf("RecordSession: %v", err)
	}
	if gotMethod != http.MethodPost {
		t.Errorf("method = %q, want %q", gotMethod, http.MethodPost)
	}
	if gotPath != "/v3/sessions" {
		t.Errorf("path = %q, want %q", gotPath, "/v3/sessions")
	}
	assertSessionSignedHeaders(t, gotHeaders)

	var decoded map[string]string
	if err := json.Unmarshal(gotBody, &decoded); err != nil {
		t.Fatalf("unmarshal request body: %v", err)
	}
	if len(decoded) != 2 || decoded["approval_id"] != "apv-123" || decoded["text"] != "canonical-session-text" {
		t.Errorf("unexpected body: %v", decoded)
	}

	statusCode = http.StatusBadGateway
	if err := c.RecordSession(context.Background(), "apv-123", "canonical-session-text"); err == nil {
		t.Fatal("expected error for non-200 status")
	}
}

func TestRecordSessionInvalidApprovalID(t *testing.T) {
	dev := v3TestDevice(t)
	called := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	dev.API = srv.URL
	c := v3Client(t, srv.URL, &dev)

	for _, badID := range []string{"", "../evil", "bad/id", "has space"} {
		if err := c.RecordSession(context.Background(), badID, "text"); err == nil {
			t.Errorf("RecordSession(%q) succeeded, want error", badID)
		}
	}
	if called {
		t.Error("HTTP handler was called for invalid approval id")
	}
}

func TestRevokeSession(t *testing.T) {
	dev := v3TestDevice(t)
	var gotMethod, gotPath string
	var gotHeaders http.Header
	var gotBody []byte
	statusCode := http.StatusOK

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotMethod = r.Method
		gotPath = r.URL.Path
		gotHeaders = r.Header.Clone()
		gotBody, _ = io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(statusCode)
		_, _ = w.Write([]byte(`{}`))
	}))
	defer srv.Close()

	dev.API = srv.URL
	c := v3Client(t, srv.URL, &dev)

	hash := strings.Repeat("c", 64)
	if err := c.RevokeSession(context.Background(), hash); err != nil {
		t.Fatalf("RevokeSession: %v", err)
	}
	if gotMethod != http.MethodPost {
		t.Errorf("method = %q, want %q", gotMethod, http.MethodPost)
	}
	if gotPath != "/v3/sessions/"+hash+"/revoke" {
		t.Errorf("path = %q, want %q", gotPath, "/v3/sessions/"+hash+"/revoke")
	}
	if strings.TrimSpace(string(gotBody)) != "{}" {
		t.Errorf("body = %q, want {}", string(gotBody))
	}
	assertSessionSignedHeaders(t, gotHeaders)

	statusCode = http.StatusInternalServerError
	if err := c.RevokeSession(context.Background(), hash); err == nil {
		t.Fatal("expected error for non-200 status")
	}
}

func TestRevokeSessionInvalidHash(t *testing.T) {
	dev := v3TestDevice(t)
	called := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	dev.API = srv.URL
	c := v3Client(t, srv.URL, &dev)

	badHashes := []string{
		"",
		strings.Repeat("c", 63),
		strings.Repeat("c", 65),
		strings.Repeat("C", 64),
		strings.Repeat("z", 64),
		"../" + strings.Repeat("c", 61),
	}
	for _, h := range badHashes {
		if err := c.RevokeSession(context.Background(), h); err == nil {
			t.Errorf("RevokeSession(%q) succeeded, want error", h)
		}
	}
	if called {
		t.Error("HTTP handler was called for invalid hash")
	}
}
