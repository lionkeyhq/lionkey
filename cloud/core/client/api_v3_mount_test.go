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

func assertMountSignedHeaders(t *testing.T, h http.Header) {
	t.Helper()
	for _, k := range v3SignedHeaders {
		if h.Get(k) == "" {
			t.Errorf("missing signed header %s", k)
		}
	}
}

func TestMountStatus(t *testing.T) {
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
	active, err := c.MountStatus(context.Background(), hash)
	if err != nil {
		t.Fatalf("MountStatus(true): %v", err)
	}
	if !active {
		t.Error("active = false, want true")
	}
	if gotMethod != http.MethodGet {
		t.Errorf("method = %q, want %q", gotMethod, http.MethodGet)
	}
	if gotPath != "/v3/mounts/"+hash {
		t.Errorf("path = %q, want %q", gotPath, "/v3/mounts/"+hash)
	}
	if gotQuery != "" {
		t.Errorf("query = %q, want empty", gotQuery)
	}
	assertMountSignedHeaders(t, gotHeaders)

	wantBody = `{"active":false}`
	active, err = c.MountStatus(context.Background(), hash)
	if err != nil {
		t.Fatalf("MountStatus(false): %v", err)
	}
	if active {
		t.Error("active = true, want false")
	}
}

func TestMountStatusStrictJSONAndHTTPStatus(t *testing.T) {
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

	if _, err := c.MountStatus(context.Background(), hash); err == nil {
		t.Fatal("expected error for unknown JSON field")
	}

	respBody = `{}`
	if _, err := c.MountStatus(context.Background(), hash); err == nil {
		t.Fatal("expected error for missing active field")
	}

	statusCode = http.StatusInternalServerError
	respBody = `{"error":"boom"}`
	if _, err := c.MountStatus(context.Background(), hash); err == nil {
		t.Fatal("expected error for non-200 status")
	}
}

func TestMountStatusInvalidHash(t *testing.T) {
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
	for _, bad := range badHashes {
		if _, err := c.MountStatus(context.Background(), bad); err == nil {
			t.Errorf("MountStatus(%q) succeeded, want error", bad)
		}
	}
	if called {
		t.Fatal("unexpected HTTP call for invalid mount hash")
	}
}

func TestRecordMount(t *testing.T) {
	dev := v3TestDevice(t)
	var gotMethod, gotPath, gotQuery string
	var gotBody []byte
	var gotHeaders http.Header

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotMethod = r.Method
		gotPath = r.URL.Path
		gotQuery = r.URL.RawQuery
		gotHeaders = r.Header.Clone()
		var err error
		gotBody, err = io.ReadAll(r.Body)
		if err != nil {
			t.Fatalf("read body: %v", err)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()

	dev.API = srv.URL
	c := v3Client(t, srv.URL, &dev)

	const canonicalText = "lionkey-use-v1\nmode: mount\n"
	if err := c.RecordMount(context.Background(), "item-1", "app-42", canonicalText); err != nil {
		t.Fatalf("RecordMount: %v", err)
	}
	if gotMethod != http.MethodPost {
		t.Errorf("method = %q, want %q", gotMethod, http.MethodPost)
	}
	if gotPath != "/v3/mounts" {
		t.Errorf("path = %q, want %q", gotPath, "/v3/mounts")
	}
	if gotQuery != "" {
		t.Errorf("query = %q, want empty", gotQuery)
	}
	assertMountSignedHeaders(t, gotHeaders)

	var m map[string]any
	if err := json.Unmarshal(gotBody, &m); err != nil {
		t.Fatalf("unmarshal request body: %v", err)
	}
	if len(m) != 3 || m["item"] != "item-1" || m["approval_id"] != "app-42" || m["text"] != canonicalText {
		t.Errorf("request body = %#v, want item, approval_id, text", m)
	}
}

func TestRecordMountErrorAndInvalidID(t *testing.T) {
	dev := v3TestDevice(t)
	called := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"error":"bad request"}`))
	}))
	defer srv.Close()

	dev.API = srv.URL
	c := v3Client(t, srv.URL, &dev)

	if err := c.RecordMount(context.Background(), "../bad", "app-1", "text"); err == nil {
		t.Error("expected error for invalid item id")
	}
	if err := c.RecordMount(context.Background(), "item-1", "", "text"); err == nil {
		t.Error("expected error for empty approval id")
	}
	if called {
		t.Fatal("unexpected HTTP call for invalid id")
	}

	if err := c.RecordMount(context.Background(), "item-1", "app-1", "text"); err == nil {
		t.Fatal("expected error for non-200 response")
	}
}

func TestRevokeMount(t *testing.T) {
	dev := v3TestDevice(t)
	var gotMethod, gotPath, gotQuery string
	var gotBody []byte
	var gotHeaders http.Header

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotMethod = r.Method
		gotPath = r.URL.Path
		gotQuery = r.URL.RawQuery
		gotHeaders = r.Header.Clone()
		var err error
		gotBody, err = io.ReadAll(r.Body)
		if err != nil {
			t.Fatalf("read body: %v", err)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()

	dev.API = srv.URL
	c := v3Client(t, srv.URL, &dev)

	hash := strings.Repeat("c", 64)
	if err := c.RevokeMount(context.Background(), hash); err != nil {
		t.Fatalf("RevokeMount: %v", err)
	}
	if gotMethod != http.MethodPost {
		t.Errorf("method = %q, want %q", gotMethod, http.MethodPost)
	}
	if gotPath != "/v3/mounts/"+hash+"/revoke" {
		t.Errorf("path = %q, want %q", gotPath, "/v3/mounts/"+hash+"/revoke")
	}
	if gotQuery != "" {
		t.Errorf("query = %q, want empty", gotQuery)
	}
	assertMountSignedHeaders(t, gotHeaders)

	var m map[string]any
	if err := json.Unmarshal(gotBody, &m); err != nil {
		t.Fatalf("unmarshal revoke body %q: %v", string(gotBody), err)
	}
	if len(m) != 0 {
		t.Errorf("revoke body = %#v, want empty JSON object", m)
	}
}

func TestRevokeMountErrorAndInvalidHash(t *testing.T) {
	dev := v3TestDevice(t)
	called := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"error":"not found"}`))
	}))
	defer srv.Close()

	dev.API = srv.URL
	c := v3Client(t, srv.URL, &dev)

	for _, bad := range []string{"", strings.Repeat("c", 63), strings.Repeat("C", 64), strings.Repeat("z", 64), "../bad"} {
		if err := c.RevokeMount(context.Background(), bad); err == nil {
			t.Errorf("RevokeMount(%q) succeeded, want error", bad)
		}
	}
	if called {
		t.Fatal("unexpected HTTP call for invalid mount hash")
	}

	if err := c.RevokeMount(context.Background(), strings.Repeat("d", 64)); err == nil {
		t.Fatal("expected error for non-200 status")
	}
}
