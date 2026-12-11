package client

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

func assertTierSignedHeaders(t *testing.T, h http.Header) {
	t.Helper()
	for _, k := range v3SignedHeaders {
		if h.Get(k) == "" {
			t.Errorf("missing signed header %s", k)
		}
	}
}

func TestTierSeq(t *testing.T) {
	dev := v3TestDevice(t)
	var gotMethod, gotPath, gotQuery string
	var gotHeaders http.Header
	wantBody := `{"seq":0}`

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

	seq, err := c.TierSeq(context.Background(), "item-1")
	if err != nil {
		t.Fatalf("TierSeq(0): %v", err)
	}
	if seq != 0 {
		t.Errorf("seq = %d, want 0", seq)
	}
	if gotMethod != http.MethodGet {
		t.Errorf("method = %q, want %q", gotMethod, http.MethodGet)
	}
	if gotPath != "/v3/tiers/item-1" {
		t.Errorf("path = %q, want %q", gotPath, "/v3/tiers/item-1")
	}
	if gotQuery != "" {
		t.Errorf("query = %q, want empty", gotQuery)
	}
	assertTierSignedHeaders(t, gotHeaders)

	wantBody = `{"seq":7}`
	seq, err = c.TierSeq(context.Background(), "item-1")
	if err != nil {
		t.Fatalf("TierSeq(7): %v", err)
	}
	if seq != 7 {
		t.Errorf("seq = %d, want 7", seq)
	}
}

func TestTierSeqStrictJSON(t *testing.T) {
	dev := v3TestDevice(t)
	respBody := `{"seq":1,"extra":true}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(respBody))
	}))
	defer srv.Close()

	dev.API = srv.URL
	c := v3Client(t, srv.URL, &dev)
	if _, err := c.TierSeq(context.Background(), "item-1"); err == nil {
		t.Fatal("expected error for unknown JSON field")
	}

	respBody = `{}`
	if _, err := c.TierSeq(context.Background(), "item-1"); err == nil {
		t.Fatal("expected error for missing seq field")
	}
}

func TestTierSeqInvalidID(t *testing.T) {
	dev := v3TestDevice(t)
	called := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	dev.API = srv.URL
	c := v3Client(t, srv.URL, &dev)
	for _, bad := range []string{"", "../other", "a/b"} {
		if _, err := c.TierSeq(context.Background(), bad); err == nil {
			t.Errorf("TierSeq(%q) succeeded, want error", bad)
		}
	}
	if called {
		t.Fatal("unexpected HTTP call for invalid item id")
	}
}

func TestRecordTierSeq(t *testing.T) {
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

	const canonicalText = "lionkey-use-v1\nmode: tier\n"
	if err := c.RecordTierSeq(context.Background(), "item-1", "app-42", canonicalText, 3); err != nil {
		t.Fatalf("RecordTierSeq: %v", err)
	}
	if gotMethod != http.MethodPost {
		t.Errorf("method = %q, want %q", gotMethod, http.MethodPost)
	}
	if gotPath != "/v3/tiers/item-1" {
		t.Errorf("path = %q, want %q", gotPath, "/v3/tiers/item-1")
	}
	if gotQuery != "" {
		t.Errorf("query = %q, want empty", gotQuery)
	}
	assertTierSignedHeaders(t, gotHeaders)

	var m map[string]any
	if err := json.Unmarshal(gotBody, &m); err != nil {
		t.Fatalf("unmarshal request body: %v", err)
	}
	if len(m) != 3 || m["approval_id"] != "app-42" || m["seq"] != float64(3) || m["text"] != canonicalText {
		t.Errorf("request body = %#v, want approval_id, seq, text", m)
	}
}

func TestRecordTierSeqStale(t *testing.T) {
	dev := v3TestDevice(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusConflict)
		_, _ = w.Write([]byte(`{"error":"stale"}`))
	}))
	defer srv.Close()

	dev.API = srv.URL
	c := v3Client(t, srv.URL, &dev)
	err := c.RecordTierSeq(context.Background(), "item-1", "app-42", "text", 2)
	if !errors.Is(err, ErrStaleTier) {
		t.Fatalf("err = %v, want ErrStaleTier", err)
	}
}

func TestRecordTierSeqInvalidID(t *testing.T) {
	dev := v3TestDevice(t)
	called := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	dev.API = srv.URL
	c := v3Client(t, srv.URL, &dev)
	if err := c.RecordTierSeq(context.Background(), "../bad", "app-1", "text", 1); err == nil {
		t.Error("expected error for invalid item id")
	}
	if err := c.RecordTierSeq(context.Background(), "item-1", "", "text", 1); err == nil {
		t.Error("expected error for empty approval id")
	}
	if called {
		t.Fatal("unexpected HTTP call for invalid id")
	}
}
