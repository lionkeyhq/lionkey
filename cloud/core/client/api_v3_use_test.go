package client

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"
)

func assertUseSignedHeaders(t *testing.T, h http.Header) {
	t.Helper()
	for _, k := range v3SignedHeaders {
		if h.Get(k) == "" {
			t.Errorf("missing signed header %s", k)
		}
	}
}

func TestRequestUse(t *testing.T) {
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
		_, _ = w.Write([]byte(`{"approval_id":"use-123","url":"https://app.test/use/use-123"}`))
	}))
	defer srv.Close()

	dev.API = srv.URL
	c := v3Client(t, srv.URL, &dev)
	resp, err := c.RequestUse(context.Background(), "lionkey-use-v1\nvault=v1\n")
	if err != nil {
		t.Fatalf("RequestUse: %v", err)
	}
	if gotMethod != http.MethodPost {
		t.Errorf("method = %q, want %q", gotMethod, http.MethodPost)
	}
	if gotPath != "/v3/requests" {
		t.Errorf("path = %q, want %q", gotPath, "/v3/requests")
	}
	if gotQuery != "" {
		t.Errorf("query = %q, want empty", gotQuery)
	}
	assertUseSignedHeaders(t, gotHeaders)

	var m map[string]any
	if err := json.Unmarshal(gotBody, &m); err != nil {
		t.Fatalf("unmarshal request body: %v", err)
	}
	if len(m) != 2 || m["kind"] != "use" || m["text"] != "lionkey-use-v1\nvault=v1\n" {
		t.Errorf("request body = %#v, want only kind=\"use\" and text", m)
	}
	want := ApprovalRequestResponseV3{ApprovalID: "use-123", URL: "https://app.test/use/use-123"}
	if !reflect.DeepEqual(resp, want) {
		t.Errorf("resp = %+v, want %+v", resp, want)
	}
}

func TestRequestUseStrictJSON(t *testing.T) {
	dev := v3TestDevice(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"approval_id":"use-123","url":"https://app.test/use/use-123","extra":true}`))
	}))
	defer srv.Close()

	dev.API = srv.URL
	c := v3Client(t, srv.URL, &dev)
	if _, err := c.RequestUse(context.Background(), "text"); err == nil {
		t.Fatal("expected error for unknown JSON field")
	}
}

func TestUseStatus(t *testing.T) {
	dev := v3TestDevice(t)
	cases := []struct {
		name string
		body string
		want UseStatusV3
	}{
		{
			name: "pending",
			body: `{"state":"pending"}`,
			want: UseStatusV3{State: "pending"},
		},
		{
			name: "approved",
			body: `{"state":"approved","credential_id":"cred1","authenticator_data":"auth1","client_data_json":"client1","signature":"sig1"}`,
			want: UseStatusV3{
				State:             "approved",
				CredentialID:      "cred1",
				AuthenticatorData: "auth1",
				ClientDataJSON:    "client1",
				Signature:         "sig1",
			},
		},
		{
			name: "claimed",
			body: `{"state":"claimed"}`,
			want: UseStatusV3{State: "claimed"},
		},
		{
			name: "expired",
			body: `{"state":"expired"}`,
			want: UseStatusV3{State: "expired"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var gotMethod, gotPath string
			var gotBody []byte
			var gotHeaders http.Header
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				gotMethod = r.Method
				gotPath = r.URL.Path
				gotHeaders = r.Header.Clone()
				gotBody, _ = io.ReadAll(r.Body)
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(tc.body))
			}))
			defer srv.Close()

			dev.API = srv.URL
			c := v3Client(t, srv.URL, &dev)
			got, err := c.UseStatus(context.Background(), "use_123-abc")
			if err != nil {
				t.Fatalf("UseStatus: %v", err)
			}
			if gotMethod != http.MethodGet || gotPath != "/v3/use/use_123-abc" {
				t.Errorf("got %s %s, want GET /v3/use/use_123-abc", gotMethod, gotPath)
			}
			if len(gotBody) != 0 {
				t.Errorf("body = %q, want empty", string(gotBody))
			}
			assertUseSignedHeaders(t, gotHeaders)
			if !reflect.DeepEqual(got, tc.want) {
				t.Errorf("got = %+v, want %+v", got, tc.want)
			}
		})
	}
}

func TestUseStatusErrors(t *testing.T) {
	dev := v3TestDevice(t)

	t.Run("unknown state", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte(`{"state":"unknown"}`))
		}))
		defer srv.Close()

		dev.API = srv.URL
		c := v3Client(t, srv.URL, &dev)
		if _, err := c.UseStatus(context.Background(), "use-1"); err == nil {
			t.Fatal("expected error for unknown state")
		}
	})

	t.Run("strict json", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte(`{"state":"pending","bogus":1}`))
		}))
		defer srv.Close()

		dev.API = srv.URL
		c := v3Client(t, srv.URL, &dev)
		if _, err := c.UseStatus(context.Background(), "use-1"); err == nil {
			t.Fatal("expected error for unknown JSON field")
		}
	})

	t.Run("bad id rejected before request", func(t *testing.T) {
		hits := 0
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits++
			_, _ = w.Write([]byte(`{"state":"pending"}`))
		}))
		defer srv.Close()

		dev.API = srv.URL
		c := v3Client(t, srv.URL, &dev)
		for _, bad := range []string{"", "../other", "a/b", "a?x=1", "a b"} {
			if _, err := c.UseStatus(context.Background(), bad); err == nil {
				t.Errorf("UseStatus(%q) succeeded, want error", bad)
			}
		}
		if hits != 0 {
			t.Errorf("server received %d requests for invalid ids, want 0", hits)
		}
	})
}

func TestClaimUse(t *testing.T) {
	dev := v3TestDevice(t)

	t.Run("ok", func(t *testing.T) {
		var gotMethod, gotPath string
		var gotHeaders http.Header
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			gotMethod = r.Method
			gotPath = r.URL.Path
			gotHeaders = r.Header.Clone()
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{}`))
		}))
		defer srv.Close()

		dev.API = srv.URL
		c := v3Client(t, srv.URL, &dev)
		if err := c.ClaimUse(context.Background(), "use-123"); err != nil {
			t.Fatalf("ClaimUse: %v", err)
		}
		if gotMethod != http.MethodPost || gotPath != "/v3/use/use-123/claim" {
			t.Errorf("got %s %s, want POST /v3/use/use-123/claim", gotMethod, gotPath)
		}
		assertUseSignedHeaders(t, gotHeaders)
	})

	t.Run("conflict 409", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusConflict)
			_, _ = w.Write([]byte(`{"error":"conflict"}`))
		}))
		defer srv.Close()

		dev.API = srv.URL
		c := v3Client(t, srv.URL, &dev)
		err := c.ClaimUse(context.Background(), "use-123")
		if !errors.Is(err, ErrAlreadyClaimed) {
			t.Fatalf("err = %v, want ErrAlreadyClaimed", err)
		}
	})

	t.Run("server error not ErrAlreadyClaimed", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte(`{"error":"internal"}`))
		}))
		defer srv.Close()

		dev.API = srv.URL
		c := v3Client(t, srv.URL, &dev)
		err := c.ClaimUse(context.Background(), "use-123")
		if err == nil {
			t.Fatal("expected error for 500 response")
		}
		if errors.Is(err, ErrAlreadyClaimed) {
			t.Fatalf("err = %v, should not be ErrAlreadyClaimed", err)
		}
	})

	t.Run("bad id rejected before request", func(t *testing.T) {
		hits := 0
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits++
			w.WriteHeader(http.StatusOK)
		}))
		defer srv.Close()

		dev.API = srv.URL
		c := v3Client(t, srv.URL, &dev)
		for _, bad := range []string{"", "../other", "a/b", "a?x=1", "a b"} {
			if err := c.ClaimUse(context.Background(), bad); err == nil {
				t.Errorf("ClaimUse(%q) succeeded, want error", bad)
			}
		}
		if hits != 0 {
			t.Errorf("server received %d requests for invalid ids, want 0", hits)
		}
	})
}
