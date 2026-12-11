package client

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"
)

// e8Record captures one recorded request.
type e8Record struct {
	method string
	path   string
	body   string
	signed bool
}

// e8Server returns a test server recording into rec and replying with resp.
func e8Server(t *testing.T, rec *e8Record, resp string, status int) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		p := r.URL.RawPath
		if p == "" {
			p = r.URL.Path
		}
		signed := true
		for _, h := range v3SignedHeaders {
			if r.Header.Get(h) == "" {
				signed = false
			}
		}
		*rec = e8Record{r.Method, p, string(b), signed}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		io.WriteString(w, resp)
	}))
	t.Cleanup(srv.Close)
	return srv
}

// e8Client returns a client bound to a recording test server.
func e8Client(t *testing.T, resp string, status int) (*Client, *e8Record) {
	t.Helper()
	rec := &e8Record{}
	srv := e8Server(t, rec, resp, status)
	dev := v3TestDevice(t)
	dev.API = srv.URL
	return v3Client(t, srv.URL, &dev), rec
}

// TestE8APIRequests checks exact method, escaped path, body, signedness and decoded results.
func TestE8APIRequests(t *testing.T) {
	rev := int64(1700000000000)
	cases := []struct {
		name   string
		method string
		path   string
		body   string
		resp   string
		signed bool
		run    func(*testing.T, *Client)
	}{
		{"mark lan", http.MethodPost, "/v3/ceremonies/c%2F1/lan", "{}", `{"ok":true}`, true,
			func(t *testing.T, c *Client) {
				if err := c.MarkLAN(context.Background(), "c/1"); err != nil {
					t.Fatalf("MarkLAN: %v", err)
				}
			}},
		{"retry ceremony", http.MethodPost, "/v3/ceremonies/c%2F1/retry", "{}", `{"ok":true}`, true,
			func(t *testing.T, c *Client) {
				if err := c.RetryCeremony(context.Background(), "c/1"); err != nil {
					t.Fatalf("RetryCeremony: %v", err)
				}
			}},
		{"create card", http.MethodPost, "/v3/cards", `{"reset_pub":"r"}`, `{"card_id":"c1","created":123}`, true,
			func(t *testing.T, c *Client) {
				got, err := c.CreateCard(context.Background(), "r")
				if err != nil {
					t.Fatalf("CreateCard: %v", err)
				}
				if want := (CardCreatedV3{CardID: "c1", Created: 123}); got != want {
					t.Fatalf("CreateCard = %+v, want %+v", got, want)
				}
			}},
		{"evaluate card signed", http.MethodPost, "/v3/cards/c%2F1/evaluate", `{"blinded":"b"}`, `{"evaluated":"e"}`, true,
			func(t *testing.T, c *Client) {
				got, err := c.EvaluateCard(context.Background(), "c/1", "b", true)
				if err != nil {
					t.Fatalf("EvaluateCard: %v", err)
				}
				if want := (CardEvalV3{Evaluated: "e"}); got != want {
					t.Fatalf("EvaluateCard = %+v, want %+v", got, want)
				}
			}},
		{"evaluate card unsigned", http.MethodPost, "/v3/cards/c%2F1/evaluate", `{"blinded":"b"}`, `{"evaluated":"e","nonce":"n","attempts_left":3}`, false,
			func(t *testing.T, c *Client) {
				got, err := c.EvaluateCard(context.Background(), "c/1", "b", false)
				if err != nil {
					t.Fatalf("EvaluateCard: %v", err)
				}
				if want := (CardEvalV3{Evaluated: "e", Nonce: "n", AttemptsLeft: 3}); got != want {
					t.Fatalf("EvaluateCard = %+v, want %+v", got, want)
				}
			}},
		{"evaluate card unlock token", http.MethodPost, "/v3/cards/c%2F1/evaluate", `{"blinded":"b","unlock_token":"secret"}`, `{"evaluated":"e","nonce":"n","attempts_left":3}`, true,
			func(t *testing.T, c *Client) {
				if _, err := c.EvaluateCard(context.Background(), "c/1", "b", false, "secret"); err != nil {
					t.Fatal(err)
				}
			}},
		{"card success", http.MethodPost, "/v3/cards/c%2F1/success", `{"nonce":"n","sig":"s"}`, `{"ok":true}`, false,
			func(t *testing.T, c *Client) {
				if err := c.CardSuccess(context.Background(), "c/1", "n", "s"); err != nil {
					t.Fatalf("CardSuccess: %v", err)
				}
			}},
		{"card unlock tokens", http.MethodGet, "/v3/cards/unlock-tokens", "", `{"card_unlock_tokens":[{"approval_id":"a","unlock_token":"secret"}]}`, true,
			func(t *testing.T, c *Client) {
				got, err := c.CardUnlockTokens(context.Background())
				if err != nil || len(got) != 1 || got[0].ApprovalID != "a" || got[0].UnlockToken != "secret" {
					t.Fatalf("CardUnlockTokens = %+v, %v", got, err)
				}
			}},
		{"card unlock request", http.MethodPost, "/v3/cards/c%2F1/unlock-request", "{}", `{"approval_id":"a","url":"u"}`, true,
			func(t *testing.T, c *Client) {
				got, err := c.CardUnlockRequest(context.Background(), "c/1")
				if err != nil {
					t.Fatalf("CardUnlockRequest: %v", err)
				}
				if want := (ApprovalLinkV3{ApprovalID: "a", URL: "u"}); got != want {
					t.Fatalf("CardUnlockRequest = %+v, want %+v", got, want)
				}
			}},
		{"revoke card ok", http.MethodPost, "/v3/cards/c%2F1/revoke", "{}", `{"ok":true}`, true,
			func(t *testing.T, c *Client) {
				got, err := c.RevokeCard(context.Background(), "c/1")
				if err != nil {
					t.Fatalf("RevokeCard: %v", err)
				}
				if want := (CardRevokeV3{OK: true}); got != want {
					t.Fatalf("RevokeCard = %+v, want %+v", got, want)
				}
			}},
		{"revoke card approval", http.MethodPost, "/v3/cards/c%2F1/revoke", "{}", `{"approval_id":"a","url":"u"}`, true,
			func(t *testing.T, c *Client) {
				got, err := c.RevokeCard(context.Background(), "c/1")
				if err != nil {
					t.Fatalf("RevokeCard: %v", err)
				}
				if want := (CardRevokeV3{ApprovalID: "a", URL: "u"}); got != want {
					t.Fatalf("RevokeCard = %+v, want %+v", got, want)
				}
			}},
		{"list cards", http.MethodGet, "/v3/cards", "", `{"cards":[{"card_id":"a","created":1,"revoked_at":null},{"card_id":"b","created":2,"attempts":3,"locked_until":9,"revoked_at":1700000000000}]}`, true,
			func(t *testing.T, c *Client) {
				got, err := c.ListCards(context.Background())
				if err != nil {
					t.Fatalf("ListCards: %v", err)
				}
				want := []CardInfoV3{{CardID: "a", Created: 1}, {CardID: "b", Created: 2, Attempts: 3, LockedUntil: 9, RevokedAt: &rev}}
				if !reflect.DeepEqual(got, want) {
					t.Fatalf("ListCards = %+v, want %+v", got, want)
				}
			}},
		{"delete item", http.MethodPost, "/v3/items/c%2F1/delete", `{"version":"v","sig":"s"}`, `{"ok":true}`, true,
			func(t *testing.T, c *Client) {
				if err := c.DeleteItem(context.Background(), "c/1", "v", "s"); err != nil {
					t.Fatalf("DeleteItem: %v", err)
				}
			}},
		{"remove own grants", http.MethodPost, "/v3/grants/remove", `{"item_id":"i"}`, `{"ok":true}`, true,
			func(t *testing.T, c *Client) {
				if err := c.RemoveOwnGrants(context.Background(), "i"); err != nil {
					t.Fatalf("RemoveOwnGrants: %v", err)
				}
			}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c, rec := e8Client(t, tc.resp, http.StatusOK)
			tc.run(t, c)
			if rec.method != tc.method {
				t.Errorf("method = %q, want %q", rec.method, tc.method)
			}
			if rec.path != tc.path {
				t.Errorf("path = %q, want %q", rec.path, tc.path)
			}
			if rec.body != tc.body {
				t.Errorf("body = %q, want %q", rec.body, tc.body)
			}
			if rec.signed != tc.signed {
				t.Errorf("signed = %v, want %v", rec.signed, tc.signed)
			}
		})
	}
	// An empty card list yields a non-nil empty slice.
	c, _ := e8Client(t, `{"cards":[]}`, http.StatusOK)
	cards, err := c.ListCards(context.Background())
	if err != nil {
		t.Fatalf("ListCards empty: %v", err)
	}
	if cards == nil || len(cards) != 0 {
		t.Fatalf("ListCards empty = %#v, want non-nil empty slice", cards)
	}
}

// TestE8StrictDecode verifies unknown response fields are rejected.
func TestE8StrictDecode(t *testing.T) {
	cases := []struct {
		name string
		resp string
		run  func(*testing.T, *Client) error
	}{
		{"card created", `{"card_id":"c","created":1,"extra":1}`,
			func(t *testing.T, c *Client) error {
				_, err := c.CreateCard(context.Background(), "r")
				return err
			}},
		{"card eval", `{"evaluated":"e","extra":1}`,
			func(t *testing.T, c *Client) error {
				_, err := c.EvaluateCard(context.Background(), "id", "b", true)
				return err
			}},
		{"cards list", `{"cards":[{"card_id":"a","extra":1}]}`,
			func(t *testing.T, c *Client) error {
				_, err := c.ListCards(context.Background())
				return err
			}},
		{"approval link", `{"approval_id":"a","url":"u","extra":1}`,
			func(t *testing.T, c *Client) error {
				_, err := c.CardUnlockRequest(context.Background(), "id")
				return err
			}},
		{"ok", `{"ok":true,"extra":1}`,
			func(t *testing.T, c *Client) error {
				return c.MarkLAN(context.Background(), "id")
			}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c, _ := e8Client(t, tc.resp, http.StatusOK)
			if err := tc.run(t, c); err == nil {
				t.Fatal("expected strict-decode error, got nil")
			}
		})
	}
}

// TestE8CardLocked checks 423/410 mapping and 500 pass-through.
func TestE8CardLocked(t *testing.T) {
	lockedBody := `{"error":"locked","locked_until":1700000123456}`
	c, _ := e8Client(t, lockedBody, http.StatusLocked)
	_, err := c.EvaluateCard(context.Background(), "id", "b", false)
	var locked *CardLockedError
	if !errors.As(err, &locked) {
		t.Fatalf("EvaluateCard 423: got %v, want *CardLockedError", err)
	}
	if locked.Until != 1700000123456 {
		t.Fatalf("EvaluateCard 423 Until = %d, want 1700000123456", locked.Until)
	}
	c, _ = e8Client(t, lockedBody, http.StatusLocked)
	if err := c.CardSuccess(context.Background(), "id", "n", "s"); !errors.As(err, &locked) || locked.Until != 1700000123456 {
		t.Fatalf("CardSuccess 423: got %v, want *CardLockedError with Until 1700000123456", err)
	}
	c, _ = e8Client(t, `{"error":"revoked"}`, http.StatusGone)
	if _, err := c.EvaluateCard(context.Background(), "id", "b", true); !errors.Is(err, ErrCardRevoked) {
		t.Fatalf("EvaluateCard 410: got %v, want ErrCardRevoked", err)
	}
	c, _ = e8Client(t, `{"error":"revoked"}`, http.StatusGone)
	if _, err := c.RevokeCard(context.Background(), "id"); !errors.Is(err, ErrCardRevoked) {
		t.Fatalf("RevokeCard 410: got %v, want ErrCardRevoked", err)
	}
	c, _ = e8Client(t, `{"error":"boom"}`, http.StatusInternalServerError)
	_, err = c.EvaluateCard(context.Background(), "id", "b", true)
	var httpErr *HTTPError
	if !errors.As(err, &httpErr) {
		t.Fatalf("EvaluateCard 500: got %v, want *HTTPError", err)
	}
	if httpErr.StatusCode != 500 {
		t.Fatalf("EvaluateCard 500 StatusCode = %d, want 500", httpErr.StatusCode)
	}
	if httpErr.LockedUntil != 0 {
		t.Fatalf("EvaluateCard 500 LockedUntil = %d, want 0", httpErr.LockedUntil)
	}
}

// TestE8NewHTTPErrorLockedUntil checks locked_until decoding in newHTTPError.
func TestE8NewHTTPErrorLockedUntil(t *testing.T) {
	e := newHTTPError(423, []byte(`{"error":"locked","locked_until":1700000123456}`))
	if e.LockedUntil != 1700000123456 {
		t.Fatalf("LockedUntil = %d, want 1700000123456", e.LockedUntil)
	}
	if e.ServerError != "locked" {
		t.Fatalf("ServerError = %q, want %q", e.ServerError, "locked")
	}
	e = newHTTPError(423, []byte("Locked"))
	if e.ServerError != http.StatusText(423) {
		t.Fatalf("ServerError = %q, want %q", e.ServerError, http.StatusText(423))
	}
	if e.LockedUntil != 0 {
		t.Fatalf("LockedUntil = %d, want 0", e.LockedUntil)
	}
}

// TestE8MissingInputSendsNothing checks empty required arguments short-circuit.
func TestE8MissingInputSendsNothing(t *testing.T) {
	ctx := context.Background()
	calls := map[string]func(*Client) error{
		"MarkLAN id":             func(c *Client) error { return c.MarkLAN(ctx, "") },
		"RetryCeremony id":       func(c *Client) error { return c.RetryCeremony(ctx, "") },
		"CreateCard resetPub":    func(c *Client) error { _, err := c.CreateCard(ctx, ""); return err },
		"EvaluateCard id":        func(c *Client) error { _, err := c.EvaluateCard(ctx, "", "b", true); return err },
		"EvaluateCard blinded":   func(c *Client) error { _, err := c.EvaluateCard(ctx, "id", "", true); return err },
		"CardSuccess id":         func(c *Client) error { return c.CardSuccess(ctx, "", "n", "s") },
		"CardSuccess nonce":      func(c *Client) error { return c.CardSuccess(ctx, "id", "", "s") },
		"CardSuccess sig":        func(c *Client) error { return c.CardSuccess(ctx, "id", "n", "") },
		"CardUnlockRequest id":   func(c *Client) error { _, err := c.CardUnlockRequest(ctx, ""); return err },
		"RevokeCard id":          func(c *Client) error { _, err := c.RevokeCard(ctx, ""); return err },
		"DeleteItem id":          func(c *Client) error { return c.DeleteItem(ctx, "", "v", "s") },
		"DeleteItem version":     func(c *Client) error { return c.DeleteItem(ctx, "id", "", "s") },
		"DeleteItem sig":         func(c *Client) error { return c.DeleteItem(ctx, "id", "v", "") },
		"RemoveOwnGrants itemID": func(c *Client) error { return c.RemoveOwnGrants(ctx, "") },
	}
	for name, call := range calls {
		t.Run(name, func(t *testing.T) {
			count := 0
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				count++
			}))
			defer srv.Close()
			dev := v3TestDevice(t)
			dev.API = srv.URL
			c := v3Client(t, srv.URL, &dev)
			if err := call(c); err == nil {
				t.Fatal("expected missing-input error, got nil")
			}
			if count != 0 {
				t.Fatalf("server got %d requests, want 0", count)
			}
		})
	}
}

// TestE8CeremonyStateTransport checks the new transport fields on ceremony state.
func TestE8CeremonyStateTransport(t *testing.T) {
	c, rec := e8Client(t, `{"state":"sas","commit_count":1,"transport":"lan","sas_attempts":2}`, http.StatusOK)
	got, err := c.CeremonyState(context.Background(), "x")
	if err != nil {
		t.Fatalf("CeremonyState: %v", err)
	}
	if want := (CeremonyStateV3{State: "sas", CommitCount: 1, Transport: "lan", SasAttempts: 2}); got != want {
		t.Fatalf("CeremonyState = %+v, want %+v", got, want)
	}
	if want := "/v3/ceremonies/x/state"; rec.path != want {
		t.Fatalf("path = %q, want %q", rec.path, want)
	}
}

// TestE8SyncDeleted checks deleted tombstones in machine sync.
func TestE8SyncDeleted(t *testing.T) {
	c, _ := e8Client(t, `{"log_head":null,"items":[],"deleted":[{"item_id":"i","version":"v","deleted_by":"m","sig":"s"}]}`, http.StatusOK)
	got, err := c.MachineSyncV3(context.Background())
	if err != nil {
		t.Fatalf("MachineSyncV3: %v", err)
	}
	if got.LogHead != nil {
		t.Fatalf("LogHead = %+v, want nil", got.LogHead)
	}
	if len(got.Items) != 0 {
		t.Fatalf("Items = %+v, want empty", got.Items)
	}
	want := []DeletedItemV3{{ItemID: "i", Version: "v", DeletedBy: "m", Sig: "s"}}
	if !reflect.DeepEqual(got.Deleted, want) {
		t.Fatalf("Deleted = %+v, want %+v", got.Deleted, want)
	}
}

// TestE8InvalidReplies checks incomplete replies are rejected.
func TestE8InvalidReplies(t *testing.T) {
	c, _ := e8Client(t, `{"evaluated":""}`, http.StatusOK)
	if _, err := c.EvaluateCard(context.Background(), "id", "b", true); err == nil {
		t.Fatal("signed eval with empty evaluated: expected error, got nil")
	}
	c, _ = e8Client(t, `{"evaluated":"e"}`, http.StatusOK)
	if _, err := c.EvaluateCard(context.Background(), "id", "b", false); err == nil {
		t.Fatal("unsigned eval without nonce: expected error, got nil")
	}
	c, _ = e8Client(t, `{}`, http.StatusOK)
	if _, err := c.RevokeCard(context.Background(), "id"); err == nil {
		t.Fatal("revoke reply {}: expected error, got nil")
	}
}

// TestE8FmtKept guards the fmt import used above.
var _ = fmt.Sprintf
