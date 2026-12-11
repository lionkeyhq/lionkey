package client

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	core "lionkey.com.tw/core"
)

func TestRequestMessageMatchesWorkerFormat(t *testing.T) {
	nonce := "AAECAwQFBgcICQoLDA0ODw"
	message := RequestMessage("POST", "/v3/items?a=1", "1700000000", nonce, []byte(`{"hello":"world"}`))
	const want = "lk2/req|POST|/v3/items?a=1|1700000000|AAECAwQFBgcICQoLDA0ODw|"
	if !strings.HasPrefix(message, want) || len(message) != len(want)+64 {
		t.Fatalf("unexpected request message: %q", message)
	}
	seed, err := core.DecodeBase64("ICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8")
	if err != nil {
		t.Fatal(err)
	}
	private := ed25519.NewKeyFromSeed(seed)
	signature, err := SignRequest(private, "POST", "/v3/items?a=1", "1700000000", nonce, []byte(`{"hello":"world"}`))
	if err != nil {
		t.Fatal(err)
	}
	public, err := core.DecodeBase64("Kay64UG8yvCyLhqU000LxzYeUm0L_hLIl5S8kyKWbdc")
	if err != nil {
		t.Fatal(err)
	}
	if !ed25519.Verify(ed25519.PublicKey(public), []byte(message), signature) {
		t.Fatal("fixed vector signature did not verify")
	}
}

func TestSignedRequestUsesWorkerAlgorithm(t *testing.T) {
	keys, err := core.GenerateDeviceKeys(bytes.NewReader(bytes.Repeat([]byte{9}, 64)))
	if err != nil {
		t.Fatal(err)
	}
	device, err := NewDevice("device", "machine", "host", "", keys)
	if err != nil {
		// The API is supplied by the test server below; construct the record
		// after its URL is known instead.
		device = Device{
			DeviceID:          "device",
			Kind:              "machine",
			Name:              "host",
			EncryptionPrivate: core.EncodeBase64(keys.EncryptionPrivate),
			EncryptionPublic:  core.EncodeBase64(keys.EncryptionPublic),
			SigningSeed:       core.EncodeBase64(keys.SigningPrivate[:32]),
			SigningPublic:     core.EncodeBase64(keys.SigningPublic),
		}
	}
	var verified bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, readErr := io.ReadAll(r.Body)
		if readErr != nil {
			t.Error(readErr)
			return
		}
		nonce := r.Header.Get("X-LK-Nonce")
		nonceBytes, decodeErr := core.DecodeBase64(nonce)
		if decodeErr != nil || len(nonceBytes) != 16 {
			t.Errorf("bad nonce: %v", decodeErr)
			return
		}
		signature, decodeErr := core.DecodeBase64(r.Header.Get("X-LK-Signature"))
		if decodeErr != nil {
			t.Errorf("bad signature encoding: %v", decodeErr)
			return
		}
		public, decodeErr := core.DecodeBase64(device.SigningPublic)
		if decodeErr != nil {
			t.Error(decodeErr)
			return
		}
		path := r.URL.EscapedPath()
		if r.URL.RawQuery != "" {
			path += "?" + r.URL.RawQuery
		}
		verified = ed25519.Verify(ed25519.PublicKey(public), []byte(RequestMessage(r.Method, path, r.Header.Get("X-LK-Timestamp"), nonce, body)), signature)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{}`)
	}))
	defer server.Close()
	device.API = server.URL
	client, err := NewClientWithOptions(server.URL, &device, ClientOptions{
		Now:    func() time.Time { return time.Unix(1700000000, 0) },
		Random: bytes.NewReader(bytes.Repeat([]byte{4}, 16)),
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.Do(context.Background(), http.MethodPost, "/v3/items?a=1", []byte(`{"hello":"world"}`)); err != nil {
		t.Fatal(err)
	}
	if !verified {
		t.Fatal("server did not accept the request signature")
	}
}

func TestClientHTTPSPolicyAndHTTPErrorMapping(t *testing.T) {
	if _, err := NewClient("http://example.com", nil); !errors.Is(err, ErrInsecureAPI) {
		t.Fatalf("expected insecure API error, got %v", err)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = io.WriteString(w, `{"error":"unauthorized"}`)
	}))
	defer server.Close()
	client, err := NewClient(server.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	err = func() error {
		_, err := client.Do(context.Background(), http.MethodPost, "/v3/test", []byte("request-secret"))
		return err
	}()
	var httpErr *HTTPError
	if !errors.As(err, &httpErr) || httpErr.StatusCode != http.StatusUnauthorized || httpErr.ServerError != "unauthorized" {
		t.Fatalf("unexpected HTTP error: %v", err)
	}
	if strings.Contains(err.Error(), "request-secret") {
		t.Fatal("HTTP error echoed request body")
	}
}

func TestClientRejectsOversizedResponse(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(w, strings.NewReader(strings.Repeat("x", MaxResponseBody+1)))
	}))
	defer server.Close()
	client, err := NewClient(server.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	_, err = client.Do(context.Background(), http.MethodGet, "/v3/test", nil)
	if !errors.Is(err, ErrResponseBodyTooLarge) {
		t.Fatalf("expected response limit error, got %v", err)
	}
}

func TestDecodeStrictRejectsUnknownFields(t *testing.T) {
	var value struct {
		OK bool `json:"ok"`
	}
	if err := decodeStrict([]byte(`{"ok":true}`), &value); err != nil || !value.OK {
		t.Fatalf("valid JSON rejected: %v", err)
	}
	if err := decodeStrict([]byte(`{"ok":true,"extra":1}`), &value); err == nil {
		t.Fatal("unknown JSON field was accepted")
	}
	if err := decodeStrict([]byte(`{"ok":true} {}`), &value); err == nil {
		t.Fatal("trailing JSON value was accepted")
	}
}
