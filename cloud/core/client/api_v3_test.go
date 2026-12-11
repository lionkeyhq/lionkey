package client

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	core "lionkey.com.tw/core"
)

var v3SignedHeaders = []string{"X-LK-Device", "X-LK-Timestamp", "X-LK-Nonce", "X-LK-Signature"}

func v3TestDevice(t *testing.T) Device {
	t.Helper()
	keys, err := core.GenerateDeviceKeys(bytes.NewReader(bytes.Repeat([]byte{9}, 64)))
	if err != nil {
		t.Fatalf("generate device keys: %v", err)
	}
	return Device{
		DeviceID:          "device",
		Kind:              "machine",
		Name:              "host",
		EncryptionPrivate: core.EncodeBase64(keys.EncryptionPrivate),
		EncryptionPublic:  core.EncodeBase64(keys.EncryptionPublic),
		SigningSeed:       core.EncodeBase64(keys.SigningPrivate[:32]),
		SigningPublic:     core.EncodeBase64(keys.SigningPublic),
	}
}

func v3Client(t *testing.T, baseURL string, device *Device) *Client {
	t.Helper()
	c, err := NewClientWithOptions(baseURL, device, ClientOptions{Now: func() time.Time { return time.Unix(1700000000, 0) }})
	if err != nil {
		t.Fatalf("new client: %v", err)
	}
	return c
}

type v3Record struct {
	Method   string
	Path     string
	RawQuery string
	Body     []byte
	Headers  map[string]bool
}

func v3AssertRequest(t *testing.T, rec v3Record, method, path, query, body string, signed bool) {
	t.Helper()
	if rec.Method != method {
		t.Errorf("method = %q, want %q", rec.Method, method)
	}
	if rec.Path != path {
		t.Errorf("path = %q, want %q", rec.Path, path)
	}
	if rec.RawQuery != query {
		t.Errorf("query = %q, want %q", rec.RawQuery, query)
	}
	if string(rec.Body) != body {
		t.Errorf("body = %q, want %q", rec.Body, body)
	}
	if body != "" {
		var gotAny, wantAny any
		if err := json.Unmarshal(rec.Body, &gotAny); err != nil {
			t.Fatalf("recorded body is not JSON: %v", err)
		}
		if err := json.Unmarshal([]byte(body), &wantAny); err != nil {
			t.Fatalf("want body is not JSON: %v", err)
		}
		if !reflect.DeepEqual(gotAny, wantAny) {
			t.Errorf("decoded body = %v, want %v", gotAny, wantAny)
		}
	}
	for _, header := range v3SignedHeaders {
		if rec.Headers[header] != signed {
			t.Errorf("header %s present = %v, want %v", header, rec.Headers[header], signed)
		}
	}
}

func TestV3APIRequests(t *testing.T) {
	responses := map[string]string{
		"GET /v3/vault":                      `{"initialized":true,"armed":true,"rp_id":"example.com","recovery_kit":true,"vault_id":"vault-1"}`,
		"POST /v3/genesis":                   `{"device_id":"gen-device","ceremony_id":"gen-cer","url":"https://rp.example/genesis"}`,
		"POST /v3/recover/start":             `{"device_id":"rec-device"}`,
		"GET /v3/registrations/c%2F1":        `{"state":"attested","credential_id":"cred1","attestation_object":"att1","client_data_json":"cdj1"}`,
		"POST /v3/log":                       `{"ok":true,"seq":1,"hash":"aabbcc"}`,
		"GET /v3/log":                        `{"entries":["{\"a\":1}"],"head_seq":3}`,
		"GET /v3/log?after=42":               `{"entries":[],"head_seq":-1}`,
		"POST /v3/arm":                       `{"ceremony_id":"arm-cer","armed_until":1700000100,"pair_code":"ABCD-EFGH"}`,
		"POST /v3/enroll":                    `{"device_id":"enr-device","ceremony_id":"enr-cer"}`,
		"GET /v3/ceremonies/c%2F1/state":     `{"state":"waiting","commit_count":2,"device":{"id":"d1","name":"phone","enc_pub":"enc","sign_pub":"sign"},"commit":"c0","nonce_m":"nm","verifier_sign_pub":"vsp","vault_id":"v1","r_n":"rn","text":"txt","approval":{"credential_id":"cred","authenticator_data":"ad","client_data_json":"cdj","signature":"sig"}}`,
		"POST /v3/ceremonies/c%2F1/nonce":    `{"ok":true}`,
		"POST /v3/ceremonies/c%2F1/reveal":   `{"ok":true}`,
		"POST /v3/ceremonies/c%2F1/proposal": `{"url":"https://rp.example/proposal"}`,
		"POST /v3/ceremonies/c%2F1/abort":    `{"ok":true}`,
		"POST /v3/requests":                  `{"approval_id":"ap1","url":"https://rp.example/approval"}`,
		"GET /v3/machine/duties":             `{"approvals":[{"id":"a1","kind":"grant","text":"approve me","credential_id":"cred","authenticator_data":"ad","client_data_json":"cdj","signature":"sig"}],"ceremonies":[{"id":"c1","state":"waiting"}],"recovery_wraps_needed":[{"item_id":"item1","version":"v1"}],"pending_recoveries":[{"seq":4,"device_name":"laptop","effective_at":1700000600}],"card_unlock_tokens":[{"approval_id":"ap1","unlock_token":"secret"}]}`,
		"POST /v3/approvals/ap%2F1/executed": `{"ok":true}`,
		"PUT /v3/items":                      `{"ok":true}`,
		"POST /v3/items/recovery-wrap":       `{"ok":true}`,
		"POST /v3/grants":                    `{"ok":true}`,
		"GET /v3/machine/sync":               `{"log_head":{"seq":7,"hash":"deadbeef"},"items":[{"item_id":"item1","version":"v1","label":"lbl","ciphertext":"ct","recovery_wrap":"rw","item_sig":"is","item_signed_by":"owner","wrapped_dek":"wd","grant_sig":"gs","grant_signed_by":"owner","approval":{"id":"ap1","text":"txt","credential_id":"cred","authenticator_data":"ad","client_data_json":"cdj","signature":"sig"},"allowed_commands":"[\"get\"]"}]}`,
	}

	var mu sync.Mutex
	var records []v3Record
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		headers := make(map[string]bool)
		for _, header := range v3SignedHeaders {
			headers[header] = r.Header.Get(header) != ""
		}
		path := r.URL.Path
		if r.URL.RawPath != "" {
			path = r.URL.RawPath
		}
		key := r.Method + " " + path
		if r.URL.RawQuery != "" {
			key += "?" + r.URL.RawQuery
		}
		mu.Lock()
		records = append(records, v3Record{Method: r.Method, Path: path, RawQuery: r.URL.RawQuery, Body: body, Headers: headers})
		mu.Unlock()
		resp, ok := responses[key]
		if !ok {
			t.Errorf("unexpected request: %s", key)
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(resp))
	}))
	defer server.Close()

	device := v3TestDevice(t)
	device.API = server.URL
	client := v3Client(t, server.URL, &device)
	ctx := context.Background()

	oneRequest := func(t *testing.T, method, path, query, body string, signed bool, call func() error) {
		t.Helper()
		before := len(records)
		if err := call(); err != nil {
			t.Fatalf("call: %v", err)
		}
		mu.Lock()
		defer mu.Unlock()
		if len(records) != before+1 {
			t.Fatalf("requests recorded = %d, want %d", len(records)-before, 1)
		}
		v3AssertRequest(t, records[before], method, path, query, body, signed)
	}

	t.Run("GetVault", func(t *testing.T) {
		var got VaultStatusV3
		oneRequest(t, "GET", "/v3/vault", "", "", false, func() error {
			var err error
			got, err = client.GetVault(ctx)
			return err
		})
		want := VaultStatusV3{VaultID: "vault-1", Initialized: true, Armed: true, RPID: "example.com", RecoveryKit: true}
		if got != want {
			t.Errorf("GetVault = %+v, want %+v", got, want)
		}
	})

	t.Run("GenesisStart", func(t *testing.T) {
		req := GenesisStartRequestV3{GenesisCode: "activation", Name: "vault", Alg: "alg", EncPub: "enc", SignPub: "sign", Timestamp: 1700000000, Proof: "proof", RegistrationChallenge: "challenge"}
		var got GenesisStartResponseV3
		oneRequest(t, "POST", "/v3/genesis", "", `{"name":"vault","alg":"alg","enc_pub":"enc","sign_pub":"sign","timestamp":1700000000,"proof":"proof","registration_challenge":"challenge","genesis_code":"activation"}`, false, func() error {
			var err error
			got, err = client.GenesisStart(ctx, req)
			return err
		})
		want := GenesisStartResponseV3{DeviceID: "gen-device", CeremonyID: "gen-cer", URL: "https://rp.example/genesis"}
		if got != want {
			t.Errorf("GenesisStart = %+v, want %+v", got, want)
		}
	})

	t.Run("RecoverStart", func(t *testing.T) {
		req := RecoverStartRequestV3{Name: "vault", Alg: "alg", EncPub: "enc", SignPub: "sign", Timestamp: 1700000000, Proof: "proof"}
		var got RecoverStartResponseV3
		oneRequest(t, "POST", "/v3/recover/start", "", `{"name":"vault","alg":"alg","enc_pub":"enc","sign_pub":"sign","timestamp":1700000000,"proof":"proof"}`, false, func() error {
			var err error
			got, err = client.RecoverStart(ctx, req)
			return err
		})
		if got.DeviceID != "rec-device" {
			t.Errorf("RecoverStart device = %q, want %q", got.DeviceID, "rec-device")
		}
	})

	t.Run("Registration", func(t *testing.T) {
		var got RegistrationStateV3
		oneRequest(t, "GET", "/v3/registrations/c%2F1", "", "", true, func() error {
			var err error
			got, err = client.Registration(ctx, "c/1")
			return err
		})
		want := RegistrationStateV3{State: "attested", CredentialID: "cred1", AttestationObject: "att1", ClientDataJSON: "cdj1"}
		if got != want {
			t.Errorf("Registration = %+v, want %+v", got, want)
		}
	})

	t.Run("AppendLog", func(t *testing.T) {
		var got AppendLogResponseV3
		oneRequest(t, "POST", "/v3/log", "", `{"entry":"{\"seq\":1}"}`, true, func() error {
			var err error
			got, err = client.AppendLog(ctx, []byte(`{"seq":1}`))
			return err
		})
		want := AppendLogResponseV3{OK: true, Seq: 1, Hash: "aabbcc"}
		if got != want {
			t.Errorf("AppendLog = %+v, want %+v", got, want)
		}
	})

	t.Run("GetLog", func(t *testing.T) {
		var got LogPageV3
		oneRequest(t, "GET", "/v3/log", "", "", true, func() error {
			var err error
			got, err = client.GetLog(ctx, -5)
			return err
		})
		want := LogPageV3{Entries: []string{`{"a":1}`}, HeadSeq: 3}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("GetLog = %+v, want %+v", got, want)
		}
	})

	t.Run("Arm", func(t *testing.T) {
		var got ArmResponseV3
		oneRequest(t, "POST", "/v3/arm", "", `{}`, true, func() error {
			var err error
			got, err = client.Arm(ctx)
			return err
		})
		want := ArmResponseV3{CeremonyID: "arm-cer", ArmedUntil: 1700000100, PairCode: "ABCD-EFGH"}
		if got != want {
			t.Errorf("Arm = %+v, want %+v", got, want)
		}
	})

	t.Run("EnrollStart", func(t *testing.T) {
		req := EnrollStartRequestV3{PairCode: "ABCDEFGH", Name: "phone", Alg: "alg", EncPub: "enc", SignPub: "sign", Timestamp: 1700000000, Proof: "proof", Commit: "commit"}
		var got EnrollStartResponseV3
		oneRequest(t, "POST", "/v3/enroll", "", `{"pair_code":"ABCDEFGH","name":"phone","alg":"alg","enc_pub":"enc","sign_pub":"sign","timestamp":1700000000,"proof":"proof","commit":"commit"}`, false, func() error {
			var err error
			got, err = client.EnrollStart(ctx, req)
			return err
		})
		want := EnrollStartResponseV3{DeviceID: "enr-device", CeremonyID: "enr-cer"}
		if got != want {
			t.Errorf("EnrollStart = %+v, want %+v", got, want)
		}
	})

	t.Run("CeremonyState", func(t *testing.T) {
		var got CeremonyStateV3
		oneRequest(t, "GET", "/v3/ceremonies/c%2F1/state", "", "", true, func() error {
			var err error
			got, err = client.CeremonyState(ctx, "c/1")
			return err
		})
		want := CeremonyStateV3{
			State:           "waiting",
			CommitCount:     2,
			Device:          &CeremonyDeviceV3{ID: "d1", Name: "phone", EncPub: "enc", SignPub: "sign"},
			Commit:          "c0",
			NonceM:          "nm",
			VerifierSignPub: "vsp",
			VaultID:         "v1",
			RN:              "rn",
			Text:            "txt",
			Approval:        &AssertionV3{CredentialID: "cred", AuthenticatorData: "ad", ClientDataJSON: "cdj", Signature: "sig"},
		}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("CeremonyState = %+v, want %+v", got, want)
		}
	})

	t.Run("PostNonce", func(t *testing.T) {
		oneRequest(t, "POST", "/v3/ceremonies/c%2F1/nonce", "", `{"nonce_m":"nm-value"}`, true, func() error {
			return client.PostNonce(ctx, "c/1", "nm-value")
		})
	})

	t.Run("PostReveal", func(t *testing.T) {
		oneRequest(t, "POST", "/v3/ceremonies/c%2F1/reveal", "", `{"r_n":"rn-value"}`, true, func() error {
			return client.PostReveal(ctx, "c/1", "rn-value")
		})
	})

	t.Run("PostProposal", func(t *testing.T) {
		var got ProposalResponseV3
		oneRequest(t, "POST", "/v3/ceremonies/c%2F1/proposal", "", `{"text":"proposal text"}`, true, func() error {
			var err error
			got, err = client.PostProposal(ctx, "c/1", "proposal text")
			return err
		})
		if got.URL != "https://rp.example/proposal" {
			t.Errorf("PostProposal URL = %q", got.URL)
		}
	})

	t.Run("AbortCeremony", func(t *testing.T) {
		oneRequest(t, "POST", "/v3/ceremonies/c%2F1/abort", "", `{"reason":"user asked"}`, true, func() error {
			return client.AbortCeremony(ctx, "c/1", "user asked")
		})
	})

	t.Run("RequestApprovalGrant", func(t *testing.T) {
		var got ApprovalRequestResponseV3
		oneRequest(t, "POST", "/v3/requests", "", `{"kind":"grant","label":"item title"}`, true, func() error {
			var err error
			got, err = client.RequestApproval(ctx, ApprovalRequestV3{Kind: "grant", Label: "item title"})
			return err
		})
		want := ApprovalRequestResponseV3{ApprovalID: "ap1", URL: "https://rp.example/approval"}
		if got != want {
			t.Errorf("RequestApproval = %+v, want %+v", got, want)
		}
	})

	t.Run("RequestApprovalRevokeMachine", func(t *testing.T) {
		oneRequest(t, "POST", "/v3/requests", "", `{"kind":"revoke-machine","target_id":"machine-2"}`, true, func() error {
			_, err := client.RequestApproval(ctx, ApprovalRequestV3{Kind: "revoke-machine", TargetID: "machine-2"})
			return err
		})
	})

	t.Run("Duties", func(t *testing.T) {
		var got DutiesV3
		oneRequest(t, "GET", "/v3/machine/duties", "", "", true, func() error {
			var err error
			got, err = client.Duties(ctx)
			return err
		})
		want := DutiesV3{
			Approvals:           []DutyApprovalV3{{ID: "a1", Kind: "grant", Text: "approve me", CredentialID: "cred", AuthenticatorData: "ad", ClientDataJSON: "cdj", Signature: "sig"}},
			Ceremonies:          []DutyCeremonyV3{{ID: "c1", State: "waiting"}},
			RecoveryWrapsNeeded: []RecoveryWrapNeedV3{{ItemID: "item1", Version: "v1"}},
			PendingRecoveries:   []PendingRecoveryV3{{Seq: 4, DeviceName: "laptop", EffectiveAt: 1700000600}},
			CardUnlockTokens:    []CardUnlockTokenV3{{ApprovalID: "ap1", UnlockToken: "secret"}},
		}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("Duties = %+v, want %+v", got, want)
		}
	})

	t.Run("ReportApprovalDone", func(t *testing.T) {
		var got OKResponseV3
		oneRequest(t, "POST", "/v3/approvals/ap%2F1/executed", "", `{"result":"done"}`, true, func() error {
			var err error
			got, err = client.ReportApproval(ctx, "ap/1", "done", "")
			return err
		})
		if !got.OK {
			t.Errorf("ReportApproval OK = false, want true")
		}
	})

	t.Run("ReportApprovalRejectedWithReason", func(t *testing.T) {
		oneRequest(t, "POST", "/v3/approvals/ap%2F1/executed", "", `{"result":"rejected","reason":"user declined"}`, true, func() error {
			_, err := client.ReportApproval(ctx, "ap/1", "rejected", "user declined")
			return err
		})
	})

	t.Run("PutItemV3", func(t *testing.T) {
		req := PutItemRequestV3{ID: "item1", Version: "v1", Label: "lbl", Title: "title", Ciphertext: "ct", RecoveryWrap: "rw", RecoverySignPub: "pub", Sig: "sig"}
		oneRequest(t, "PUT", "/v3/items", "", `{"id":"item1","version":"v1","label":"lbl","title":"title","ciphertext":"ct","recovery_wrap":"rw","recovery_sign_pub":"pub","sig":"sig"}`, true, func() error {
			return client.PutItemV3(ctx, req)
		})
	})

	t.Run("PutRecoveryWrap", func(t *testing.T) {
		oneRequest(t, "POST", "/v3/items/recovery-wrap", "", `{"item_id":"item1","version":"v1","recovery_wrap":"wrap","recovery_sign_pub":"pub"}`, true, func() error {
			return client.PutRecoveryWrap(ctx, "item1", "v1", "wrap", "pub")
		})
	})

	t.Run("PutGrantV3", func(t *testing.T) {
		approval := "ap1"
		req := GrantRequestV3{ItemID: "item1", Version: "v1", DeviceID: "device2", WrappedDEK: "wd", Sig: "sig", ApprovalID: &approval}
		oneRequest(t, "POST", "/v3/grants", "", `{"item_id":"item1","version":"v1","device_id":"device2","wrapped_dek":"wd","sig":"sig","approval_id":"ap1"}`, true, func() error {
			return client.PutGrantV3(ctx, req)
		})
	})

	t.Run("MachineSyncV3", func(t *testing.T) {
		var got MachineSyncResponseV3
		oneRequest(t, "GET", "/v3/machine/sync", "", "", true, func() error {
			var err error
			got, err = client.MachineSyncV3(ctx)
			return err
		})
		want := MachineSyncResponseV3{
			LogHead: &LogHeadV3{Seq: 7, Hash: "deadbeef"},
			Items: []MachineItemV3{{
				ItemID: "item1", Version: "v1", Label: "lbl", Ciphertext: "ct", RecoveryWrap: "rw",
				ItemSig: "is", ItemSignedBy: "owner", WrappedDEK: "wd", GrantSig: "gs", GrantSignedBy: "owner",
				Approval:        &ApprovalRecordV3{ID: "ap1", Text: "txt", CredentialID: "cred", AuthenticatorData: "ad", ClientDataJSON: "cdj", Signature: "sig"},
				AllowedCommands: func() *string { s := `["get"]`; return &s }(),
			}},
		}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("MachineSyncV3 = %+v, want %+v", got, want)
		}
	})
}

func TestV3APIRejectsUnknownResponseFields(t *testing.T) {
	responses := map[string]string{
		"GET /v3/vault":              `{"initialized":true,"armed":false,"rp_id":"rp","recovery_kit":false,"extra":1}`,
		"GET /v3/ceremonies/x/state": `{"state":"waiting","commit_count":0,"extra":true}`,
		"GET /v3/machine/duties":     `{"approvals":[],"ceremonies":[],"recovery_wraps_needed":[],"pending_recoveries":[],"extra":2}`,
		"GET /v3/machine/sync":       `{"log_head":null,"items":[],"extra":3}`,
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		resp, ok := responses[r.Method+" "+r.URL.Path]
		if !ok {
			t.Errorf("unexpected request: %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Write([]byte(resp))
	}))
	defer server.Close()

	device := v3TestDevice(t)
	device.API = server.URL
	client := v3Client(t, server.URL, &device)
	ctx := context.Background()

	calls := []struct {
		name string
		call func() error
	}{
		{"GetVault", func() error { _, err := client.GetVault(ctx); return err }},
		{"CeremonyState", func() error { _, err := client.CeremonyState(ctx, "x"); return err }},
		{"Duties", func() error { _, err := client.Duties(ctx); return err }},
		{"MachineSyncV3", func() error { _, err := client.MachineSyncV3(ctx); return err }},
	}
	for _, call := range calls {
		if err := call.call(); err == nil {
			t.Errorf("%s: no error for unknown response field", call.name)
		}
	}
}

func TestV3APIGrantNullApproval(t *testing.T) {
	var mu sync.Mutex
	bodies := make([]string, 0, 2)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		bodies = append(bodies, string(body))
		mu.Unlock()
		w.Write([]byte(`{"ok":true}`))
	}))
	defer server.Close()

	device := v3TestDevice(t)
	device.API = server.URL
	client := v3Client(t, server.URL, &device)
	ctx := context.Background()

	if err := client.PutGrantV3(ctx, GrantRequestV3{ItemID: "item1", Version: "v1", DeviceID: "self", WrappedDEK: "wd", Sig: "sig", ApprovalID: nil}); err != nil {
		t.Fatalf("PutGrantV3 self-wrap: %v", err)
	}
	approval := "ap1"
	if err := client.PutGrantV3(ctx, GrantRequestV3{ItemID: "item1", Version: "v1", DeviceID: "device2", WrappedDEK: "wd", Sig: "sig", ApprovalID: &approval}); err != nil {
		t.Fatalf("PutGrantV3 with approval: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(bodies) != 2 {
		t.Fatalf("bodies recorded = %d, want 2", len(bodies))
	}
	if !strings.Contains(bodies[0], `"approval_id":null`) {
		t.Errorf("self-wrap body = %q, want \"approval_id\":null", bodies[0])
	}
	if !strings.Contains(bodies[1], `"approval_id":"ap1"`) {
		t.Errorf("approval body = %q, want \"approval_id\":\"ap1\"", bodies[1])
	}
}

func TestV3APIRecoveryWrapAlreadySet(t *testing.T) {
	cases := []struct {
		name       string
		status     int
		serverBody string
		check      func(t *testing.T, err error)
	}{
		{
			name:       "already_set",
			status:     http.StatusConflict,
			serverBody: `{"error":"already_set"}`,
			check: func(t *testing.T, err error) {
				if !errors.Is(err, ErrRecoveryWrapAlreadySet) {
					t.Errorf("err = %v, want ErrRecoveryWrapAlreadySet", err)
				}
			},
		},
		{
			name:       "other_conflict",
			status:     http.StatusConflict,
			serverBody: `{"error":"conflict"}`,
			check: func(t *testing.T, err error) {
				if errors.Is(err, ErrRecoveryWrapAlreadySet) {
					t.Fatalf("err = ErrRecoveryWrapAlreadySet, want *HTTPError")
				}
				var httpErr *HTTPError
				if !errors.As(err, &httpErr) {
					t.Fatalf("err = %v, want *HTTPError", err)
				}
				if httpErr.StatusCode != http.StatusConflict {
					t.Errorf("StatusCode = %d, want 409", httpErr.StatusCode)
				}
				if httpErr.ServerError != "conflict" {
					t.Errorf("ServerError = %q, want %q", httpErr.ServerError, "conflict")
				}
			},
		},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(testCase.status)
				w.Write([]byte(testCase.serverBody))
			}))
			defer server.Close()
			device := v3TestDevice(t)
			device.API = server.URL
			client := v3Client(t, server.URL, &device)
			err := client.PutRecoveryWrap(context.Background(), "item1", "v1", "wrap", "pub")
			if err == nil {
				t.Fatal("no error, want one")
			}
			testCase.check(t, err)
		})
	}
}

func TestV3APIValidationBeforeSending(t *testing.T) {
	requests := 0
	var mu sync.Mutex
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		requests++
		mu.Unlock()
		w.Write([]byte(`{"ok":true}`))
	}))
	defer server.Close()

	device := v3TestDevice(t)
	device.API = server.URL
	client := v3Client(t, server.URL, &device)
	ctx := context.Background()

	cases := []struct {
		name string
		call func() error
	}{
		{"UnknownKind", func() error {
			_, err := client.RequestApproval(ctx, ApprovalRequestV3{Kind: "cancel-reset", Label: "x"})
			return err
		}},
		{"GrantWithoutLabel", func() error {
			_, err := client.RequestApproval(ctx, ApprovalRequestV3{Kind: "grant", Reason: "why"})
			return err
		}},
		{"GrantWithTargetID", func() error {
			_, err := client.RequestApproval(ctx, ApprovalRequestV3{Kind: "grant", Label: "lbl", TargetID: "t1"})
			return err
		}},
		{"RevokeMachineWithLabel", func() error {
			_, err := client.RequestApproval(ctx, ApprovalRequestV3{Kind: "revoke-machine", TargetID: "t1", Label: "lbl"})
			return err
		}},
		{"RevokeMachineWithReason", func() error {
			_, err := client.RequestApproval(ctx, ApprovalRequestV3{Kind: "revoke-machine", TargetID: "t1", Reason: "why"})
			return err
		}},
		{"RevokeMachineWithoutTarget", func() error {
			_, err := client.RequestApproval(ctx, ApprovalRequestV3{Kind: "revoke-machine"})
			return err
		}},
		{"BadApprovalResult", func() error { _, err := client.ReportApproval(ctx, "ap1", "maybe", ""); return err }},
		{"InvalidJSON", func() error { _, err := client.AppendLog(ctx, []byte(`{"seq":`)); return err }},
	}
	for _, testCase := range cases {
		if err := testCase.call(); err == nil {
			t.Errorf("%s: no error, want one", testCase.name)
		}
	}
	mu.Lock()
	defer mu.Unlock()
	if requests != 0 {
		t.Errorf("server saw %d requests, want 0", requests)
	}
}

func TestV3APIGetLogQuery(t *testing.T) {
	type queryCase struct {
		after int64
		query string
	}
	cases := []queryCase{{after: -1, query: ""}, {after: 0, query: "after=0"}, {after: 42, query: "after=42"}}
	var mu sync.Mutex
	var queries []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		queries = append(queries, r.URL.RawQuery)
		mu.Unlock()
		w.Write([]byte(`{"entries":[],"head_seq":-1}`))
	}))
	defer server.Close()

	device := v3TestDevice(t)
	device.API = server.URL
	client := v3Client(t, server.URL, &device)
	ctx := context.Background()

	for _, testCase := range cases {
		if _, err := client.GetLog(ctx, testCase.after); err != nil {
			t.Fatalf("GetLog(%d): %v", testCase.after, err)
		}
	}
	mu.Lock()
	defer mu.Unlock()
	if len(queries) != len(cases) {
		t.Fatalf("queries recorded = %d, want %d", len(queries), len(cases))
	}
	for i, testCase := range cases {
		if queries[i] != testCase.query {
			t.Errorf("GetLog(%d) query = %q, want %q", testCase.after, queries[i], testCase.query)
		}
	}
}

func TestV3APIHTTPErrorPassthrough(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		fmt.Fprint(w, `{"error":"forbidden"}`)
	}))
	defer server.Close()

	device := v3TestDevice(t)
	device.API = server.URL
	client := v3Client(t, server.URL, &device)
	_, err := client.MachineSyncV3(context.Background())
	if err == nil {
		t.Fatal("no error, want *HTTPError")
	}
	var httpErr *HTTPError
	if !errors.As(err, &httpErr) {
		t.Fatalf("err = %v (%T), want *HTTPError", err, err)
	}
	if httpErr.StatusCode != http.StatusForbidden {
		t.Errorf("StatusCode = %d, want 403", httpErr.StatusCode)
	}
	if httpErr.ServerError != "forbidden" {
		t.Errorf("ServerError = %q, want %q", httpErr.ServerError, "forbidden")
	}
}
