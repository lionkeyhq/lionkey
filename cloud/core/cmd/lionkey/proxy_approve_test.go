package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	core "lionkey.com.tw/core"
	"lionkey.com.tw/core/client"
)

func newTestPhoneApproverFixture(t *testing.T) (core.TrustState, []byte, string) {
	t.Helper()
	ts, cose, credID, _ := newUseVerifyFixture(t)
	return ts, cose, credID
}

func TestPhoneApproverApproves(t *testing.T) {
	ts, cose, credID := newTestPhoneApproverFixture(t)
	now := time.UnixMilli(fxNowMS)

	var capturedText string
	var statusCalls int
	var claimCalls int
	var claimedID string
	var tell bytes.Buffer

	approver := newPhoneApprover(phoneApproverDeps{
		Trust:     ts,
		MachineID: "machine-1",
		ItemIDs:   map[string]string{"cloudflare": "item-cf"},
		Labels:    map[string]string{"cloudflare": "cf-prod"},
		RequestUse: func(ctx context.Context, text string) (client.ApprovalRequestResponseV3, error) {
			capturedText = text
			return client.ApprovalRequestResponseV3{
				ApprovalID: "appr-1",
				URL:        "https://approve.lionkey.example/appr-1",
			}, nil
		},
		UseStatus: func(ctx context.Context, id string) (client.UseStatusV3, error) {
			statusCalls++
			if id != "appr-1" {
				t.Fatalf("unexpected approval id %q", id)
			}
			if statusCalls == 1 {
				return client.UseStatusV3{State: "pending"}, nil
			}
			return client.UseStatusV3{
				State:             "approved",
				CredentialID:      credID,
				AuthenticatorData: "auth",
				ClientDataJSON:    "client",
				Signature:         fakeSig(cose, ts.RPID, ts.Origin, capturedText),
			}, nil
		},
		ClaimUse: func(ctx context.Context, id string) error {
			claimCalls++
			claimedID = id
			return nil
		},
		Now: func() time.Time { return now },
		Sleep: func(ctx context.Context, d time.Duration) error {
			now = now.Add(d)
			return nil
		},
		Rand: bytes.NewReader(bytes.Repeat([]byte{7}, 64)),
		Tell: &tell,
	})

	err := approver(context.Background(), proxyWrite{
		Provider: "cloudflare",
		Method:   http.MethodPost,
		Path:     "/client/v4/zones",
		Body:     []byte(`{"name":"example.com"}`),
	}, true)
	if err != nil {
		t.Fatalf("approver returned error: %v", err)
	}
	if statusCalls != 2 {
		t.Errorf("expected 2 status calls, got %d", statusCalls)
	}
	if claimCalls != 1 || claimedID != "appr-1" {
		t.Errorf("expected 1 ClaimUse for appr-1, got calls=%d id=%q", claimCalls, claimedID)
	}
	if !strings.Contains(tell.String(), "https://approve.lionkey.example/appr-1") {
		t.Errorf("Tell missing approval URL: %q", tell.String())
	}
}

func TestPhoneApproverRejectsAssertionForOtherText(t *testing.T) {
	ts, cose, credID := newTestPhoneApproverFixture(t)
	now := time.UnixMilli(fxNowMS)

	var capturedText string
	var claimCalls int
	var tell bytes.Buffer

	approver := newPhoneApprover(phoneApproverDeps{
		Trust:     ts,
		MachineID: "machine-1",
		ItemIDs:   map[string]string{"cloudflare": "item-cf"},
		Labels:    map[string]string{"cloudflare": "cf-prod"},
		RequestUse: func(ctx context.Context, text string) (client.ApprovalRequestResponseV3, error) {
			capturedText = text
			return client.ApprovalRequestResponseV3{
				ApprovalID: "appr-2",
				URL:        "https://approve.lionkey.example/appr-2",
			}, nil
		},
		UseStatus: func(ctx context.Context, id string) (client.UseStatusV3, error) {
			otherText := capturedText + "\ntampered"
			return client.UseStatusV3{
				State:             "approved",
				CredentialID:      credID,
				AuthenticatorData: "auth",
				ClientDataJSON:    "client",
				Signature:         fakeSig(cose, ts.RPID, ts.Origin, otherText),
			}, nil
		},
		ClaimUse: func(ctx context.Context, id string) error {
			claimCalls++
			return nil
		},
		Now:   func() time.Time { return now },
		Sleep: func(ctx context.Context, d time.Duration) error { return nil },
		Rand:  bytes.NewReader(bytes.Repeat([]byte{8}, 64)),
		Tell:  &tell,
	})

	err := approver(context.Background(), proxyWrite{
		Provider: "cloudflare",
		Method:   http.MethodPost,
		Path:     "/client/v4/zones",
		Body:     []byte(`{"name":"example.com"}`),
	}, true)
	if err == nil {
		t.Fatal("expected error when assertion signed over other text")
	}
	if claimCalls != 0 {
		t.Errorf("ClaimUse must not be called on invalid assertion, got %d calls", claimCalls)
	}
}

func TestPhoneApproverTimeout(t *testing.T) {
	ts, _, _ := newTestPhoneApproverFixture(t)
	now := time.UnixMilli(fxNowMS)
	var tell bytes.Buffer

	approver := newPhoneApprover(phoneApproverDeps{
		Trust:     ts,
		MachineID: "machine-1",
		ItemIDs:   map[string]string{"cloudflare": "item-cf"},
		Labels:    map[string]string{"cloudflare": "cf-prod"},
		RequestUse: func(ctx context.Context, text string) (client.ApprovalRequestResponseV3, error) {
			return client.ApprovalRequestResponseV3{
				ApprovalID: "appr-timeout",
				URL:        "https://approve.lionkey.example/appr-timeout",
			}, nil
		},
		UseStatus: func(ctx context.Context, id string) (client.UseStatusV3, error) {
			return client.UseStatusV3{State: "pending"}, nil
		},
		ClaimUse: func(ctx context.Context, id string) error {
			t.Fatal("ClaimUse must not be called on timeout")
			return nil
		},
		Now: func() time.Time { return now },
		Sleep: func(ctx context.Context, d time.Duration) error {
			now = now.Add(d)
			return nil
		},
		Rand: bytes.NewReader(bytes.Repeat([]byte{9}, 64)),
		Tell: &tell,
	})

	err := approver(context.Background(), proxyWrite{
		Provider: "cloudflare",
		Method:   http.MethodPost,
		Path:     "/client/v4/zones",
	}, true)
	if err == nil {
		t.Fatal("expected timeout error")
	}
	if now.UnixMilli() < fxNowMS+proxyUseLifetimeMS {
		t.Errorf("expected clock to advance past expires, got %d", now.UnixMilli())
	}
	if !strings.Contains(tell.String(), "逾時") {
		t.Errorf("expected Tell to contain 逾時, got %q", tell.String())
	}
}

func TestPhoneApproverParams(t *testing.T) {
	ts, cose, credID := newTestPhoneApproverFixture(t)

	capture := func(w proxyWrite, trustable bool) (map[string]string, []byte, map[string]any) {
		t.Helper()
		now := time.UnixMilli(fxNowMS)
		var capturedText string
		var tell bytes.Buffer

		approver := newPhoneApprover(phoneApproverDeps{
			Trust:     ts,
			MachineID: "machine-1",
			ItemIDs:   map[string]string{"cloudflare": "item-cf"},
			Labels:    map[string]string{"cloudflare": "cf-prod"},
			RequestUse: func(ctx context.Context, text string) (client.ApprovalRequestResponseV3, error) {
				capturedText = text
				return client.ApprovalRequestResponseV3{
					ApprovalID: "appr-params",
					URL:        "https://approve.lionkey.example/appr-params",
				}, nil
			},
			UseStatus: func(ctx context.Context, id string) (client.UseStatusV3, error) {
				return client.UseStatusV3{
					State:             "approved",
					CredentialID:      credID,
					AuthenticatorData: "auth",
					ClientDataJSON:    "client",
					Signature:         fakeSig(cose, ts.RPID, ts.Origin, capturedText),
				}, nil
			},
			ClaimUse: func(ctx context.Context, id string) error { return nil },
			Now:      func() time.Time { return now },
			Sleep:    func(ctx context.Context, d time.Duration) error { return nil },
			Rand:     bytes.NewReader(bytes.Repeat([]byte{10}, 64)),
			Tell:     &tell,
		})

		if err := approver(context.Background(), w, trustable); err != nil {
			t.Fatalf("approver error: %v", err)
		}

		header, values, err := core.ParseCanonical(capturedText)
		if err != nil {
			t.Fatalf("ParseCanonical: %v", err)
		}
		if header != useCanonicalHeader {
			t.Fatalf("unexpected header %q", header)
		}
		decodedParams, err := base64.RawURLEncoding.DecodeString(values["params"])
		if err != nil {
			t.Fatalf("decode params: %v", err)
		}
		var parsedParams map[string]any
		if err := json.Unmarshal(decodedParams, &parsedParams); err != nil {
			t.Fatalf("unmarshal params: %v", err)
		}
		return values, decodedParams, parsedParams
	}

	// POST with trustable=true and small JSON body.
	smallBody := []byte(`{"name":"example.com"}`)
	smallSum := sha256.Sum256(smallBody)
	values, decoded, params := capture(proxyWrite{
		Provider: "cloudflare",
		Method:   http.MethodPost,
		Path:     "/client/v4/zones",
		RawQuery: "page=1",
		Body:     smallBody,
	}, true)
	if values["mode"] != "proxy" {
		t.Errorf("mode = %q, want proxy", values["mode"])
	}
	if values["cap"] != "cloudflare.http" {
		t.Errorf("cap = %q, want cloudflare.http", values["cap"])
	}
	if values["trust"] != "900" {
		t.Errorf("trust = %q, want 900", values["trust"])
	}
	if len(decoded) > proxyMaxParamsBytes {
		t.Errorf("decoded params length %d > %d", len(decoded), proxyMaxParamsBytes)
	}
	if params["body_sha256"] != hex.EncodeToString(smallSum[:]) {
		t.Errorf("body_sha256 mismatch: %v", params["body_sha256"])
	}
	if params["body"] != string(smallBody) {
		t.Errorf("body = %v, want %q", params["body"], string(smallBody))
	}

	// DELETE with trustable=false.
	valuesDel, _, _ := capture(proxyWrite{
		Provider: "cloudflare",
		Method:   http.MethodDelete,
		Path:     "/client/v4/zones/123",
	}, false)
	if valuesDel["trust"] != "0" {
		t.Errorf("DELETE trust = %q, want 0", valuesDel["trust"])
	}

	// 10 KiB body -> body omitted, body_truncated true, decoded params <= 4096.
	largeBody := bytes.Repeat([]byte("a"), 10*1024)
	largeSum := sha256.Sum256(largeBody)
	_, largeDecoded, largeParams := capture(proxyWrite{
		Provider: "cloudflare",
		Method:   http.MethodPost,
		Path:     "/client/v4/zones",
		Body:     largeBody,
	}, true)
	if len(largeDecoded) > proxyMaxParamsBytes {
		t.Errorf("large body params length %d > %d", len(largeDecoded), proxyMaxParamsBytes)
	}
	if _, hasBody := largeParams["body"]; hasBody {
		t.Errorf("expected body to be omitted for 10 KiB body")
	}
	if trunc, _ := largeParams["body_truncated"].(bool); !trunc {
		t.Errorf("expected body_truncated=true, got %v", largeParams["body_truncated"])
	}
	if largeParams["body_sha256"] != hex.EncodeToString(largeSum[:]) {
		t.Errorf("large body_sha256 mismatch: %v", largeParams["body_sha256"])
	}
}

func TestPhoneApproverSummaryLimit(t *testing.T) {
	ts, cose, credID := newTestPhoneApproverFixture(t)
	now := time.UnixMilli(fxNowMS)
	var capturedText string
	var tell bytes.Buffer

	approver := newPhoneApprover(phoneApproverDeps{
		Trust:     ts,
		MachineID: "machine-1",
		ItemIDs:   map[string]string{"cloudflare": "item-cf"},
		Labels:    map[string]string{"cloudflare": "cf-prod"},
		RequestUse: func(ctx context.Context, text string) (client.ApprovalRequestResponseV3, error) {
			capturedText = text
			return client.ApprovalRequestResponseV3{
				ApprovalID: "appr-summary",
				URL:        "https://approve.lionkey.example/appr-summary",
			}, nil
		},
		UseStatus: func(ctx context.Context, id string) (client.UseStatusV3, error) {
			return client.UseStatusV3{
				State:             "approved",
				CredentialID:      credID,
				AuthenticatorData: "auth",
				ClientDataJSON:    "client",
				Signature:         fakeSig(cose, ts.RPID, ts.Origin, capturedText),
			}, nil
		},
		ClaimUse: func(ctx context.Context, id string) error { return nil },
		Now:      func() time.Time { return now },
		Sleep:    func(ctx context.Context, d time.Duration) error { return nil },
		Rand:     bytes.NewReader(bytes.Repeat([]byte{11}, 64)),
		Tell:     &tell,
	})

	longPath := "/" + strings.Repeat("測試", 350)
	if err := approver(context.Background(), proxyWrite{
		Provider: "cloudflare",
		Method:   http.MethodPost,
		Path:     longPath,
	}, true); err != nil {
		t.Fatalf("approver error: %v", err)
	}

	_, values, err := core.ParseCanonical(capturedText)
	if err != nil {
		t.Fatalf("ParseCanonical: %v", err)
	}
	summaryBytes, err := base64.RawURLEncoding.DecodeString(values["summary"])
	if err != nil {
		t.Fatalf("decode summary: %v", err)
	}
	if len(summaryBytes) == 0 || len(summaryBytes) > proxyMaxSummaryBytes {
		t.Errorf("summary length %d outside (0, %d]", len(summaryBytes), proxyMaxSummaryBytes)
	}
	if !utf8.Valid(summaryBytes) {
		t.Errorf("truncated summary is not valid UTF-8")
	}
}

func TestRunProxyApprovalSetupFailureStillRuns(t *testing.T) {
	origLoad := proxyLoadValues
	origSetup := proxyApprovalSetup
	t.Cleanup(func() {
		proxyLoadValues = origLoad
		proxyApprovalSetup = origSetup
	})

	proxyLoadValues = func(api string, labels []string) (map[string][]byte, error) {
		return map[string][]byte{"my-key": []byte("real-secret-token")}, nil
	}
	proxyApprovalSetup = func(ctx context.Context, api string, bindings []proxyBinding, tell io.Writer) (proxyApprover, error) {
		return nil, errors.New("device not enrolled")
	}

	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}

	var out, errOut bytes.Buffer
	err = runProxyCommand(
		[]string{
			"--proxy",
			"--key", "openai=my-key",
			"--",
			"env", "GO_WANT_HELPER_PROCESS_PROXY=dump_env", exe, "-test.run=^TestHelperProcessProxy$",
		},
		strings.NewReader(""),
		&out,
		&errOut,
	)
	if err != nil {
		t.Fatalf("runProxyCommand error: %v (stderr: %s)", err, errOut.String())
	}

	var childEnv map[string]string
	if err := json.Unmarshal(out.Bytes(), &childEnv); err != nil {
		t.Fatalf("child did not run dump_env properly: %v (out=%q)", err, out.String())
	}
	if childEnv["OPENAI_API_KEY"] == "" || childEnv["OPENAI_API_KEY"] == "real-secret-token" {
		t.Errorf("unexpected child OPENAI_API_KEY: %q", childEnv["OPENAI_API_KEY"])
	}
	if !strings.Contains(errOut.String(), "lionkey：無法啟用手機核准，寫入會被拒絕") {
		t.Errorf("expected warning in errOut, got %q", errOut.String())
	}
}
