package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"strconv"
	"strings"
	"testing"

	core "lionkey.com.tw/core"
)

func newUseVerifyFixture(t *testing.T) (core.TrustState, []byte, string, map[string]string) {
	t.Helper()
	useFakeVerifier(t)

	cose := testCOSE(t)
	sum := sha256.Sum256(cose)
	credID := core.EncodeBase64(sum[:])

	ts := core.TrustState{
		VaultID:  strings.Repeat("a", 64),
		RPID:     fxRP,
		Origin:   fxOrigin,
		Passkeys: map[string][]byte{credID: cose},
	}
	fields := map[string]string{
		"vault":   ts.VaultID,
		"rp":      fxRP,
		"machine": "machine-1",
		"mode":    "proxy",
		"cap":     "cloudflare.http",
		"tmpl":    strings.Repeat("f", 64),
		"host":    "api.cloudflare.com",
		"items":   "a=alpha",
		"params":  base64.RawURLEncoding.EncodeToString([]byte(`{"method":"POST","path":"/client/v4/zones"}`)),
		"summary": base64.RawURLEncoding.EncodeToString([]byte("透過代理在 Cloudflare 新增網域")),
		"trust":   "0",
		"issued":  strconv.FormatInt(fxNowMS, 10),
		"expires": strconv.FormatInt(fxNowMS+60_000, 10),
		"nonce":   core.EncodeBase64(bytes.Repeat([]byte{6}, 16)),
	}
	return ts, cose, credID, fields
}

func buildUseTextForTest(t *testing.T, fields map[string]string) string {
	t.Helper()
	text, err := core.BuildCanonical(useCanonicalHeader, fields)
	if err != nil {
		t.Fatalf("BuildCanonical(%s): %v", useCanonicalHeader, err)
	}
	return text
}

func signUseAssertionForTest(ts core.TrustState, cose []byte, credID, text string) core.Assertion {
	return core.Assertion{
		CredentialID:      credID,
		AuthenticatorData: "auth",
		ClientDataJSON:    "client",
		Signature:         fakeSig(cose, ts.RPID, ts.Origin, text),
	}
}

func TestVerifyUseApprovalValid(t *testing.T) {
	ts, cose, credID, fields := newUseVerifyFixture(t)
	text := buildUseTextForTest(t, fields)
	a := signUseAssertionForTest(ts, cose, credID, text)

	got, err := verifyUseApproval(ts, "machine-1", text, a, fxNowMS+1000)
	if err != nil {
		t.Fatalf("verifyUseApproval: %v", err)
	}
	if got["machine"] != "machine-1" || got["params"] != fields["params"] {
		t.Errorf("unexpected parsed fields: %+v", got)
	}
}

func TestVerifyUseApprovalTamperedParams(t *testing.T) {
	ts, cose, credID, fields := newUseVerifyFixture(t)
	signedText := buildUseTextForTest(t, fields)
	a := signUseAssertionForTest(ts, cose, credID, signedText)

	tampered := make(map[string]string, len(fields))
	for k, v := range fields {
		tampered[k] = v
	}
	// A different but valid request: the AI asked for a POST, the text now says DELETE.
	tampered["params"] = base64.RawURLEncoding.EncodeToString([]byte(`{"method":"DELETE","path":"/client/v4/zones"}`))
	localBuilt := buildUseTextForTest(t, tampered)

	if _, err := verifyUseApproval(ts, "machine-1", localBuilt, a, fxNowMS+1000); err == nil {
		t.Fatal("expected error when params changed by one byte after signing")
	}
}

func TestVerifyUseApprovalOtherMachine(t *testing.T) {
	ts, cose, credID, fields := newUseVerifyFixture(t)
	fields["machine"] = "machine-other"
	text := buildUseTextForTest(t, fields)
	a := signUseAssertionForTest(ts, cose, credID, text)

	if _, err := verifyUseApproval(ts, "machine-1", text, a, fxNowMS+1000); err == nil {
		t.Fatal("expected error for other machine")
	}
}

func TestVerifyUseApprovalExpired(t *testing.T) {
	ts, cose, credID, fields := newUseVerifyFixture(t)
	text := buildUseTextForTest(t, fields)
	a := signUseAssertionForTest(ts, cose, credID, text)

	if _, err := verifyUseApproval(ts, "machine-1", text, a, fxNowMS+60_000); err == nil {
		t.Fatal("expected error when now == expires")
	}
	if _, err := verifyUseApproval(ts, "machine-1", text, a, fxNowMS+60_001); err == nil {
		t.Fatal("expected error when now > expires")
	}
}

func TestVerifyUseApprovalUnknownCredential(t *testing.T) {
	ts, cose, _, fields := newUseVerifyFixture(t)
	text := buildUseTextForTest(t, fields)
	a := signUseAssertionForTest(ts, cose, "unknown-cred", text)

	if _, err := verifyUseApproval(ts, "machine-1", text, a, fxNowMS+1000); err == nil {
		t.Fatal("expected error for credential not in trust state")
	}
}

func TestVerifyUseApprovalWrongHeader(t *testing.T) {
	ts, cose, credID, fields := newUseVerifyFixture(t)

	candidates := []map[string]string{
		{
			"vault":   ts.VaultID,
			"rp":      fxRP,
			"action":  "approve-device",
			"summary": "approve",
			"issued":  fields["issued"],
			"expires": fields["expires"],
			"nonce":   fields["nonce"],
		},
		{
			"vault":   ts.VaultID,
			"rp":      fxRP,
			"kind":    "approve-device",
			"summary": "approve",
			"issued":  fields["issued"],
			"expires": fields["expires"],
			"nonce":   fields["nonce"],
		},
	}

	var approvalText string
	for _, cand := range candidates {
		if txt, err := core.BuildCanonical(core.ApprovalHeader, cand); err == nil {
			approvalText = txt
			break
		}
	}
	if approvalText == "" {
		useText := buildUseTextForTest(t, fields)
		approvalText = core.ApprovalHeader + strings.TrimPrefix(useText, useCanonicalHeader)
	}

	a := signUseAssertionForTest(ts, cose, credID, approvalText)
	if _, err := verifyUseApproval(ts, "machine-1", approvalText, a, fxNowMS+1000); err == nil {
		t.Fatal("expected error for lionkey-approval-v1 text")
	}
}

// An assertion for a credential that is not in the trust state must fail even if its signature would
// verify against an empty key (guards the "credential is pinned" check on its own).
func TestVerifyUseApprovalUnknownCredentialNilKey(t *testing.T) {
	ts, _, _, fields := newUseVerifyFixture(t)
	useFakeVerifier(t)
	text := buildUseTextForTest(t, fields)
	a := core.Assertion{CredentialID: "unknown-credential", AuthenticatorData: "auth", ClientDataJSON: "client", Signature: fakeSig(nil, ts.RPID, ts.Origin, text)}
	if _, err := verifyUseApproval(ts, "machine-1", text, a, fxNowMS+1000); err == nil {
		t.Fatal("assertion from an unpinned credential was accepted")
	}
}
