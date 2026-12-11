package main

import (
	"errors"
	"fmt"
	"strconv"

	core "lionkey.com.tw/core"
)

const (
	useCanonicalHeader = "lionkey-use-v1"
	maxUseLifetimeMS   = 600_000
)

// verifyUseApproval verifies a passkey assertion over the locally constructed builtText.
// It never accepts or verifies canonical text received from external sources.
func verifyUseApproval(ts core.TrustState, myID, builtText string, a core.Assertion, now int64) (map[string]string, error) {
	header, values, err := core.ParseCanonical(builtText)
	if err != nil {
		return nil, err
	}
	if header != useCanonicalHeader {
		return nil, fmt.Errorf("unexpected canonical header %q", header)
	}
	if ts.VaultID == "" || values["vault"] != ts.VaultID {
		return nil, errors.New("use approval vault mismatch")
	}
	if ts.RPID == "" || values["rp"] != ts.RPID {
		return nil, errors.New("use approval rp mismatch")
	}
	if myID == "" || values["machine"] != myID {
		return nil, errors.New("use approval machine mismatch")
	}
	issued, err := strconv.ParseInt(values["issued"], 10, 64)
	if err != nil {
		return nil, fmt.Errorf("invalid use approval issued time: %w", err)
	}
	expires, err := strconv.ParseInt(values["expires"], 10, 64)
	if err != nil {
		return nil, fmt.Errorf("invalid use approval expires time: %w", err)
	}
	if now >= expires {
		return nil, errors.New("use approval expired")
	}
	if expires <= issued || expires-issued > maxUseLifetimeMS {
		return nil, errors.New("use approval lifetime exceeds limit")
	}
	cose, ok := ts.Passkey(a.CredentialID)
	if !ok {
		return nil, errors.New("passkey credential not in trust state")
	}
	if lk3Verifier == nil {
		return nil, errors.New("webauthn verifier not configured")
	}
	if err := lk3Verifier.VerifyAssertion(cose, ts.RPID, ts.Origin, builtText, a); err != nil {
		return nil, err
	}
	return values, nil
}
