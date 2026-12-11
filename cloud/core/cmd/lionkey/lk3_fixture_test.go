package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"

	core "lionkey.com.tw/core"
	"lionkey.com.tw/core/client"
)

const fxRP = "app.test"
const fxOrigin = "https://app.test"
const fxNowMS int64 = 1_800_000_000_000

// fakeVerifier accepts assertions whose signature matches fakeSig.
type fakeVerifier struct{}

// VerifyAssertion checks the fake signature over the canonical text.
func (fakeVerifier) VerifyAssertion(cose []byte, rpID, origin, text string, a core.Assertion) error {
	if a.Signature != fakeSig(cose, rpID, origin, text) {
		return errors.New("fake: bad assertion")
	}
	return nil
}

// CheckCOSE delegates to client.CoreVerifier.
func (fakeVerifier) CheckCOSE(cose []byte) error { return client.CoreVerifier{}.CheckCOSE(cose) }

// fakeSig returns a deterministic fake signature string.
func fakeSig(cose []byte, rpID, origin, text string) string {
	h := sha256.New()
	h.Write(cose)
	h.Write([]byte{0})
	h.Write([]byte(rpID))
	h.Write([]byte{0})
	h.Write([]byte(origin))
	h.Write([]byte{0})
	h.Write([]byte(text))
	return core.EncodeBase64(h.Sum(nil))
}

// useFakeVerifier installs fakeVerifier{} as lk3Verifier for the test.
func useFakeVerifier(t *testing.T) {
	t.Helper()
	old := lk3Verifier
	lk3Verifier = fakeVerifier{}
	t.Cleanup(func() { lk3Verifier = old })
}

// setNow pins lk3Now to a fixed millisecond time.
func setNow(t *testing.T, ms int64) {
	t.Helper()
	old := lk3Now
	lk3Now = func() time.Time { return time.UnixMilli(ms) }
	t.Cleanup(func() { lk3Now = old })
}

// setRPEnv sets the fixture RP and clears the API override.
func setRPEnv(t *testing.T) {
	t.Helper()
	t.Setenv("LIONKEY_RP_ID", fxRP)
	t.Setenv("LIONKEY_RP_ORIGIN", fxOrigin)
	t.Setenv("LIONKEY_API", "")
}

// testCOSE builds a valid Ed25519 COSE key.
func testCOSE(t *testing.T) []byte {
	t.Helper()
	pub := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{9}, 32)).Public().(ed25519.PublicKey)
	enc, err := cbor.CoreDetEncOptions().EncMode()
	if err != nil {
		t.Fatal(err)
	}
	b, err := enc.Marshal(map[int]any{1: 1, 3: -8, -1: 6, -2: []byte(pub)})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// newTestDevice creates a machine device with fresh keys.
func newTestDevice(t *testing.T, id, name, api string) client.Device {
	t.Helper()
	keys, err := core.GenerateDeviceKeys(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if api == "" {
		api = "https://api.test"
	}
	d, err := client.NewDevice(id, "machine", name, api, keys)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

// devKeys returns the device keys or fails.
func devKeys(t *testing.T, d client.Device) core.DeviceKeys {
	t.Helper()
	k, err := d.Keys()
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// b64 decodes a base64url string or fails.
func b64(t *testing.T, s string) []byte {
	t.Helper()
	b, err := core.DecodeBase64(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// vaultFixture assembles a valid trust log for tests.
type vaultFixture struct {
	t       *testing.T
	credID  string
	cose    []byte
	devices map[string]client.Device
	entries []core.LogEntry
	ts      core.TrustState
	nonce   byte
}

// newVaultFixture creates the first device and its genesis entry.
func newVaultFixture(t *testing.T, firstID string) *vaultFixture {
	t.Helper()
	cose := testCOSE(t)
	first := newTestDevice(t, firstID, "first", "")
	fk := devKeys(t, first)
	coseSum := sha256.Sum256(cose)
	text, err := core.BuildCanonical("lionkey-genesis-v1", map[string]string{
		"rp":                     fxRP,
		"origin":                 fxOrigin,
		"machine":                firstID,
		"name-sha256":            nameSHA256("first"),
		"enc-pub":                core.EncodeBase64(fk.EncryptionPublic),
		"sign-pub":               core.EncodeBase64(fk.SigningPublic),
		"passkey-id":             "cred1",
		"passkey-cose-sha256":    hex.EncodeToString(coseSum[:]),
		"registration-challenge": core.EncodeBase64(bytes.Repeat([]byte{7}, 32)),
		"created":                strconv.FormatInt(fxNowMS, 10),
	})
	if err != nil {
		t.Fatal(err)
	}
	f := &vaultFixture{
		t:       t,
		credID:  "cred1",
		cose:    cose,
		devices: map[string]client.Device{firstID: first},
		ts:      core.NewTrustState(),
	}
	e := core.LogEntry{
		Type:     "genesis",
		Text:     text,
		Passkeys: []core.Passkey{{ID: "cred1", COSE: core.EncodeBase64(cose)}},
	}
	f.add(e, firstID)
	if f.ts.VaultID == "" {
		sum := sha256.Sum256([]byte(firstID))
		f.ts.VaultID = hex.EncodeToString(sum[:])
	}
	return f
}

// canonical builds a canonical text or fails.
func (f *vaultFixture) canonical(header string, values map[string]string) string {
	f.t.Helper()
	text, err := core.BuildCanonical(header, values)
	if err != nil {
		f.t.Fatal(err)
	}
	return text
}

// assert returns the fake passkey assertion over text.
func (f *vaultFixture) assert(text string) core.Assertion {
	return core.Assertion{
		CredentialID:      "cred1",
		AuthenticatorData: "AQ",
		ClientDataJSON:    "AQ",
		Signature:         fakeSig(f.cose, fxRP, fxOrigin, text),
	}
}

// addAs signs and applies an entry with an explicit signing key.
func (f *vaultFixture) addAs(e core.LogEntry, signer string, sk ed25519.PrivateKey) core.LogEntry {
	f.t.Helper()
	if !f.ts.Initialized {
		e.Seq = 0
		e.Prev = "-"
	} else {
		e.Seq = f.ts.Seq + 1
		e.Prev = f.ts.Head
	}
	if err := core.SignEntry(&e, signer, sk); err != nil {
		f.t.Fatal(err)
	}
	ts, err := core.ApplyEntry(f.ts, e, fakeVerifier{}, fxNowMS+1000)
	if err != nil {
		f.t.Fatalf("apply %s entry: %v", e.Type, err)
	}
	f.ts = ts
	f.entries = append(f.entries, e)
	return e
}

// add signs and applies an entry with the named device's key.
func (f *vaultFixture) add(e core.LogEntry, signer string) core.LogEntry {
	f.t.Helper()
	d, ok := f.devices[signer]
	if !ok {
		f.t.Fatalf("unknown signer %q", signer)
	}
	return f.addAs(e, signer, ed25519.PrivateKey(devKeys(f.t, d).SigningPrivate))
}

// nextNonce returns a fresh deterministic nonce.
func (f *vaultFixture) nextNonce() string {
	f.nonce++
	return core.EncodeBase64(bytes.Repeat([]byte{f.nonce}, 16))
}

// fxRecoveryCode returns the deterministic fixture recovery code.
func fxRecoveryCode(t *testing.T) string {
	t.Helper()
	code, err := core.NewRecoveryCode(bytes.NewReader(bytes.Repeat([]byte{3}, 16)))
	if err != nil {
		t.Fatal(err)
	}
	return code
}

// setRecovery records the recovery kit keys in the log.
func (f *vaultFixture) setRecovery(signer string) core.RecoveryKeys {
	f.t.Helper()
	salt := bytes.Repeat([]byte{4}, 16)
	rk, err := core.DeriveRecoveryKeys(fxRecoveryCode(f.t), salt)
	if err != nil {
		f.t.Fatal(err)
	}
	text := f.canonical("lionkey-recovery-v1", map[string]string{
		"vault":             f.ts.VaultID,
		"salt":              core.EncodeBase64(salt),
		"recovery-pub":      core.EncodeBase64(rk.EncPub),
		"recovery-sign-pub": core.EncodeBase64(rk.SignPub),
		"issued":            strconv.FormatInt(fxNowMS, 10),
	})
	approval := f.assert(text)
	f.add(core.LogEntry{Type: "set-recovery", Text: text, Approval: &approval}, signer)
	return rk
}

// enroll adds a machine with a full SAS-verified approval entry.
func (f *vaultFixture) enroll(verifier, newID, name string) client.Device {
	f.t.Helper()
	d := newTestDevice(f.t, newID, name, "")
	k := devKeys(f.t, d)
	vk := devKeys(f.t, f.devices[verifier])
	rN := bytes.Repeat([]byte{byte(len(f.devices) + 10)}, 32)
	nonceM := bytes.Repeat([]byte{byte(len(f.devices) + 20)}, 16)
	bundle, err := core.PKBundle(k.EncryptionPublic, k.SigningPublic)
	if err != nil {
		f.t.Fatal(err)
	}
	commit, err := core.EnrollCommit(bundle, rN)
	if err != nil {
		f.t.Fatal(err)
	}
	_, sas, _, err := core.EnrollSAS(bundle, rN, nonceM, vk.SigningPublic, f.ts.VaultID)
	if err != nil {
		f.t.Fatal(err)
	}
	words, err := core.MachineWords(k.EncryptionPublic, k.SigningPublic)
	if err != nil {
		f.t.Fatal(err)
	}
	text := f.canonical(core.ApprovalHeader, map[string]string{
		"kind":          "enroll",
		"vault":         f.ts.VaultID,
		"rp":            fxRP,
		"ceremony":      "cer-" + newID,
		"machine":       newID,
		"name-sha256":   nameSHA256(name),
		"enc-pub":       core.EncodeBase64(k.EncryptionPublic),
		"sign-pub":      core.EncodeBase64(k.SigningPublic),
		"machine-words": core.JoinWords(words),
		"commit":        hex.EncodeToString(commit),
		"nonce-m":       core.EncodeBase64(nonceM),
		"verifier":      verifier,
		"sas":           core.JoinWords(sas),
		"issued":        strconv.FormatInt(fxNowMS, 10),
		"expires":       strconv.FormatInt(fxNowMS+600000, 10),
	})
	e := core.LogEntry{
		Type:     "enroll",
		Text:     text,
		Approval: &core.Assertion{},
		Extra:    core.EncodeBase64(rN),
	}
	*e.Approval = f.assert(text)
	f.add(e, verifier)
	f.devices[newID] = d
	return d
}

// grantText builds a grant approval canonical text.
func (f *vaultFixture) grantText(target string, items [][2]string, issued int64) string {
	f.t.Helper()
	k := devKeys(f.t, f.devices[target])
	words, err := core.MachineWords(k.EncryptionPublic, k.SigningPublic)
	if err != nil {
		f.t.Fatal(err)
	}
	pairs := make([]string, len(items))
	for i, it := range items {
		pairs[i] = it[0] + "=" + it[1]
	}
	return f.canonical(core.ApprovalHeaderV2, map[string]string{
		"kind":         "grant",
		"requested_by": "web:12345678",
		"vault":        f.ts.VaultID,
		"rp":           fxRP,
		"target":       target,
		"target-fp":    machineFP(k.SigningPublic),
		"target-words": core.JoinWords(words),
		"items":        strings.Join(pairs, ","),
		"lasts":        "until-revoked",
		"issued":       strconv.FormatInt(issued, 10),
		"nonce":        f.nextNonce(),
	})
}

// revokeGrant adds a revoke-grant entry approved by the passkey.
func (f *vaultFixture) revokeGrant(signer, target string, items [][2]string, issued int64) core.LogEntry {
	f.t.Helper()
	k := devKeys(f.t, f.devices[target])
	pairs := make([]string, len(items))
	for i, it := range items {
		pairs[i] = it[0] + "=" + it[1]
	}
	text := f.canonical(core.ApprovalHeader, map[string]string{
		"kind":      "revoke-grant",
		"vault":     f.ts.VaultID,
		"rp":        fxRP,
		"target":    target,
		"target-fp": machineFP(k.SigningPublic),
		"items":     strings.Join(pairs, ","),
		"issued":    strconv.FormatInt(issued, 10),
		"nonce":     f.nextNonce(),
	})
	e := core.LogEntry{Type: "revoke-grant", Text: text}
	e.Approval = new(core.Assertion)
	*e.Approval = f.assert(text)
	return f.add(e, signer)
}

// revokeMachineText builds a revoke-machine canonical text.
func (f *vaultFixture) revokeMachineText(target string, issued int64) string {
	f.t.Helper()
	k := devKeys(f.t, f.devices[target])
	words, err := core.MachineWords(k.EncryptionPublic, k.SigningPublic)
	if err != nil {
		f.t.Fatal(err)
	}
	return f.canonical(core.ApprovalHeaderV2, map[string]string{
		"kind":         "revoke-machine",
		"requested_by": "web:12345678",
		"vault":        f.ts.VaultID,
		"rp":           fxRP,
		"target":       target,
		"target-fp":    machineFP(k.SigningPublic),
		"target-words": core.JoinWords(words),
		"issued":       strconv.FormatInt(issued, 10),
		"nonce":        f.nextNonce(),
	})
}

// revokeMachine adds the revoke-machine entry approved by the passkey.
func (f *vaultFixture) revokeMachine(signer, target string) core.LogEntry {
	f.t.Helper()
	text := f.revokeMachineText(target, fxNowMS)
	e := core.LogEntry{Type: "revoke-machine", Text: text}
	e.Approval = new(core.Assertion)
	*e.Approval = f.assert(text)
	return f.add(e, signer)
}

// recoverMachine adds a recovery-machine entry signed by the recovery key.
func (f *vaultFixture) recoverMachine(rk core.RecoveryKeys, d client.Device, revoke []string, issued int64) core.LogEntry {
	f.t.Helper()
	k := devKeys(f.t, d)
	rev := "-"
	if len(revoke) > 0 {
		rev = strings.Join(revoke, ",")
	}
	text := f.canonical("lionkey-recover-machine-v1", map[string]string{
		"vault":       f.ts.VaultID,
		"machine":     d.DeviceID,
		"name-sha256": nameSHA256(d.Name),
		"enc-pub":     core.EncodeBase64(k.EncryptionPublic),
		"sign-pub":    core.EncodeBase64(k.SigningPublic),
		"revoke":      rev,
		"issued":      strconv.FormatInt(issued, 10),
		"effective":   strconv.FormatInt(issued+core.RecoveryDelayMS, 10),
	})
	e := core.LogEntry{Type: "recover-machine", Text: text}
	f.devices[d.DeviceID] = d
	return f.addAs(e, "recovery", rk.SignPriv)
}
