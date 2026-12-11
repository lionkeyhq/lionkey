package client

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"sync"
	"testing"

	core "lionkey.com.tw/core"
)

const trustNow int64 = 1700000000000
const trustRP = "app.lionkey.com.tw"

// trustLog builds a valid lk3 trust log: genesis by machine "m1" with one ES256 passkey, then
// revoke-grant entries (each approved by that passkey) so a log of any length can be produced.
type trustLog struct {
	t       *testing.T
	key     ed25519.PrivateKey
	sign    func([]byte) []byte
	state   core.TrustState
	entries []core.LogEntry
	nonce   byte
}

func newTrustLog(t *testing.T) *trustLog {
	t.Helper()
	cose, passkeySign := es256Signer(t)
	l := &trustLog{t: t, key: ed25519.NewKeyFromSeed(bytes.Repeat([]byte{1}, 32)), sign: passkeySign, state: core.NewTrustState()}
	pub := l.key.Public().(ed25519.PublicKey)
	name := sha256.Sum256([]byte("m1"))
	coseSum := sha256.Sum256(cose)
	text := l.canonical("lionkey-genesis-v1", map[string]string{
		"rp": trustRP, "origin": "https://" + trustRP, "machine": "m1", "name-sha256": hex.EncodeToString(name[:]),
		"enc-pub": core.EncodeBase64(bytes.Repeat([]byte{5}, 32)), "sign-pub": core.EncodeBase64(pub),
		"passkey-id": "credential", "passkey-cose-sha256": hex.EncodeToString(coseSum[:]),
		"registration-challenge": core.EncodeBase64(bytes.Repeat([]byte{7}, 32)), "created": strconv.FormatInt(trustNow, 10),
	})
	l.add(core.LogEntry{Type: "genesis", Text: text, Passkeys: []core.Passkey{{ID: "credential", COSE: core.EncodeBase64(cose)}}})
	return l
}

func (l *trustLog) canonical(header string, values map[string]string) string {
	l.t.Helper()
	text, err := core.BuildCanonical(header, values)
	if err != nil {
		l.t.Fatal(err)
	}
	return text
}

// add sets seq/prev, signs with m1, applies the entry to l.state and appends it.
func (l *trustLog) add(e core.LogEntry) core.LogEntry {
	l.t.Helper()
	e.Seq, e.Prev = 0, "-"
	if l.state.Initialized {
		e.Seq, e.Prev = l.state.Seq+1, l.state.Head
	}
	if err := core.SignEntry(&e, "m1", l.key); err != nil {
		l.t.Fatal(err)
	}
	next, err := core.ApplyEntry(l.state, e, CoreVerifier{}, trustNow)
	if err != nil {
		l.t.Fatalf("apply seq %d: %v", e.Seq, err)
	}
	l.state = next
	l.entries = append(l.entries, e)
	return e
}

// revokeGrant appends a passkey-approved revoke-grant entry (any number may be added).
func (l *trustLog) revokeGrant() core.LogEntry {
	l.t.Helper()
	l.nonce++
	fp := sha256.Sum256(l.key.Public().(ed25519.PublicKey))
	text := l.canonical(core.ApprovalHeader, map[string]string{
		"kind": "revoke-grant", "vault": l.state.VaultID, "rp": trustRP, "target": "m1", "target-fp": hex.EncodeToString(fp[:8]),
		"items": "i1=a:b", "issued": strconv.FormatInt(trustNow, 10), "nonce": core.EncodeBase64(bytes.Repeat([]byte{l.nonce}, 16)),
	})
	a := buildAssertion(l.t, assertionOptions{typ: "webauthn.get", origin: "https://" + trustRP, challenge: ActionChallenge(text), rp: trustRP, flags: 0x05}, l.sign)
	return l.add(core.LogEntry{Type: "revoke-grant", Text: text, Approval: &core.Assertion{
		CredentialID: "credential", AuthenticatorData: core.EncodeBase64(a.authData), ClientDataJSON: core.EncodeBase64(a.clientData), Signature: core.EncodeBase64(a.signature),
	}})
}

// entryText is the server's JSON text for an entry.
func entryText(t *testing.T, e core.LogEntry) string {
	t.Helper()
	b, err := core.MarshalLogEntryJSON(e)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// fakeLogServer serves GET /v3/log?after=N from *served (a pointer, so a test can change the server's log),
// at most `page` entries per response. It records every `after` value it was asked for.
type fakeLogServer struct {
	mu     sync.Mutex
	served *[]core.LogEntry
	page   int
	afters []int64
	srv    *httptest.Server
}

func newFakeLogServer(t *testing.T, served *[]core.LogEntry, page int) *fakeLogServer {
	t.Helper()
	f := &fakeLogServer{served: served, page: page}
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		after := int64(-1)
		if q := r.URL.Query().Get("after"); q != "" {
			after, _ = strconv.ParseInt(q, 10, 64)
		}
		f.afters = append(f.afters, after)
		out := []string{}
		for _, e := range *f.served {
			if int64(e.Seq) > after && len(out) < f.page {
				out = append(out, entryText(t, e))
			}
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"entries": out, "head_seq": int64(len(*f.served)) - 1})
	}))
	t.Cleanup(f.srv.Close)
	return f
}

// client returns a signed v3 client for the fake server.
func (f *fakeLogServer) client(t *testing.T) *Client {
	t.Helper()
	device := v3TestDevice(t)
	device.API = f.srv.URL
	return v3Client(t, f.srv.URL, &device)
}

// trustDir is a fresh 0700 state directory.
func trustDir(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "state")
	if err := ensureStateDir(dir); err != nil {
		t.Fatal(err)
	}
	return dir
}
