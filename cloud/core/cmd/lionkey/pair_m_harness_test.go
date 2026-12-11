package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	core "lionkey.com.tw/core"
	"lionkey.com.tw/core/client"
	"lionkey.com.tw/core/lanpair"
)

// mHarness simulates an M machine plus a fake N side for add-computer tests.
type mHarness struct {
	t   *testing.T
	fx  *vaultFixture
	s   *fakeV3
	p   *fakePrompter
	dir string
	dev client.Device

	mu               sync.Mutex
	n                client.Device // the simulated new computer
	rN               []byte
	revealRN         []byte
	commitCount      int
	state            string
	transport        string // "", "lan", "relay"
	nonceM           string
	proposal         string
	badSig           bool
	codeMode         string // right | wrong | cancel | otherverifier
	aborts           []string
	attemptedAtAbort bool
	nonceCalls       int
	initEntries      int
	lanMode          string // fail | ok | badrn
	lanCalls         int
	lanIn            lanpair.InitiatorInput
	lanMarks         int
	retries          int
	pageCodes        []string
	approvals        int
	curApproval      map[string]string
	approveRaw       bool     // sign the plain text (old protocol) instead of the code preimage
	stateSnaps       []string // state file contents captured at every GET state
}

// newMHarness builds a fresh vault, fake server, member machine and scripted ceremony.
func newMHarness(t *testing.T, kit bool, gui bool) *mHarness {
	useFakeVerifier(t)
	fx := newVaultFixture(t, "m1")
	if kit {
		fx.setRecovery("m1")
	}
	s := newFakeV3(t, fx)
	s.mu.Lock()
	s.vault.RecoveryKit = kit
	s.mu.Unlock()
	dir, dev := installMember(t, s, "m1")
	setNow(t, fxNowMS+60000)
	p := &fakePrompter{gui: gui}
	h := &mHarness{
		t: t, fx: fx, s: s, p: p, dir: dir, dev: dev,
		n:           newTestDevice(t, "n1", "newmac", ""),
		rN:          bytes.Repeat([]byte{0x21}, 32),
		commitCount: 1,
		state:       "committed",
		codeMode:    "right",
		lanMode:     "fail",
	}
	statusCalls := 0
	s.handle("GET /v3/devices/status", func(w http.ResponseWriter, r *http.Request) {
		statusCalls++
		status := "active-unconfirmed"
		if statusCalls > 2 {
			status = "active"
		}
		_ = json.NewEncoder(w).Encode([]map[string]string{{"id": h.n.DeviceID, "status": status}})
	})
	h.revealRN = h.rN
	s.mu.Lock()
	h.initEntries = len(fx.entries)
	s.mu.Unlock()

	oldDial := lanDialM
	lanDialM = func(ctx context.Context, in lanpair.InitiatorInput, wait time.Duration) (string, error) {
		h.mu.Lock()
		h.lanCalls++
		h.lanIn = in
		mode := h.lanMode
		h.mu.Unlock()
		switch mode {
		case "ok":
			return core.EncodeBase64(h.rN), nil
		case "badrn":
			return core.EncodeBase64(bytes.Repeat([]byte{0x22}, 32)), nil
		}
		return "", errLANNotFound
	}
	t.Cleanup(func() { lanDialM = oldDial })

	s.handle("POST /v3/arm", func(w http.ResponseWriter, r *http.Request) {
		b, _ := json.Marshal(map[string]any{"ceremony_id": "cer5", "pair_code": "ABCD-EFGH", "armed_until": fxNowMS + 660000})
		w.Write(b)
	})

	s.handle("GET /v3/ceremonies/cer5/state", func(w http.ResponseWriter, r *http.Request) {
		h.mu.Lock()
		defer h.mu.Unlock()
		if b, err := os.ReadFile(filepath.Join(h.dir, "state.json")); err == nil {
			h.stateSnaps = append(h.stateSnaps, string(b))
		}
		s.mu.Lock()
		grew := len(s.fx.entries) > h.initEntries
		s.mu.Unlock()
		st := h.state
		if grew && st != "aborted" {
			st = "done"
		}
		encPub, err1 := core.DecodeBase64(h.n.EncryptionPublic)
		signPub, err2 := core.DecodeBase64(h.n.SigningPublic)
		if err1 != nil || err2 != nil {
			h.t.Errorf("bad n keys")
			return
		}
		bundle, err := core.PKBundle(encPub, signPub)
		if err != nil {
			h.t.Errorf("bundle: %v", err)
			return
		}
		commit, err := core.EnrollCommit(bundle, h.rN)
		if err != nil {
			h.t.Errorf("commit: %v", err)
			return
		}
		m := map[string]any{
			"state":        st,
			"commit_count": h.commitCount,
			"transport":    h.transport,
			"sas_attempts": h.retries,
			"device":       map[string]string{"id": "n1", "name": "newmac", "enc_pub": h.n.EncryptionPublic, "sign_pub": h.n.SigningPublic},
			"commit":       hex.EncodeToString(commit),
		}
		if h.nonceM != "" {
			m["nonce_m"] = h.nonceM
			m["verifier_sign_pub"] = h.dev.SigningPublic
			m["vault_id"] = h.fx.ts.VaultID
		}
		if h.transport == "relay" && (st == "revealed" || st == "proposed" || st == "approved") {
			m["r_n"] = core.EncodeBase64(h.revealRN)
		}
		if h.proposal != "" {
			m["text"] = h.proposal
		}
		if st == "approved" {
			if h.curApproval == nil {
				m["approval"] = h.makeApproval()
			} else {
				m["approval"] = h.curApproval
			}
		}
		b, _ := json.Marshal(m)
		w.Write(b)
	})

	s.handle("POST /v3/ceremonies/cer5/lan", func(w http.ResponseWriter, r *http.Request) {
		h.mu.Lock()
		h.lanMarks++
		h.transport = "lan"
		h.state = "lan"
		h.mu.Unlock()
		w.Write([]byte(`{"ok":true}`))
	})

	s.handle("POST /v3/ceremonies/cer5/nonce", func(w http.ResponseWriter, r *http.Request) {
		var req map[string]string
		json.NewDecoder(r.Body).Decode(&req)
		h.mu.Lock()
		h.nonceCalls++
		h.nonceM = req["nonce_m"]
		h.state = "revealed"
		h.transport = "relay"
		h.curApproval = nil
		sas := h.sas6(core.TransportRelay, h.revealRN, h.nonceM, h.dev.SigningPublic)
		other := ""
		if h.codeMode == "otherverifier" {
			other = h.sas6(core.TransportRelay, h.revealRN, h.nonceM, newTestDevice(h.t, "v9", "verifier9", "").SigningPublic)
		}
		mode := h.codeMode
		h.mu.Unlock()
		var texts []string
		switch mode {
		case "right":
			texts = []string{sas}
		case "otherverifier":
			texts = []string{other}
		case "wrong":
			bad := "000000"
			if sas == "000000" {
				bad = "111111"
			}
			texts = []string{bad}
		}
		h.p.mu.Lock()
		h.p.texts = texts
		h.p.mu.Unlock()
		w.Write([]byte(`{"ok":true}`))
	})

	s.handle("POST /v3/ceremonies/cer5/proposal", func(w http.ResponseWriter, r *http.Request) {
		var req map[string]string
		json.NewDecoder(r.Body).Decode(&req)
		h.mu.Lock()
		h.proposal = req["text"]
		h.state = "approved"
		h.curApproval = nil
		h.mu.Unlock()
		w.Write([]byte(`{"url":"https://app.test/#/c/cer5"}`))
	})

	s.handle("POST /v3/ceremonies/cer5/retry", func(w http.ResponseWriter, r *http.Request) {
		h.mu.Lock()
		h.retries++
		if h.retries >= 3 {
			h.state = "aborted"
		} else {
			h.state = "approved"
			h.curApproval = nil
		}
		h.mu.Unlock()
		w.Write([]byte(`{"ok":true}`))
	})

	s.handle("POST /v3/ceremonies/cer5/abort", func(w http.ResponseWriter, r *http.Request) {
		var req map[string]string
		json.NewDecoder(r.Body).Decode(&req)
		h.mu.Lock()
		h.aborts = append(h.aborts, req["reason"])
		first := len(h.aborts) == 1
		h.state = "aborted"
		h.mu.Unlock()
		if first {
			if st, err := client.NewFileStateStore(h.dir).Load(); err == nil {
				h.mu.Lock()
				h.attemptedAtAbort = st.Ceremony != nil && st.Ceremony.Attempted
				h.mu.Unlock()
			}
		}
		w.Write([]byte(`{"ok":true}`))
	})

	return h
}

// makeApproval builds the fake passkey approval for the current proposal; h.mu must be held.
func (h *mHarness) makeApproval() map[string]string {
	h.approvals++
	text := h.proposal
	transport := h.transport
	if v := textField(text, "transport"); v != "" {
		transport = v
	}
	nonceM := h.nonceM
	if v := textField(text, "nonce-m"); v != "" {
		nonceM = v
	}
	rN, tb := h.revealRN, core.TransportRelay
	if transport == "lan" {
		rN, tb = h.rN, core.TransportLAN
	}
	code := ""
	if len(h.pageCodes) > 0 {
		code = h.pageCodes[0]
		h.pageCodes = h.pageCodes[1:]
	} else {
		code = h.sas6(tb, rN, nonceM, h.dev.SigningPublic)
	}
	pre, err := core.EnrollChallengePreimage(text, code)
	if err != nil {
		h.t.Errorf("preimage: %v", err)
		return nil
	}
	if h.approveRaw {
		pre = text
	}
	a := h.fx.assert(pre)
	sig := a.Signature
	if h.badSig {
		sig = core.EncodeBase64([]byte("bad-signature-bad-signature-bad!"))
	}
	h.curApproval = map[string]string{
		"credential_id":      a.CredentialID,
		"authenticator_data": a.AuthenticatorData,
		"client_data_json":   a.ClientDataJSON,
		"signature":          sig,
	}
	return h.curApproval
}

// sas6 computes the six-digit code the owner's phone shows; h.mu must be held.
func (h *mHarness) sas6(transport byte, rN []byte, nonceM, verifier string) string {
	encPub, _ := core.DecodeBase64(h.n.EncryptionPublic)
	signPub, _ := core.DecodeBase64(h.n.SigningPublic)
	bundle, err := core.PKBundle(encPub, signPub)
	if err != nil {
		h.t.Errorf("bundle: %v", err)
		return ""
	}
	nonce, err := core.DecodeBase64(nonceM)
	if err != nil {
		h.t.Errorf("bad nonce: %v", err)
		return ""
	}
	vp, err := core.DecodeBase64(verifier)
	if err != nil {
		h.t.Errorf("bad verifier key")
		return ""
	}
	sas, _, err := core.EnrollSASv2(transport, bundle, rN, nonce, vp, h.fx.ts.VaultID, "cer5")
	if err != nil {
		h.t.Errorf("sas: %v", err)
		return ""
	}
	return sas
}

// field extracts the value of a "key: value" line from an enroll2 text blob.
func textField(text, key string) string {
	for _, ln := range strings.Split(text, "\n") {
		if v, ok := strings.CutPrefix(ln, key+": "); ok {
			return v
		}
	}
	return ""
}

// run executes addComputer against the harness and returns stdout plus the error.
func (h *mHarness) run() (string, error) {
	var out strings.Builder
	deps, _ := testSetupDeps(h.t.TempDir())
	err := addComputer(context.Background(), h.dir, h.dev, "", h.p, &out, deps)
	return out.String(), err
}
