package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"testing"
	"time"

	core "lionkey.com.tw/core"
	"lionkey.com.tw/core/client"
	"lionkey.com.tw/core/lanpair"
)

// joinHarness wires a fake v3 server, LAN stub and prompter around setupJoin for E2E-8 tests.
type joinHarness struct {
	t            *testing.T
	fx           *vaultFixture
	s            *fakeV3
	p            *fakePrompter
	dir          string
	mu           sync.Mutex
	mode         string // "ok", "othernonce", "noentry", "abort", "wrongtransport"
	armedAfter   int
	vaultCalls   int
	enroll       client.EnrollStartRequestV3
	ceremonyID   string
	rN           []byte
	nonceM       []byte
	state        string // "", "committed", "nonce", "done", "aborted"
	sas6         string
	confirm6     string
	wrongConfirm bool
	confirmMode  string
	lanMode      string // "none", "ok", "lost"
	lanReveals   int
	revealCalls  int
	lanClaimed   bool
	transport    string // "lan" or "relay"
	relayNonce   bool
	statePolls   int // GET state count
	doneAfter    int // GETs of state still answering "proposed" after the reveal (the owner approving on the phone)
}

// newJoinHarness builds the harness with scripted server and LAN handlers for the join flow.
func newJoinHarness(t *testing.T, mode string, gui bool) *joinHarness {
	t.Helper()
	useFakeVerifier(t)
	fx := newVaultFixture(t, "m1")
	fx.setRecovery("m1")
	s := newFakeV3(t, fx)
	setRPEnv(t)
	setNow(t, fxNowMS+60000)
	dir := filepath.Join(t.TempDir(), "n")
	t.Setenv("LIONKEY_HOME", dir)
	h := &joinHarness{
		t: t, fx: fx, s: s, p: &fakePrompter{gui: gui}, dir: dir,
		ceremonyID: "ABCD-EFGH", mode: mode, nonceM: bytes.Repeat([]byte{0x33}, 16),
		lanMode: "none", relayNonce: true,
	}
	s.handle("GET /v3/vault", func(w http.ResponseWriter, r *http.Request) {
		h.mu.Lock()
		h.vaultCalls++
		armed := h.vaultCalls > h.armedAfter
		h.mu.Unlock()
		b, _ := json.Marshal(map[string]any{"initialized": true, "armed": armed, "rp_id": fxRP, "recovery_kit": true})
		w.Write(b)
	})
	s.handle("POST /v3/devices/self/confirm", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(`{"ok":true}`)) })
	s.handle("POST /v3/devices/self/retire", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"ok":true}`))
	})
	s.handle("POST /v3/enroll", func(w http.ResponseWriter, r *http.Request) {
		if err := json.NewDecoder(r.Body).Decode(&h.enroll); err != nil {
			w.WriteHeader(400)
			return
		}
		if h.enroll.PairCode == "" {
			w.WriteHeader(400)
			w.Write([]byte(`{"error":"invalid_request"}`))
			return
		}
		if h.enroll.PairCode != "ABCDEFGH" {
			w.WriteHeader(409)
			w.Write([]byte(`{"error":"not_armed"}`))
			return
		}
		h.mu.Lock()
		if h.relayNonce {
			h.state = "nonce"
		} else {
			h.state = "committed"
		}
		h.mu.Unlock()
		b, _ := json.Marshal(map[string]any{"device_id": "n1", "ceremony_id": "cer9"})
		w.Write(b)
	})
	s.handle("GET /v3/ceremonies/cer9/state", func(w http.ResponseWriter, r *http.Request) {
		h.mu.Lock()
		h.statePolls++
		if h.state == "proposed" {
			if h.doneAfter > 0 {
				h.doneAfter--
			} else {
				h.state = "done"
			}
		}
		st := h.state
		// complete() replaces fx.ts under h.mu (relay reveal or LAN responder), so read it here too.
		vaultID, signPub := fx.ts.VaultID, fx.devices["m1"].SigningPublic
		h.mu.Unlock()
		m := map[string]any{"state": st, "commit_count": 1, "transport": h.transportOf()}
		if st == "nonce" || st == "proposed" || st == "done" {
			m["nonce_m"] = core.EncodeBase64(h.nonceM)
			m["verifier_sign_pub"] = signPub
			m["vault_id"] = vaultID
		}
		b, _ := json.Marshal(m)
		w.Write(b)
	})
	s.handle("POST /v3/ceremonies/cer9/reveal", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			RN string `json:"r_n"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			w.WriteHeader(400)
			return
		}
		rn, err := core.DecodeBase64(body.RN)
		if err != nil {
			w.WriteHeader(400)
			return
		}
		h.mu.Lock()
		h.revealCalls++
		h.rN = rn
		h.transport = "relay"
		complete(h)
		h.mu.Unlock()
		w.Write([]byte(`{"ok":true}`))
	})
	old := lanServeN
	lanServeN = func(ctx context.Context, in lanpair.ResponderInput) (lanpair.ResponderResult, error) {
		return h.lanStub(ctx, in)
	}
	t.Cleanup(func() { lanServeN = old })
	return h
}

// transportOf returns the transport field value for state responses.
func (h *joinHarness) transportOf() string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.transport
}

// lanStub implements the LAN responder according to h.lanMode.
func (h *joinHarness) lanStub(ctx context.Context, in lanpair.ResponderInput) (lanpair.ResponderResult, error) {
	switch h.lanMode {
	case "ok":
		rn, err := core.DecodeBase64(in.RN)
		if err != nil {
			return lanpair.ResponderResult{}, err
		}
		h.mu.Lock()
		defer h.mu.Unlock()
		if !in.Gate.Claim(core.TransportLAN) {
			return lanpair.ResponderResult{}, errors.New("claimed")
		}
		h.lanReveals++
		h.transport = "lan"
		h.rN = rn
		complete(h)
		return lanpair.ResponderResult{
			NonceM:          core.EncodeBase64(h.nonceM),
			Vault:           h.fx.ts.VaultID,
			Verifier:        "m1",
			VerifierSignPub: h.fx.devices["m1"].SigningPublic,
		}, nil
	case "claimfirst":
		// The LAN wins the gate, then N polls the relay (still "nonce") at least twice before the LAN
		// result arrives: the relay must not reveal a second time.
		rn, err := core.DecodeBase64(in.RN)
		if err != nil {
			return lanpair.ResponderResult{}, err
		}
		h.mu.Lock()
		if !in.Gate.Claim(core.TransportLAN) {
			h.mu.Unlock()
			return lanpair.ResponderResult{}, errors.New("claimed")
		}
		h.lanReveals++
		start := h.statePolls
		h.mu.Unlock()
		for {
			h.mu.Lock()
			n := h.statePolls
			h.mu.Unlock()
			if n >= start+2 {
				break
			}
			select {
			case <-ctx.Done():
				return lanpair.ResponderResult{}, ctx.Err()
			case <-time.After(time.Millisecond):
			}
		}
		h.mu.Lock()
		defer h.mu.Unlock()
		h.transport = "lan"
		h.rN = rn
		complete(h)
		return lanpair.ResponderResult{NonceM: core.EncodeBase64(h.nonceM), Vault: h.fx.ts.VaultID, Verifier: "m1", VerifierSignPub: h.fx.devices["m1"].SigningPublic}, nil
	case "lost":
		for {
			h.mu.Lock()
			c := h.revealCalls
			h.mu.Unlock()
			if c > 0 {
				break
			}
			select {
			case <-ctx.Done():
				return lanpair.ResponderResult{}, ctx.Err()
			default:
				time.Sleep(time.Millisecond)
			}
		}
		h.mu.Lock()
		h.lanClaimed = in.Gate.Claim(core.TransportLAN)
		h.mu.Unlock()
		return lanpair.ResponderResult{}, errors.New("claimed")
	default:
		<-ctx.Done()
		return lanpair.ResponderResult{}, ctx.Err()
	}
}

// complete computes the SAS pair, scripts the strict confirm prompt and advances the fake server by mode. h.mu must be held.
func complete(h *joinHarness) {
	enc, errE := core.DecodeBase64(h.enroll.EncPub)
	sign, errS := core.DecodeBase64(h.enroll.SignPub)
	bundle, errB := core.PKBundle(enc, sign)
	tb, errT := core.TransportByte(h.transport)
	sas6, confirm6, errA := core.EnrollSASv2(tb, bundle, h.rN, h.nonceM, devKeys(h.t, h.fx.devices["m1"]).SigningPublic, h.fx.ts.VaultID, "cer9")
	if errE != nil || errS != nil || errB != nil || errT != nil || errA != nil {
		h.t.Errorf("complete setup: %v %v %v %v %v", errE, errS, errB, errT, errA)
		return
	}
	h.sas6, h.confirm6 = sas6, confirm6
	h.p.mu.Lock()
	if h.confirmMode == "sas" {
		h.p.texts = append(h.p.texts, sas6, confirm6)
	} else if h.confirmMode == "interrupt" {
		wrong := "000000"
		if wrong == confirm6 {
			wrong = "111111"
		}
		h.p.texts = append(h.p.texts, wrong, wrong)
	} else if h.wrongConfirm {
		wrong := "000000"
		if wrong == confirm6 {
			wrong = "111111"
		}
		h.p.texts = append(h.p.texts, wrong, wrong, wrong)
	} else {
		h.p.texts = append(h.p.texts, confirm6[:3]+" "+confirm6[3:])
	}
	h.p.mu.Unlock()
	switch h.mode {
	case "ok":
		h.s.mu.Lock()
		addEnroll2For(h.t, h.fx, enc, sign, h.rN, h.nonceM, h.transport)
		h.s.mu.Unlock()
		h.state = "proposed"
		h.doneAfter = 2
	case "othernonce":
		n2 := bytes.Repeat([]byte{0x44}, 16)
		h.s.mu.Lock()
		addEnroll2For(h.t, h.fx, enc, sign, h.rN, n2, h.transport)
		h.s.mu.Unlock()
		h.state = "proposed"
		h.doneAfter = 2
	case "wrongtransport":
		other := "relay"
		if h.transport == "relay" {
			other = "lan"
		}
		h.s.mu.Lock()
		addEnroll2For(h.t, h.fx, enc, sign, h.rN, h.nonceM, other)
		h.s.mu.Unlock()
		h.state = "proposed"
		h.doneAfter = 2
	case "noentry":
		h.state = "proposed"
		h.doneAfter = 2
	case "abort":
		h.state = "aborted"
	}
}

// addEnroll2For appends a valid enroll2 log entry for machine n1 with the given keys, nonce and transport.
func addEnroll2For(t *testing.T, fx *vaultFixture, enc, sign, rN, nonceM []byte, transport string) {
	t.Helper()
	bundle, err := core.PKBundle(enc, sign)
	if err != nil {
		t.Fatal(err)
	}
	commit, err := core.EnrollCommit(bundle, rN)
	if err != nil {
		t.Fatal(err)
	}
	tb, err := core.TransportByte(transport)
	if err != nil {
		t.Fatal(err)
	}
	sas6, _, err := core.EnrollSASv2(tb, bundle, rN, nonceM, devKeys(t, fx.devices["m1"]).SigningPublic, fx.ts.VaultID, "cer9")
	if err != nil {
		t.Fatal(err)
	}
	words, err := core.MachineWords(enc, sign)
	if err != nil {
		t.Fatal(err)
	}
	text := fx.canonical(core.ApprovalHeader, map[string]string{
		"kind":          "enroll2",
		"vault":         fx.ts.VaultID,
		"rp":            fxRP,
		"ceremony":      "cer9",
		"machine":       "n1",
		"name-sha256":   nameSHA256("newmac"),
		"enc-pub":       core.EncodeBase64(enc),
		"sign-pub":      core.EncodeBase64(sign),
		"machine-words": core.JoinWords(words),
		"commit":        hex.EncodeToString(commit),
		"nonce-m":       core.EncodeBase64(nonceM),
		"transport":     transport,
		"verifier":      "m1",
		"issued":        strconv.FormatInt(fxNowMS, 10),
		"expires":       strconv.FormatInt(fxNowMS+600000, 10),
	})
	preimage, err := core.EnrollChallengePreimage(text, sas6)
	if err != nil {
		t.Fatal(err)
	}
	a := fx.assert(preimage)
	fx.add(core.LogEntry{Type: "enroll", Text: text, Approval: &a, Extra: core.EncodeBase64(rN)}, "m1")
}

// run executes setupJoin against the harness and returns captured output and error.
func (h *joinHarness) run(strict bool) (string, error) {
	var out bytes.Buffer
	deps, _ := testSetupDeps(h.t.TempDir())
	err := setupJoin(context.Background(), h.dir, h.s.url(), "newmac", strict, h.ceremonyID, &out, deps, h.p)
	return out.String(), err
}

// trustSaved reports whether trust.json exists in dir.
func trustSaved(dir string) bool {
	_, err := os.Stat(filepath.Join(dir, "trust.json"))
	return err == nil
}
