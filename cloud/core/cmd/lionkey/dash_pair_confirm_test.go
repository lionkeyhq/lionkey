package main

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	core "lionkey.com.tw/core"
)

type blockingConfirmPrompter struct {
	*fakePrompter
	shown   chan string
	release chan struct{}
	done    chan struct{}
}

func (p *blockingConfirmPrompter) Show(ctx context.Context, title, text, button string) error {
	p.shown <- text
	<-p.release
	close(p.done)
	return nil
}

func TestDashPairConfirmLifecycleAndNoSAS(t *testing.T) {
	h := newMHarness(t, true, true)
	p := &blockingConfirmPrompter{fakePrompter: h.p, shown: make(chan string, 1), release: make(chan struct{}), done: make(chan struct{})}
	d := dashDepsForMachine(h.dir, h.dev, "", p)
	state := func() []byte {
		t.Helper()
		v, err := d.State(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	before := state()
	deps, _ := testSetupDeps(t.TempDir())
	var out strings.Builder
	if err := addComputer(context.Background(), h.dir, h.dev, "", p, &out, deps); err != nil {
		t.Fatal(err)
	}
	var shown string
	select {
	case shown = <-p.shown:
	case <-time.After(2 * time.Second):
		t.Fatal("confirm dialog not shown")
	}
	h.mu.Lock()
	enc, _ := core.DecodeBase64(h.n.EncryptionPublic)
	sign, _ := core.DecodeBase64(h.n.SigningPublic)
	bundle, err := core.PKBundle(enc, sign)
	if err != nil {
		h.mu.Unlock()
		t.Fatal(err)
	}
	nonce, _ := core.DecodeBase64(h.nonceM)
	verifier, _ := core.DecodeBase64(h.dev.SigningPublic)
	sas, confirm, err := core.EnrollSASv2(core.TransportRelay, bundle, h.rN, nonce, verifier, h.fx.ts.VaultID, "cer5")
	h.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	if shown != fmt.Sprintf(T_E8_M_CONFIRM, confirm[:3]+" "+confirm[3:]) {
		t.Fatal("native confirmation mismatch")
	}
	during := state()
	close(p.release)
	<-p.done
	after := state()
	for _, b := range [][]byte{before, during, after} {
		for _, code := range []string{sas, confirm, sas[:3] + " " + sas[3:], confirm[:3] + " " + confirm[3:]} {
			if strings.Contains(string(b), code) {
				t.Fatal("dashboard state contains a pairing code")
			}
		}
	}
}

func TestDashUIOmitsPairConfirm(t *testing.T) {
	js := readUIFile(t, "static/app.js")
	for _, s := range []string{"S.pairing.confirm", "S.pairing.confirm_text"} {
		if strings.Contains(js, s) {
			t.Errorf("app.js contains %s", s)
		}
	}
}
