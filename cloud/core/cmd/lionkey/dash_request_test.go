package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"testing"

	"lionkey.com.tw/core/client"
)

func TestDashGrantUsesMachineSignedRequest(t *testing.T) {
	fx, _, _, now := v3Setup(t)
	s := newFakeV3(t, fx)
	dir, dev := installMember(t, s, "m2")
	setNow(t, now)
	s.sync.Items = []client.MachineItemV3{fxItem(t, fx, "m1", "m2", "m1", "i1", "1", "openai:api", []byte("secret"), nil)}
	// The dashboard must use its own wired identity, not reload the process default.
	t.Setenv("LIONKEY_HOME", t.TempDir())
	s.handle("POST /v3/requests", func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if r.Header.Get("X-LK-Device") != dev.DeviceID || !verifySignedRequest(t, r, body, dev.SigningPublic) {
			t.Error("request was not signed by the dashboard machine")
		}
		var req client.ApprovalRequestV3
		if err := json.Unmarshal(body, &req); err != nil || req.Kind != "grant" || req.Label != "openai:api" || req.Reason != "dashboard" {
			t.Errorf("unexpected request: %s", body)
		}
		writeJSON(w, map[string]string{"approval_id": "appr1", "url": "https://app.test/#/a/appr1"})
	})
	d := dashDepsForMachine(dir, dev, s.url(), nil)
	url, err := d.RequestAI(context.Background(), "i1")
	if err != nil || url != "https://app.test/#/a/appr1" {
		t.Fatalf("RequestAI = %q, %v", url, err)
	}
	if s.count("POST /v3/requests") != 1 {
		t.Fatal("expected one machine request")
	}
}
