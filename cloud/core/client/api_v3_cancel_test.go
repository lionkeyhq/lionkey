package client

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
)

type bodyRecorder struct {
	mu     sync.Mutex
	bodies [][]byte
}

func (r *bodyRecorder) add(b []byte) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.bodies = append(r.bodies, append([]byte(nil), b...))
}

func (r *bodyRecorder) snapshot() [][]byte {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([][]byte, len(r.bodies))
	copy(out, r.bodies)
	return out
}

func approvalTestServer(t *testing.T, rec *bodyRecorder) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		var body []byte
		if req.Body != nil {
			b, err := io.ReadAll(req.Body)
			if err == nil {
				body = b
			}
		}
		rec.add(body)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"approval_id":"a1","url":"https://app.test/#/a/a1"}`))
	}))
}

func TestRequestApprovalCancelRecover(t *testing.T) {
	ctx := context.Background()
	var rec bodyRecorder
	s := approvalTestServer(t, &rec)
	defer s.Close()
	device := v3TestDevice(t)
	device.API = s.URL
	c := v3Client(t, s.URL, &device)

	resp, err := c.RequestApproval(ctx, ApprovalRequestV3{Kind: "cancel-recover", RecoverSeq: 7})
	if err != nil {
		t.Fatalf("RequestApproval: %v", err)
	}
	if resp.ApprovalID != "a1" || resp.URL != "https://app.test/#/a/a1" {
		t.Fatalf("response = %+v", resp)
	}
	bodies := rec.snapshot()
	if len(bodies) != 1 {
		t.Fatalf("server saw %d requests, want 1", len(bodies))
	}
	var m map[string]any
	if err := json.Unmarshal(bodies[0], &m); err != nil {
		t.Fatalf("decode body: %v", err)
	}
	if len(m) != 2 {
		t.Fatalf("body has %d keys (%v), want 2", len(m), m)
	}
	if m["kind"] != "cancel-recover" {
		t.Fatalf("kind = %v, want cancel-recover", m["kind"])
	}
	if seq, ok := m["recover_seq"].(float64); !ok || seq != 7 {
		t.Fatalf("recover_seq = %v (%T), want 7", m["recover_seq"], m["recover_seq"])
	}

	if _, err := c.RequestCancelRecover(ctx, 7); err != nil {
		t.Fatalf("RequestCancelRecover: %v", err)
	}
	bodies = rec.snapshot()
	if len(bodies) != 2 {
		t.Fatalf("server saw %d requests, want 2", len(bodies))
	}
	if string(bodies[0]) != string(bodies[1]) {
		t.Fatalf("RequestCancelRecover body differs: %q vs %q", bodies[0], bodies[1])
	}
}

func TestRequestApprovalCancelRecoverValidation(t *testing.T) {
	ctx := context.Background()
	var rec bodyRecorder
	s := approvalTestServer(t, &rec)
	defer s.Close()
	device := v3TestDevice(t)
	device.API = s.URL
	c := v3Client(t, s.URL, &device)

	bad := []ApprovalRequestV3{
		{Kind: "cancel-recover"},
		{Kind: "cancel-recover", RecoverSeq: 7, Label: "x"},
		{Kind: "cancel-recover", RecoverSeq: 7, TargetID: "t"},
		{Kind: "cancel-recover", RecoverSeq: 7, Reason: "r"},
		{Kind: "grant", Label: "openai:api", RecoverSeq: 3},
		{Kind: "revoke-machine", TargetID: "t", RecoverSeq: 3},
	}
	for _, req := range bad {
		_, err := c.RequestApproval(ctx, req)
		if err == nil {
			t.Fatalf("RequestApproval(%+v) succeeded, want error", req)
		}
	}
	if got := len(rec.snapshot()); got != 0 {
		t.Fatalf("server saw %d requests, want 0", got)
	}
}

func TestRequestApprovalGrantHasNoRecoverSeq(t *testing.T) {
	ctx := context.Background()
	var rec bodyRecorder
	s := approvalTestServer(t, &rec)
	defer s.Close()
	device := v3TestDevice(t)
	device.API = s.URL
	c := v3Client(t, s.URL, &device)

	if _, err := c.RequestApproval(ctx, ApprovalRequestV3{Kind: "grant", Label: "openai:api"}); err != nil {
		t.Fatalf("RequestApproval: %v", err)
	}
	bodies := rec.snapshot()
	if len(bodies) != 1 {
		t.Fatalf("server saw %d requests, want 1", len(bodies))
	}
	var m map[string]any
	if err := json.Unmarshal(bodies[0], &m); err != nil {
		t.Fatalf("decode body: %v", err)
	}
	if _, ok := m["recover_seq"]; ok {
		t.Fatalf("grant body has recover_seq: %v", m)
	}
}
