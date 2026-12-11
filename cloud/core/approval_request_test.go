package core

import (
	"strings"
	"testing"
)

func TestApprovalTextMatchesLocalRequest(t *testing.T) {
	values := map[string]string{"kind": "grant", "vault": strings.Repeat("a", 64), "rp": "app.example.com", "target": "machine1", "target-fp": strings.Repeat("e", 16), "target-words": "acid-acorn-acre-yolk", "items": "a=alpha,b=beta", "lasts": "until-revoked", "issued": "2", "nonce": strings.Repeat("A", 22)}
	text, err := BuildCanonical(ApprovalHeader, values)
	if err != nil {
		t.Fatal(err)
	}
	request := LocalApprovalRequest{Kind: "grant", TargetID: "machine1", Items: [][2]string{{"b", "beta"}, {"a", "alpha"}}}
	if !ApprovalTextMatchesLocalRequest(text, request) {
		t.Fatal("reordered local items should match")
	}
	for _, tc := range []struct {
		name string
		req  LocalApprovalRequest
	}{
		{"target", LocalApprovalRequest{Kind: "grant", TargetID: "other", Items: request.Items}},
		{"kind", LocalApprovalRequest{Kind: "revoke-machine", TargetID: "machine1"}},
		{"id with labels", LocalApprovalRequest{Kind: "grant", TargetID: "machine1", Labels: []string{"alpha", "beta"}, Items: [][2]string{{"c", "beta"}, {"a", "alpha"}}}},
		{"item id", LocalApprovalRequest{Kind: "grant", TargetID: "machine1", Items: [][2]string{{"c", "beta"}, {"a", "alpha"}}}},
		{"item label", LocalApprovalRequest{Kind: "grant", TargetID: "machine1", Items: [][2]string{{"b", "changed"}, {"a", "alpha"}}}},
		{"missing item", LocalApprovalRequest{Kind: "grant", TargetID: "machine1", Items: [][2]string{{"a", "alpha"}}}},
		{"duplicate item", LocalApprovalRequest{Kind: "grant", TargetID: "machine1", Items: [][2]string{{"a", "alpha"}, {"a", "alpha"}}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if ApprovalTextMatchesLocalRequest(text, tc.req) {
				t.Fatal("mismatched request accepted")
			}
		})
	}
	if ApprovalTextMatchesLocalRequest(text+"extra", request) {
		t.Fatal("malformed text accepted")
	}
}

func TestApprovalTextMatchesLocalRequestRevokeMachine(t *testing.T) {
	values := map[string]string{"kind": "revoke-machine", "vault": strings.Repeat("a", 64), "rp": "app.example.com", "target": "machine1", "target-fp": strings.Repeat("e", 16), "target-words": "acid-acorn-acre-yolk", "issued": "2", "nonce": strings.Repeat("A", 22)}
	text, err := BuildCanonical(ApprovalHeader, values)
	if err != nil {
		t.Fatal(err)
	}
	if !ApprovalTextMatchesLocalRequest(text, LocalApprovalRequest{Kind: "revoke-machine", TargetID: "machine1"}) {
		t.Fatal("matching removal rejected")
	}
	if ApprovalTextMatchesLocalRequest(text, LocalApprovalRequest{Kind: "revoke-machine", TargetID: "machine2"}) || ApprovalTextMatchesLocalRequest(text, LocalApprovalRequest{Kind: "revoke-machine", TargetID: "machine1", Items: [][2]string{{"a", "alpha"}}}) {
		t.Fatal("mismatched removal accepted")
	}
}

func TestApprovalTextV2AndLegacy(t *testing.T) {
	for _, kind := range []string{"grant", "revoke-machine"} {
		values := map[string]string{"kind": kind, "vault": strings.Repeat("a", 64), "rp": "example.com", "target": "machine1", "target-fp": "0123456789abcdef", "target-words": "clean-lair-same-sedan", "issued": "1", "nonce": "AAAAAAAAAAAAAAAAAAAAAA"}
		if kind == "grant" {
			values["items"] = "a=alpha"
			values["lasts"] = "until-revoked"
		}
		legacy, err := BuildCanonical(ApprovalHeader, values)
		if err != nil {
			t.Fatal(err)
		}
		_, oldFields, err := ParseCanonical(legacy)
		if err != nil || oldFields["requested_by"] != "" {
			t.Fatalf("legacy: %v", err)
		}
		values["requested_by"] = "machine2"
		text, err := BuildCanonical(ApprovalHeaderV2, values)
		if err != nil {
			t.Fatal(err)
		}
		header, fields, err := ParseCanonical(text)
		if err != nil || header != ApprovalHeaderV2 || fields["requested_by"] != "machine2" {
			t.Fatalf("v2: %v", err)
		}
		req := LocalApprovalRequest{Kind: kind, TargetID: "machine1"}
		if kind == "grant" {
			req.Items = [][2]string{{"a", "alpha"}}
		}
		if !ApprovalTextMatchesLocalRequest(text, req) || !ApprovalTextMatchesLocalRequest(legacy, req) {
			t.Fatal("valid approval did not match local request")
		}
		if !strings.Contains(text, "requested_by: machine2\n") {
			t.Fatal(text)
		}
		values["requested_by"] = "web:abc12345"
		if _, err := BuildCanonical(ApprovalHeaderV2, values); err != nil {
			t.Fatal(err)
		}
		values["requested_by"] = "invalid:requester"
		if _, err := BuildCanonical(ApprovalHeaderV2, values); err == nil {
			t.Fatal("invalid requester accepted")
		}
	}
}
