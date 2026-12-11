package main

import (
	"testing"

	"lionkey.com.tw/core/client"
)

// TestAgentGrantAcceptsRenamedLabel checks executeGrant accepts a grant naming the author's renamed label (G14)
// and still rejects an unrelated label.
func TestAgentGrantAcceptsRenamedLabel(t *testing.T) {
	fx, s, dir, dev, now := agentSetup(t)
	relabelEntry(fx, "m1", "i1", "openai:api", "openai:work")
	s.duties.Approvals = []client.DutyApprovalV3{dutyFor(fx, "appr1", "grant", fx.grantText("m1", [][2]string{{"i1", "openai:work"}}, now-1000))}
	runAgentPass(t, dir, dev, now, nil)
	wantReport(t, s, "done", "")
	st, err := client.NewFileStateStore(dir).Load()
	if err != nil {
		t.Fatal(err)
	}
	if !st.AIAllowed["i1"] {
		t.Fatal("grant naming the renamed label was not executed")
	}

	fx2, s2, dir2, dev2, now2 := agentSetup(t)
	relabelEntry(fx2, "m1", "i1", "openai:api", "openai:work")
	s2.duties.Approvals = []client.DutyApprovalV3{dutyFor(fx2, "appr2", "grant", fx2.grantText("m1", [][2]string{{"i1", "anthropic:api"}}, now2-1000))}
	runAgentPass(t, dir2, dev2, now2, nil)
	wantReport(t, s2, "rejected", "label")
}
