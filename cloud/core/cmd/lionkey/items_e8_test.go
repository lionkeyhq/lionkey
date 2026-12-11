package main

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"testing"

	core "lionkey.com.tw/core"
	"lionkey.com.tw/core/client"
)

// g14Snap builds a machineSnapshotV3 for machine id on the fake server.
func g14Snap(t *testing.T, s *fakeV3, fx *vaultFixture, id string, items map[string]client.MachineItemV3, authors map[string]string) *machineSnapshotV3 {
	dir, d := installMember(t, s, id)
	c, err := newV3Client(d, s.url())
	if err != nil {
		t.Fatal(err)
	}
	st := client.NewEnrollmentState("", false)
	st.ItemAuthors = authors
	st.AIAllowed = map[string]bool{}
	for k := range items {
		st.AIAllowed[k] = true
	}
	return &machineSnapshotV3{dir: dir, device: d, httpClient: c, state: st, trust: fx.ts, items: items, labels: effectiveLabelsV3(fx.ts, st, items)}
}

// g14Row builds a granted item row for m2 with an approval naming the given label.
func g14Row(t *testing.T, fx *vaultFixture, label string, now int64) client.MachineItemV3 {
	ap := approvalRecord(fx, "i1", fx.grantText("m2", [][2]string{{"i1", label}}, now-1000))
	return fxItem(t, fx, "m1", "m2", "m1", "i1", "1", "openai:api", nil, ap)
}

// TestRenameKeepsPinnedGrantValid checks that a valid grant stays valid across an author relabel.
func TestRenameKeepsPinnedGrantValid(t *testing.T) {
	fx, me, state, now := v3Setup(t)
	row := g14Row(t, fx, "openai:api", now)
	relabelEntry(fx, "m1", "i1", "openai:api", "openai:work")
	sync := client.MachineSyncResponseV3{Items: []client.MachineItemV3{row}}
	items, needs, err := verifyMachineItemsV3(fx.ts, me, sync, &state, fakeVerifier{}, now)
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 1 || len(needs) != 0 {
		t.Fatalf("items=%d needs=%d, want 1/0", len(items), len(needs))
	}
	row2 := g14Row(t, fx, "openai:work", now)
	state2 := client.State{}
	items2, needs2, err := verifyMachineItemsV3(fx.ts, me, client.MachineSyncResponseV3{Items: []client.MachineItemV3{row2}}, &state2, fakeVerifier{}, now)
	if err != nil {
		t.Fatal(err)
	}
	if len(items2) != 1 || len(needs2) != 0 {
		t.Fatalf("new-label row: items=%d needs=%d, want 1/0", len(items2), len(needs2))
	}
	labels := effectiveLabelsV3(fx.ts, state, items)
	if labels["i1"] != "openai:work" {
		t.Fatalf("label = %q, want openai:work", labels["i1"])
	}
	if it, ok, err := findItemByLabelV3(items, labels, "openai:work"); !ok || err != nil || it.ItemID != "i1" {
		t.Fatalf("find new label: ok=%v err=%v id=%q", ok, err, it.ItemID)
	}
	if _, ok, err := findItemByLabelV3(items, labels, "openai:api"); ok || err != nil {
		t.Fatalf("old label: ok=%v err=%v, want false/nil", ok, err)
	}
}

// TestSnapshotLabelChainNonAuthorIgnored checks that a non-author relabel is ignored.
func TestSnapshotLabelChainNonAuthorIgnored(t *testing.T) {
	fx, me, _, now := v3Setup(t)
	relabelEntry(fx, "m2", "i1", "openai:api", "x:y")
	row := g14Row(t, fx, "x:y", now)
	state := client.State{}
	items, needs, err := verifyMachineItemsV3(fx.ts, me, client.MachineSyncResponseV3{Items: []client.MachineItemV3{row}}, &state, fakeVerifier{}, now)
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 0 {
		t.Fatalf("items=%d, want 0", len(items))
	}
	if needs["i1"] != "openai:api" {
		t.Fatalf("needs[i1] = %q, want openai:api", needs["i1"])
	}
	if labels := effectiveLabelsV3(fx.ts, state, map[string]client.MachineItemV3{"i1": row}); labels["i1"] != "openai:api" {
		t.Fatalf("label = %q, want openai:api", labels["i1"])
	}
}

// TestSnapshotLabelChainUnrelatedRefused checks that an unrelated label is refused.
func TestSnapshotLabelChainUnrelatedRefused(t *testing.T) {
	fx, me, _, now := v3Setup(t)
	relabelEntry(fx, "m1", "i1", "openai:api", "openai:work")
	row := g14Row(t, fx, "anthropic:api", now)
	state := client.State{}
	items, needs, err := verifyMachineItemsV3(fx.ts, me, client.MachineSyncResponseV3{Items: []client.MachineItemV3{row}}, &state, fakeVerifier{}, now)
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 0 {
		t.Fatalf("items=%d, want 0", len(items))
	}
	if needs["i1"] != "openai:api" {
		t.Fatalf("needs[i1] = %q, want openai:api", needs["i1"])
	}
}

// TestFindItemAmbiguous checks the ambiguous-label error and the nil-labels fallback.
func TestFindItemAmbiguous(t *testing.T) {
	items := map[string]client.MachineItemV3{
		"i1": {ItemID: "i1", Version: "1", Label: "a:b", ItemSignedBy: "m1"},
		"i2": {ItemID: "i2", Version: "1", Label: "c:d", ItemSignedBy: "m1"},
	}
	labels := map[string]string{"i1": "x:y", "i2": "x:y"}
	_, ok, err := findItemByLabelV3(items, labels, "x:y")
	if ok || !errors.Is(err, errLabelAmbiguous) {
		t.Fatalf("ok=%v err=%v, want false errLabelAmbiguous", ok, err)
	}
	it, ok, err := findItemByLabelV3(items, nil, "a:b")
	if !ok || err != nil || it.ItemID != "i1" {
		t.Fatalf("nil labels: ok=%v err=%v id=%q", ok, err, it.ItemID)
	}
}

// TestDeleteItemNonAuthorRefusedLocally checks that a non-author gets a local refusal before any HTTP.
func TestDeleteItemNonAuthorRefusedLocally(t *testing.T) {
	fx, _, _, _ := v3Setup(t)
	s := newFakeV3(t, fx)
	items := map[string]client.MachineItemV3{"i1": {ItemID: "i1", Version: "1", Label: "openai:api", ItemSignedBy: "m1"}}
	snap := g14Snap(t, s, fx, "m2", items, map[string]string{"i1": "m1"})
	var na *notAuthorError
	if err := deleteItem(context.Background(), snap, "i1"); !errors.As(err, &na) {
		t.Fatalf("delete err = %v, want *notAuthorError", err)
	}
	if s.count("POST /v3/items/i1/delete") != 0 {
		t.Fatal("delete request was made for non-author")
	}
	if err := renameItem(context.Background(), snap, "i1", "new:name"); !errors.As(err, &na) {
		t.Fatalf("rename err = %v, want *notAuthorError", err)
	}
	if s.count("POST /v3/log") != 0 {
		t.Fatal("log request was made for non-author rename")
	}
}

// TestDeleteItemAuthorPostsSignedTombstone checks the author's signed tombstone POST.
func TestDeleteItemAuthorPostsSignedTombstone(t *testing.T) {
	fx, _, _, _ := v3Setup(t)
	s := newFakeV3(t, fx)
	s.handle("POST /v3/items/i1/delete", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, map[string]bool{"ok": true})
	})
	items := map[string]client.MachineItemV3{"i1": {ItemID: "i1", Version: "3", Label: "openai:api", ItemSignedBy: "m1"}}
	snap := g14Snap(t, s, fx, "m1", items, map[string]string{"i1": "m1"})
	if err := deleteItem(context.Background(), snap, "i1"); err != nil {
		t.Fatal(err)
	}
	if s.count("POST /v3/items/i1/delete") != 1 {
		t.Fatal("delete request not sent exactly once")
	}
	var body struct {
		Version string `json:"version"`
		Sig     string `json:"sig"`
	}
	if err := json.Unmarshal(s.body("POST /v3/items/i1/delete", 0), &body); err != nil {
		t.Fatal(err)
	}
	if body.Version != "3" {
		t.Fatalf("version = %q, want 3", body.Version)
	}
	msg := "lionkey-delete-item-v1\ni1\n3\n"
	sig, err := core.DecodeBase64(body.Sig)
	if err != nil || !ed25519.Verify(devKeys(t, fx.devices["m1"]).SigningPublic, []byte(msg), sig) {
		t.Fatal("tombstone signature does not verify")
	}
	if _, ok := snap.items["i1"]; ok {
		t.Fatal("i1 still in snap.items")
	}
	if snap.state.AIAllowed["i1"] {
		t.Fatal("i1 still AIAllowed")
	}
}

// TestRemoveHereNonAuthorOnly checks that removeItemHere works only for non-authors.
func TestRemoveHereNonAuthorOnly(t *testing.T) {
	fx, _, _, _ := v3Setup(t)
	s := newFakeV3(t, fx)
	s.handle("POST /v3/grants/remove", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, map[string]bool{"ok": true})
	})
	items := map[string]client.MachineItemV3{
		"i1": {ItemID: "i1", Version: "1", Label: "openai:api", ItemSignedBy: "m1"},
		"i2": {ItemID: "i2", Version: "1", Label: "a:b", ItemSignedBy: "m2"},
	}
	snap := g14Snap(t, s, fx, "m2", items, map[string]string{"i1": "m1", "i2": "m2"})
	if err := removeItemHere(context.Background(), snap, "i1"); err != nil {
		t.Fatal(err)
	}
	if s.count("POST /v3/grants/remove") != 1 {
		t.Fatal("grants/remove not sent once")
	}
	var body struct {
		ItemID string `json:"item_id"`
	}
	if err := json.Unmarshal(s.body("POST /v3/grants/remove", 0), &body); err != nil {
		t.Fatal(err)
	}
	if body.ItemID != "i1" {
		t.Fatalf("item_id = %q, want i1", body.ItemID)
	}
	if _, ok := snap.state.AIAllowed["i1"]; ok {
		t.Fatal("i1 still AIAllowed after removeItemHere")
	}
	if err := removeItemHere(context.Background(), snap, "i2"); err == nil {
		t.Fatal("removeItemHere on own item: want error")
	}
	if s.count("POST /v3/grants/remove") != 1 {
		t.Fatal("extra grants/remove request made")
	}
}

// g14Tomb builds a tombstone signed by the given machine over the given signed version.
func g14Tomb(t *testing.T, fx *vaultFixture, by, id, ver, signedVer string) client.DeletedItemV3 {
	k := devKeys(t, fx.devices[by])
	msg := "lionkey-delete-item-v1\n" + id + "\n" + signedVer + "\n"
	return client.DeletedItemV3{ItemID: id, DeletedBy: by, Version: ver, Sig: core.EncodeBase64(ed25519.Sign(k.SigningPrivate, []byte(msg)))}
}

// TestApplyTombstoneRemovesAIAllowed checks tombstone validation and state cleanup.
func TestApplyTombstoneRemovesAIAllowed(t *testing.T) {
	fx, _, _, _ := v3Setup(t)
	items := map[string]client.MachineItemV3{
		"i1": {ItemID: "i1", Version: "1", Label: "openai:api", ItemSignedBy: "m1"},
		"i2": {ItemID: "i2", Version: "1", Label: "a:b", ItemSignedBy: "m1"},
	}
	state := client.State{
		ItemAuthors: map[string]string{"i1": "m1", "i2": "m1"},
		AIAllowed:   map[string]bool{"i1": true, "i2": true},
		GrantPins:   map[string]string{"i1": "pin1", "i2": "pin2"},
	}
	pending := map[string]string{"i1": "openai:api", "i2": "a:b"}
	applyTombstonesV3(fx.ts, &state, items, []client.DeletedItemV3{g14Tomb(t, fx, "m1", "i1", "1", "1")}, pending)
	if _, ok := pending["i1"]; ok {
		t.Fatal("deleted item still awaits approval")
	}
	if _, ok := items["i1"]; ok {
		t.Fatal("i1 not removed by valid tombstone")
	}
	if state.AIAllowed["i1"] {
		t.Fatal("i1 still AIAllowed after valid tombstone")
	}
	if _, ok := state.GrantPins["i1"]; ok {
		t.Fatal("i1 GrantPin not removed")
	}
	if _, ok := items["i2"]; !ok {
		t.Fatal("i2 lost before further checks")
	}
	applyTombstonesV3(fx.ts, &state, items, []client.DeletedItemV3{g14Tomb(t, fx, "m2", "i2", "1", "1")}, pending)
	if _, ok := pending["i2"]; !ok {
		t.Fatal("invalid tombstone removed pending item")
	}
	if _, ok := items["i2"]; !ok {
		t.Fatal("i2 removed by wrong signer tombstone")
	}
	if !state.AIAllowed["i2"] {
		t.Fatal("i2 AIAllowed cleared by wrong signer tombstone")
	}
	applyTombstonesV3(fx.ts, &state, items, []client.DeletedItemV3{g14Tomb(t, fx, "m1", "i2", "1", "9")})
	if _, ok := items["i2"]; !ok {
		t.Fatal("i2 removed by mismatched-signature tombstone")
	}
	if !state.AIAllowed["i2"] {
		t.Fatal("i2 AIAllowed cleared by mismatched-signature tombstone")
	}
}

// TestRenameItemAppendsRelabel checks that the author's rename posts a relabel log entry.
func TestRenameItemAppendsRelabel(t *testing.T) {
	fx, _, _, _ := v3Setup(t)
	s := newFakeV3(t, fx)
	items := map[string]client.MachineItemV3{"i1": {ItemID: "i1", Version: "1", Label: "openai:api", ItemSignedBy: "m1"}}
	snap := g14Snap(t, s, fx, "m1", items, map[string]string{"i1": "m1"})
	setNow(t, fxNowMS+60000)
	if err := renameItem(context.Background(), snap, "i1", "openai:work"); err != nil {
		t.Fatal(err)
	}
	if s.count("POST /v3/log") != 1 {
		t.Fatalf("log requests = %d, want 1", s.count("POST /v3/log"))
	}
	last := fx.entries[len(fx.entries)-1]
	if last.Type != "relabel" {
		t.Fatalf("entry type = %q, want relabel", last.Type)
	}
	if !strings.Contains(last.Text, "from: openai:api\n") || !strings.Contains(last.Text, "to: openai:work\n") {
		t.Fatalf("entry text missing relabel fields: %q", last.Text)
	}
	if snap.labels["i1"] != "openai:work" {
		t.Fatalf("snap.labels[i1] = %q, want openai:work", snap.labels["i1"])
	}
	if err := renameItem(context.Background(), snap, "i1", "openai:work"); err == nil {
		t.Fatal("re-renaming to same label: want error")
	}
	if s.count("POST /v3/log") != 1 {
		t.Fatalf("log requests = %d after repeat, want 1", s.count("POST /v3/log"))
	}
}

// relabelEntry appends a relabel entry for item signed by signer to the fixture log.
func relabelEntry(fx *vaultFixture, signer, item, from, to string) core.LogEntry {
	text := fx.canonical("lionkey-relabel-v1", map[string]string{"vault": fx.ts.VaultID, "item": item, "from": from, "to": to, "machine": signer, "issued": strconv.FormatInt(fxNowMS, 10)})
	return fx.add(core.LogEntry{Type: "relabel", Text: text}, signer)
}
