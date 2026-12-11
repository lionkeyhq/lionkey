package client

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	core "lionkey.com.tw/core"
)

func TestStateMergeKeepsAIAllowedAndGrantPins(t *testing.T) {
	dir := trustDir(t)
	store := NewFileStateStore(dir)
	s := NewEnrollmentState("", true)
	s.AIAllowed = map[string]bool{"item1": true}
	s.GrantPins = map[string]string{"item1": "ap1"}
	s.ItemAuthors = map[string]string{"item1": "m1"}
	s.NotifiedRecoveries = []uint64{3}
	if err := store.Save(s); err != nil {
		t.Fatalf("initial save: %v", err)
	}
	if err := store.Save(NewEnrollmentState("", true)); err != nil {
		t.Fatalf("stale nil save: %v", err)
	}
	got, err := store.Load()
	if err != nil {
		t.Fatalf("load after stale save: %v", err)
	}
	if !got.AIAllowed["item1"] {
		t.Fatalf("AIAllowed not kept: %v", got.AIAllowed)
	}
	if got.GrantPins["item1"] != "ap1" {
		t.Fatalf("GrantPins not kept: %v", got.GrantPins)
	}
	if got.ItemAuthors["item1"] != "m1" {
		t.Fatalf("ItemAuthors not kept: %v", got.ItemAuthors)
	}
	if len(got.NotifiedRecoveries) != 1 || got.NotifiedRecoveries[0] != 3 {
		t.Fatalf("NotifiedRecoveries not kept: %v", got.NotifiedRecoveries)
	}
	clear := NewEnrollmentState("", true)
	clear.AIAllowed = map[string]bool{}
	if err := store.Save(clear); err != nil {
		t.Fatalf("clearing save: %v", err)
	}
	got, err = store.Load()
	if err != nil {
		t.Fatalf("load after clearing save: %v", err)
	}
	if len(got.AIAllowed) != 0 {
		t.Fatalf("AIAllowed should be cleared: %v", got.AIAllowed)
	}
	if got.GrantPins["item1"] != "ap1" {
		t.Fatalf("GrantPins should be kept: %v", got.GrantPins)
	}
}

func TestStateMergeClearsCeremonyWithEmptyID(t *testing.T) {
	dir := trustDir(t)
	store := NewFileStateStore(dir)
	s := NewEnrollmentState("", true)
	s.Ceremony = &PendingCeremony{ID: "cer1", ArmedUntil: 5}
	s.Join = &PendingJoin{CeremonyID: "cer2", RN: core.EncodeBase64(bytes.Repeat([]byte{1}, 32))}
	if err := store.Save(s); err != nil {
		t.Fatalf("initial save: %v", err)
	}
	if err := store.Save(NewEnrollmentState("", true)); err != nil {
		t.Fatalf("stale nil save: %v", err)
	}
	got, err := store.Load()
	if err != nil {
		t.Fatalf("load after stale save: %v", err)
	}
	if got.Ceremony == nil || got.Ceremony.ID != "cer1" {
		t.Fatalf("Ceremony should be kept: %+v", got.Ceremony)
	}
	if got.Join == nil || got.Join.CeremonyID != "cer2" {
		t.Fatalf("Join should be kept: %+v", got.Join)
	}
	clearCer := NewEnrollmentState("", true)
	clearCer.Ceremony = &PendingCeremony{}
	if err := store.Save(clearCer); err != nil {
		t.Fatalf("clear Ceremony save: %v", err)
	}
	got, err = store.Load()
	if err != nil {
		t.Fatalf("load after clear Ceremony: %v", err)
	}
	if got.Ceremony != nil {
		t.Fatalf("Ceremony should be cleared: %+v", got.Ceremony)
	}
	if got.Join == nil || got.Join.CeremonyID != "cer2" {
		t.Fatalf("Join should still be kept: %+v", got.Join)
	}
	clearJoin := NewEnrollmentState("", true)
	clearJoin.Join = &PendingJoin{}
	if err := store.Save(clearJoin); err != nil {
		t.Fatalf("clear Join save: %v", err)
	}
	got, err = store.Load()
	if err != nil {
		t.Fatalf("load after clear Join: %v", err)
	}
	if got.Join != nil {
		t.Fatalf("Join should be cleared: %+v", got.Join)
	}
}

func TestAttemptedPersistsBeforeCompare(t *testing.T) {
	dir := trustDir(t)
	store := NewFileStateStore(dir)
	s := NewEnrollmentState("", true)
	s.Ceremony = &PendingCeremony{ID: "cer1", ArmedUntil: 5, Attempted: true}
	if err := store.Save(s); err != nil {
		t.Fatalf("initial save: %v", err)
	}
	got, err := store.Load()
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if got.Ceremony == nil {
		t.Fatalf("Ceremony missing after load")
	}
	if !got.Ceremony.Attempted {
		t.Fatalf("Attempted should persist as true")
	}
	if got.Ceremony.WordsOK {
		t.Fatalf("WordsOK should be false")
	}
	if err := store.Save(NewEnrollmentState("", true)); err != nil {
		t.Fatalf("stale nil save: %v", err)
	}
	got, err = store.Load()
	if err != nil {
		t.Fatalf("load after stale save: %v", err)
	}
	if got.Ceremony == nil || !got.Ceremony.Attempted {
		t.Fatalf("Attempted should survive stale nil save: %+v", got.Ceremony)
	}
	bad := NewEnrollmentState("", true)
	bad.Ceremony = &PendingCeremony{ID: "cer1", ArmedUntil: 5, WordsOK: true}
	if err := bad.Validate(); !errors.Is(err, ErrInvalidState) {
		t.Fatalf("Validate should reject WordsOK without Attempted, got %v", err)
	}
	if err := store.Save(bad); err == nil {
		t.Fatalf("Save should reject WordsOK without Attempted")
	}
}

func TestStateValidateRejectsBadTrustFields(t *testing.T) {
	filled := NewEnrollmentState("", true)
	filled.Ceremony = &PendingCeremony{
		ID: "cer1", CommitHex: strings.Repeat("a", 64),
		NonceM:     core.EncodeBase64(bytes.Repeat([]byte{2}, 16)),
		RN:         core.EncodeBase64(bytes.Repeat([]byte{3}, 32)),
		EncPub:     core.EncodeBase64(bytes.Repeat([]byte{4}, 32)),
		SignPub:    core.EncodeBase64(bytes.Repeat([]byte{5}, 32)),
		ArmedUntil: 1, Attempted: true, WordsOK: true,
	}
	filled.Join = &PendingJoin{
		CeremonyID: "cer1", RN: core.EncodeBase64(bytes.Repeat([]byte{6}, 32)),
		VaultID: strings.Repeat("b", 64), Strict: true, Confirmed: true,
	}
	filled.CeremonyFailures = []int64{1}
	filled.NotifiedRecoveries = []uint64{1, 2}
	if err := NewEnrollmentState("", true).Validate(); err != nil {
		t.Fatalf("baseline should validate: %v", err)
	}
	if err := filled.Validate(); err != nil {
		t.Fatalf("filled state should validate: %v", err)
	}
	cases := []struct {
		name string
		mut  func(s State) State
	}{
		{"AIAllowed bad key", func(s State) State {
			s.AIAllowed = map[string]bool{"bad id": true}
			return s
		}},
		{"ItemAuthors empty value", func(s State) State {
			s.ItemAuthors = map[string]string{"item1": ""}
			return s
		}},
		{"GrantPins long key", func(s State) State {
			s.GrantPins = map[string]string{strings.Repeat("a", 65): "dev1"}
			return s
		}},
		{"Ceremony ArmedUntil zero", func(s State) State {
			s.Ceremony.ArmedUntil = 0
			return s
		}},
		{"Ceremony bad CommitHex", func(s State) State {
			s.Ceremony.CommitHex = "ABC"
			return s
		}},
		{"Ceremony long NonceM", func(s State) State {
			s.Ceremony.NonceM = core.EncodeBase64(bytes.Repeat([]byte{7}, 32))
			return s
		}},
		{"Ceremony bad RN", func(s State) State {
			s.Ceremony.RN = "not base64!"
			return s
		}},
		{"Join without RN", func(s State) State {
			s.Join.RN = ""
			return s
		}},
		{"Join Confirmed without Strict", func(s State) State {
			s.Join.Strict = false
			return s
		}},
		{"Join bad VaultID", func(s State) State {
			s.Join.VaultID = "xyz"
			return s
		}},
		{"CeremonyFailures zero", func(s State) State {
			s.CeremonyFailures = []int64{0}
			return s
		}},
		{"NotifiedRecoveries duplicate", func(s State) State {
			s.NotifiedRecoveries = []uint64{7, 7}
			return s
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := tc.mut(filled)
			err := s.Validate()
			if !errors.Is(err, ErrInvalidState) {
				t.Fatalf("expected ErrInvalidState, got %v", err)
			}
		})
	}
}
