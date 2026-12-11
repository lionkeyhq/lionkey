package client

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	core "lionkey.com.tw/core"
)

// TrustFileName is the local copy of the vault trust log, next to state.json.
const TrustFileName = "trust.json"

// TrustStore is the append-only local trust log in Dir (DefaultStateDir when empty).
type TrustStore struct{ Dir string }

// trustFile is the on-disk representation of the trust log.
type trustFile struct {
	Version int               `json:"version"`
	Entries []json.RawMessage `json:"entries"`
}

// ForkError reports a server log entry that differs from the locally pinned
// entry at the same seq, or a server log that is shorter than the local one.
// The caller must stop and alarm the user.
type ForkError struct{ Seq uint64 }

// Error returns a description of the fork point.
func (e *ForkError) Error() string {
	return fmt.Sprintf("client: trust log fork at seq %d", e.Seq)
}

// dir returns the store directory, defaulting to DefaultStateDir.
func (t *TrustStore) dir() (string, error) {
	if t == nil {
		return "", ErrInvalidState
	}
	if t.Dir != "" {
		return t.Dir, nil
	}
	return DefaultStateDir()
}

// Load reads and validates the local trust log entries.
func (t *TrustStore) Load() ([]core.LogEntry, error) {
	dir, err := t.dir()
	if err != nil {
		return nil, localError(err)
	}
	if err := checkStateDir(dir); err != nil {
		return nil, localError(err)
	}
	path := filepath.Join(dir, TrustFileName)
	if err := checkSecretFile(path); err != nil {
		return nil, localError(err)
	}
	var f trustFile
	if err := readStrictJSON(path, &f); err != nil {
		return nil, localError(fmt.Errorf("read trust log: %w", err))
	}
	if f.Version != 1 {
		return nil, localError(ErrInvalidState)
	}
	entries := make([]core.LogEntry, 0, len(f.Entries))
	for i, raw := range f.Entries {
		e, err := core.ParseLogEntryJSON(raw)
		if err != nil {
			return nil, localError(ErrInvalidState)
		}
		if e.Seq != uint64(i) {
			return nil, localError(ErrInvalidState)
		}
		entries = append(entries, e)
	}
	return entries, nil
}

// Save persists entries, refusing to truncate or rewrite local history.
func (t *TrustStore) Save(entries []core.LogEntry) error {
	dir, err := t.dir()
	if err != nil {
		return localError(err)
	}
	existing, err := t.Load()
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if errors.Is(err, os.ErrNotExist) {
		existing = nil
	}
	if len(entries) < len(existing) {
		return localError(ErrInvalidState)
	}
	for i := range existing {
		if core.EntryHash(existing[i]) != core.EntryHash(entries[i]) {
			return &ForkError{Seq: existing[i].Seq}
		}
	}
	for i := range entries {
		if entries[i].Seq != uint64(i) {
			return localError(ErrInvalidState)
		}
	}
	raws := make([]json.RawMessage, len(entries))
	for i := range entries {
		data, err := core.MarshalLogEntryJSON(entries[i])
		if err != nil {
			return localError(err)
		}
		raws[i] = json.RawMessage(data)
	}
	data, err := json.Marshal(trustFile{Version: 1, Entries: raws})
	if err != nil {
		return localError(err)
	}
	data = append(data, '\n')
	if err := ensureStateDir(dir); err != nil {
		return localError(err)
	}
	if err := atomicWrite(filepath.Join(dir, TrustFileName), data); err != nil {
		return localError(err)
	}
	return nil
}

// LoadTrust loads the local trust log and replays it into a TrustState.
// The returned state is NewTrustState on error, and the *core.LogError is
// returned unwrapped so errors.As works.
func LoadTrust(dir string, v core.Verifier, now int64) (core.TrustState, []core.LogEntry, error) {
	entries, err := (&TrustStore{Dir: dir}).Load()
	if err != nil {
		return core.NewTrustState(), nil, err
	}
	state, err := core.ApplyLog(core.NewTrustState(), entries, v, now)
	return state, entries, err
}

// SyncTrust fetches new log entries from the server, re-verifies each against
// the local state, and persists the pinned log.
func SyncTrust(ctx context.Context, c *Client, dir string, v core.Verifier, now int64) (core.TrustState, error) {
	state, entries, err := LoadTrust(dir, v, now)
	if errors.Is(err, os.ErrNotExist) {
		state, entries = core.NewTrustState(), nil
	} else if err != nil {
		return state, err
	}
	store := &TrustStore{Dir: dir}
	applied := false
	// saveApplied persists the fetched entries and reports the save error first.
	saveApplied := func() error {
		if !applied {
			return nil
		}
		return store.Save(entries)
	}
	for page := 0; page < 100000; page++ {
		after := int64(len(entries)) - 2
		if after < -1 {
			after = -1
		}
		logPage, err := c.GetLog(ctx, after)
		if err != nil {
			if serr := saveApplied(); serr != nil {
				return state, serr
			}
			return state, err
		}
		if logPage.HeadSeq < int64(len(entries))-1 {
			if serr := saveApplied(); serr != nil {
				return state, serr
			}
			return state, &ForkError{Seq: uint64(logPage.HeadSeq + 1)}
		}
		before := len(entries)
		for _, text := range logPage.Entries {
			e, err := core.ParseLogEntryJSON([]byte(text))
			if err != nil {
				if serr := saveApplied(); serr != nil {
					return state, serr
				}
				return state, &core.LogError{Seq: uint64(len(entries)), Reason: "json"}
			}
			switch {
			case e.Seq < uint64(len(entries)):
				if core.EntryHash(e) != core.EntryHash(entries[e.Seq]) {
					if serr := saveApplied(); serr != nil {
						return state, serr
					}
					return state, &ForkError{Seq: e.Seq}
				}
				// Already pinned; skip.
			case e.Seq == uint64(len(entries)):
				next, err := core.ApplyEntry(state, e, v, now)
				if err != nil {
					if serr := saveApplied(); serr != nil {
						return state, serr
					}
					return state, err
				}
				state = next
				entries = append(entries, e)
				applied = true
			case e.Seq > uint64(len(entries)):
				if serr := saveApplied(); serr != nil {
					return state, serr
				}
				return state, &core.LogError{Seq: uint64(len(entries)), Reason: "seq"}
			}
		}
		if int64(len(entries))-1 >= logPage.HeadSeq || len(entries) == before {
			break
		}
	}
	if applied {
		if err := store.Save(entries); err != nil {
			return state, err
		}
	}
	return state, nil
}

// HeadLabel returns a short human-readable label for the trust log head.
func HeadLabel(ts core.TrustState) string {
	if !ts.Initialized {
		return "seq - \u00b7 -"
	}
	head := ts.Head
	if len(head) > 16 {
		head = head[:16]
	}
	return fmt.Sprintf("seq %d \u00b7 %s", ts.Seq, head)
}
