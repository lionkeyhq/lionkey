package main

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"strconv"

	core "lionkey.com.tw/core"
	"lionkey.com.tw/core/client"
)

// notAuthorError reports that the item was created on another computer; only that computer may rename or delete it.
type notAuthorError struct{ Author string }

// Error returns a fixed human message; it never includes machine identifiers or other values.
func (e *notAuthorError) Error() string {
	return "這把金鑰是在別台電腦上建立的，請在那台電腦上操作"
}

// errLabelAmbiguous is used when two different items share an effective label.
var errLabelAmbiguous = errors.New("有兩把金鑰的名稱相同，請先在儀表板把其中一把改名")

// itemAuthorV3 returns the pinned author machine id for the item, falling back to the signing machine.
func itemAuthorV3(state client.State, item client.MachineItemV3) string {
	if a := state.ItemAuthors[item.ItemID]; a != "" {
		return a
	}
	return item.ItemSignedBy
}

// itemLabelChainV3 returns the effective label and the label chain for one item.
func itemLabelChainV3(ts core.TrustState, state client.State, item client.MachineItemV3) (string, []string) {
	return ts.EffectiveLabel(item.ItemID, item.Label, itemAuthorV3(state, item))
}

// effectiveLabelsV3 maps every item id to its effective label.
func effectiveLabelsV3(ts core.TrustState, state client.State, items map[string]client.MachineItemV3) map[string]string {
	labels := make(map[string]string, len(items))
	for id, it := range items {
		l, _ := itemLabelChainV3(ts, state, it)
		labels[id] = l
	}
	return labels
}

// findItemByLabelV3 finds the single item whose effective label matches, or reports an ambiguity error.
func findItemByLabelV3(items map[string]client.MachineItemV3, labels map[string]string, label string) (client.MachineItemV3, bool, error) {
	var found client.MachineItemV3
	hit := false
	for id, it := range items {
		l := it.Label
		if labels != nil {
			if v, ok := labels[id]; ok {
				l = v
			}
		}
		if l != label {
			continue
		}
		if hit {
			return client.MachineItemV3{}, false, &verificationError{err: fmt.Errorf("%w: %q", errLabelAmbiguous, label)}
		}
		found = it
		hit = true
	}
	if !hit {
		return client.MachineItemV3{}, false, nil
	}
	return found, true, nil
}

// applyTombstonesV3 verifies server tombstones and forgets accepted items locally.
func applyTombstonesV3(ts core.TrustState, state *client.State, items map[string]client.MachineItemV3, deleted []client.DeletedItemV3, pending ...map[string]string) {
	for _, d := range deleted {
		author := state.ItemAuthors[d.ItemID]
		if author == "" || author != d.DeletedBy {
			continue
		}
		m := ts.Machines[d.DeletedBy]
		if m == nil || len(m.SignPub) != ed25519.PublicKeySize {
			continue
		}
		sig, err := core.DecodeBase64(d.Sig)
		if err != nil || len(sig) != ed25519.SignatureSize {
			continue
		}
		msg := []byte("lionkey-delete-item-v1\n" + d.ItemID + "\n" + d.Version + "\n")
		if !ed25519.Verify(m.SignPub, msg, sig) {
			continue
		}
		delete(items, d.ItemID)
		for _, labels := range pending {
			delete(labels, d.ItemID)
		}
		if state.AIAllowed != nil {
			delete(state.AIAllowed, d.ItemID)
		}
		if state.GrantPins != nil {
			delete(state.GrantPins, d.ItemID)
		}
	}
}

// renameItem appends a signed relabel trust-log entry authored by this machine.
func renameItem(ctx context.Context, snap *machineSnapshotV3, itemID, newLabel string) error {
	item, ok := snap.items[itemID]
	if !ok {
		return &verificationError{err: errors.New("找不到這把金鑰")}
	}
	if author := itemAuthorV3(snap.state, item); author != snap.device.DeviceID {
		return &notAuthorError{Author: author}
	}
	if !validLabel(newLabel) {
		return usageError(errors.New("invalid label"))
	}
	cur := item.Label
	if v, ok := snap.labels[itemID]; ok {
		cur = v
	}
	if newLabel == cur {
		return usageError(errors.New("same label"))
	}
	for id, it := range snap.items {
		l := it.Label
		if v, ok := snap.labels[id]; ok {
			l = v
		}
		if l == newLabel {
			return &verificationError{err: errors.New("已經有一把金鑰叫這個名字")}
		}
	}
	now := lk3Now()
	text, err := core.BuildCanonical("lionkey-relabel-v1", map[string]string{
		"vault":   snap.trust.VaultID,
		"item":    itemID,
		"from":    cur,
		"to":      newLabel,
		"machine": snap.device.DeviceID,
		"issued":  strconv.FormatInt(now.UnixMilli(), 10),
	})
	if err != nil {
		return err
	}
	next, err := appendSignedEntry(ctx, snap.httpClient, snap.dir, snap.device, snap.trust, "relabel", text, nil, "", now)
	if err != nil {
		return err
	}
	snap.trust = next
	if snap.labels == nil {
		snap.labels = make(map[string]string)
	}
	snap.labels[itemID] = newLabel
	return nil
}

// deleteItem signs and posts a delete for the author's item, then forgets it locally.
func deleteItem(ctx context.Context, snap *machineSnapshotV3, itemID string) error {
	item, ok := snap.items[itemID]
	if !ok {
		return &verificationError{err: errors.New("找不到這把金鑰")}
	}
	if author := itemAuthorV3(snap.state, item); author != snap.device.DeviceID {
		return &notAuthorError{Author: author}
	}
	keys, err := snap.device.Keys()
	if err != nil {
		return err
	}
	defer zeroDeviceKeys(&keys)
	sig := ed25519.Sign(ed25519.PrivateKey(keys.SigningPrivate), []byte("lionkey-delete-item-v1\n"+itemID+"\n"+item.Version+"\n"))
	if err := snap.httpClient.DeleteItem(ctx, itemID, item.Version, core.EncodeBase64(sig)); err != nil {
		return err
	}
	return forgetItemLocally(snap, itemID)
}

// removeItemHere removes this machine's grants for an item created elsewhere, then forgets it locally.
func removeItemHere(ctx context.Context, snap *machineSnapshotV3, itemID string) error {
	item, ok := snap.items[itemID]
	if !ok {
		return &verificationError{err: errors.New("找不到這把金鑰")}
	}
	if itemAuthorV3(snap.state, item) == snap.device.DeviceID {
		return usageError(errors.New("author must delete"))
	}
	if err := snap.httpClient.RemoveOwnGrants(ctx, itemID); err != nil {
		return err
	}
	return forgetItemLocally(snap, itemID)
}

// forgetItemLocally drops every local reference to an item and persists the state.
func forgetItemLocally(snap *machineSnapshotV3, itemID string) error {
	delete(snap.items, itemID)
	delete(snap.labels, itemID)
	delete(snap.state.AIAllowed, itemID)
	delete(snap.state.GrantPins, itemID)
	return client.NewFileStateStore(snap.dir).Save(snap.state)
}
