package main

import (
	"context"
	"fmt"
	"os"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"time"

	core "lionkey.com.tw/core"
	"lionkey.com.tw/core/client"
)

var itemIDPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)

// machineSnapshotV3 is a verified v3 view of the vault for this machine.
type machineSnapshotV3 struct {
	dir           string
	device        client.Device
	httpClient    *client.Client
	state         client.State
	trust         core.TrustState
	sync          client.MachineSyncResponseV3
	items         map[string]client.MachineItemV3 // accepted items by item id (one version each)
	needsApproval map[string]string               // item id -> label of rows that were refused (not usable until a new approval)
	labels        map[string]string               // item id -> effective label (author's relabel chain, G14)
}

// loadMachineSnapshotV3 loads and verifies this machine's view of the vault.
func loadMachineSnapshotV3(ctx context.Context, dir string, device client.Device, api string) (machineSnapshotV3, error) {
	_, state, err := loadV3Machine(dir)
	if err != nil {
		return machineSnapshotV3{}, err
	}
	c, err := newV3Client(device, api)
	if err != nil {
		return machineSnapshotV3{}, err
	}
	now := lk3Now()
	ts, err := syncTrustV3(ctx, c, dir, now)
	if err != nil {
		return machineSnapshotV3{}, err
	}
	if !ts.Initialized {
		return machineSnapshotV3{}, &verificationError{err: fmt.Errorf("the trust log is empty")}
	}
	if _, ok := ts.Active(device.DeviceID, now.UnixMilli()); !ok {
		return machineSnapshotV3{}, &verificationError{err: fmt.Errorf("這台電腦已經不是這個 lionkey 的成員（可能被移除了）")}
	}
	sync, err := c.MachineSyncV3(ctx)
	if err != nil {
		return machineSnapshotV3{}, err
	}
	items, needs, err := verifyMachineItemsV3(ts, device, sync, &state, lk3Verifier, now.UnixMilli())
	if err != nil {
		return machineSnapshotV3{}, err
	}
	applyTombstonesV3(ts, &state, items, sync.Deleted, needs)
	if err := client.NewFileStateStore(dir).Save(state); err != nil {
		return machineSnapshotV3{}, err
	}
	labels := effectiveLabelsV3(ts, state, items)
	return machineSnapshotV3{dir: dir, device: device, httpClient: c, state: state, trust: ts, sync: sync, items: items, needsApproval: needs, labels: labels}, nil
}

// verifyMachineItemsV3 checks each synced row and returns the usable items and the refused ones.
func verifyMachineItemsV3(ts core.TrustState, device client.Device, sync client.MachineSyncResponseV3, state *client.State, v core.Verifier, now int64) (map[string]client.MachineItemV3, map[string]string, error) {
	me := device.DeviceID
	kept := map[string]client.MachineItemV3{}
	keptVer := map[string]uint64{}
	needs := map[string]string{}
	replacedPins := map[string]bool{}
	for _, row := range sync.Items {
		needLabel := ""
		if validLabel(row.Label) {
			needLabel = row.Label
		}
		fail := func() {
			needs[row.ItemID] = needLabel
		}
		// (a) basic validity
		if !validLabel(row.Label) || !itemIDPattern.MatchString(row.ItemID) {
			fail()
			continue
		}
		ver, err := parseItemVersion(row.Version)
		if err != nil {
			fail()
			continue
		}
		// (b) author
		author, ok := ts.Active(row.ItemSignedBy, now)
		if !ok {
			fail()
			continue
		}
		pinned := state.ItemAuthors[row.ItemID]
		if pinned != "" && pinned != row.ItemSignedBy {
			_, pinnedActive := ts.Active(pinned, now)
			if !(author.ViaRecovery && !pinnedActive) {
				fail()
				continue
			}
			replacedPins[row.ItemID] = true
		}
		// (c) item signature
		sig, err := core.DecodeBase64(row.ItemSig)
		if err != nil {
			fail()
			continue
		}
		if err := core.VerifyItem(author.SignPub, row.ItemID, row.Version, row.Ciphertext, row.Label, sig); err != nil {
			fail()
			continue
		}
		// (d) grant wrap
		gsig, err := core.DecodeBase64(row.GrantSig)
		if err != nil {
			fail()
			continue
		}
		var approvalID string
		if row.GrantSignedBy == me {
			mySignPub := ts.Machines[me].SignPub
			if err := core.VerifyGrant(mySignPub, row.ItemID, row.Version, me, row.WrappedDEK, gsig); err != nil {
				fail()
				continue
			}
		} else {
			grantor, ok := ts.Active(row.GrantSignedBy, now)
			if !ok {
				fail()
				continue
			}
			if err := core.VerifyGrant(grantor.SignPub, row.ItemID, row.Version, me, row.WrappedDEK, gsig); err != nil {
				fail()
				continue
			}
			if row.Approval == nil {
				fail()
				continue
			}
			approvalID = row.Approval.ID
			a := core.Assertion{CredentialID: row.Approval.CredentialID, AuthenticatorData: row.Approval.AuthenticatorData, ClientDataJSON: row.Approval.ClientDataJSON, Signature: row.Approval.Signature}
			h, f, err := core.VerifyApproval(ts, v, row.Approval.Text, a, now)
			if err != nil {
				fail()
				continue
			}
			meFP := machineFP(ts.Machines[me].SignPub)
			if h != core.ApprovalHeaderV2 || f["kind"] != "grant" || f["target"] != me || f["lasts"] != "until-revoked" || f["target-fp"] != meFP {
				fail()
				continue
			}
			pairs, err := core.ParseItems(f["items"])
			if err != nil {
				fail()
				continue
			}
			// G14: the approved label may be any label on the author's relabel chain from the signed label.
			_, chain := ts.EffectiveLabel(row.ItemID, row.Label, row.ItemSignedBy)
			found := false
			for _, p := range pairs {
				if p[0] == row.ItemID && slices.Contains(chain, p[1]) {
					found = true
					break
				}
			}
			if !found {
				fail()
				continue
			}
			issued, err := strconv.ParseInt(f["issued"], 10, 64)
			if err != nil {
				fail()
				continue
			}
			if rev, ok := ts.GrantRevocations[row.ItemID+"|"+me]; ok && rev >= issued {
				if state.GrantPins[row.ItemID] == approvalID {
					delete(state.GrantPins, row.ItemID)
				}
				fail()
				continue
			}
			if state.GrantPins[row.ItemID] != approvalID {
				if !(issued >= now-24*3600*1000 && issued <= now+5*60*1000) {
					fail()
					continue
				}
				if state.GrantPins == nil {
					state.GrantPins = map[string]string{}
				}
				state.GrantPins[row.ItemID] = approvalID
			}
		}
		// keep the highest version per item id
		if old, ok := keptVer[row.ItemID]; !ok || ver > old {
			keptVer[row.ItemID] = ver
			kept[row.ItemID] = row
		}
	}
	// accept versions (fatal on rollback) and record authors
	for id, item := range kept {
		if err := state.AcceptItemVersion(id, item.Version); err != nil {
			return nil, nil, &verificationError{err: err}
		}
	}
	for id, item := range kept {
		if replacedPins[id] || state.ItemAuthors[id] == "" {
			if state.ItemAuthors == nil {
				state.ItemAuthors = map[string]string{}
			}
			state.ItemAuthors[id] = item.ItemSignedBy
		}
		delete(needs, id)
	}
	return kept, needs, nil
}

// itemUsableByAI reports whether the AI is allowed to read this item without a new approval.
func itemUsableByAI(state client.State, item client.MachineItemV3, me string) bool {
	return state.AIAllowed[item.ItemID] || (item.GrantSignedBy != me && item.Approval != nil)
}

// openItemV3 unwraps and decrypts one item for this device.
func openItemV3(device client.Device, item client.MachineItemV3) ([]byte, error) {
	keys, err := device.Keys()
	if err != nil {
		return nil, err
	}
	defer zeroDeviceKeys(&keys)
	dek, err := core.UnwrapForDevice(keys.EncryptionPrivate, item.WrappedDEK, "dek", device.DeviceID, item.ItemID, item.Version)
	if err != nil {
		return nil, &verificationError{err: fmt.Errorf("could not unwrap the item key")}
	}
	defer zeroBytes(dek)
	pt, err := core.OpenItem(dek, item.Ciphertext, item.ItemID, item.Version)
	if err != nil {
		return nil, &verificationError{err: fmt.Errorf("could not decrypt the item")}
	}
	return pt, nil
}

// loadRunValuesV3 loads the requested key values for an AI run, refusing items that need approval.
func loadRunValuesV3(ctx context.Context, dir string, device client.Device, api string, mappings []envMapping) (map[string][]byte, error) {
	snap, err := loadMachineSnapshotV3(ctx, dir, device, api)
	if err != nil {
		return nil, err
	}
	me := device.DeviceID
	values := map[string][]byte{}
	for _, m := range mappings {
		item, ok, ferr := findItemByLabelV3(snap.items, snap.labels, m.label)
		if ferr != nil {
			zeroValues(values)
			return nil, ferr
		}
		if !ok {
			zeroValues(values)
			for _, l := range snap.needsApproval {
				if l == m.label {
					return nil, &verificationError{err: fmt.Errorf("金鑰「%s」需要主人核准：請執行 lionkey allow %s", m.label, m.label)}
				}
			}
			return nil, &verificationError{err: fmt.Errorf("item label %q was not found", m.label)}
		}
		if !itemUsableByAI(snap.state, item, me) {
			zeroValues(values)
			return nil, &verificationError{err: fmt.Errorf("金鑰「%s」需要主人核准：請執行 lionkey allow %s", m.label, m.label)}
		}
		value, err := openItemV3(device, item)
		if err != nil {
			zeroValues(values)
			return nil, err
		}
		values[m.env] = value
	}
	return values, nil
}

// zeroValues zeroes every collected secret value.
func zeroValues(values map[string][]byte) {
	for _, v := range values {
		zeroBytes(v)
	}
}

// listLabelsV3 lists usable key labels and labels that await the owner's approval.
func listLabelsV3(api string) (usable, needsApproval []string, err error) {
	dir, err := stateDir()
	if err != nil {
		return nil, nil, err
	}
	device, err := client.NewKeyStore(dir).Load()
	if err != nil {
		return nil, nil, err
	}
	snap, err := loadMachineSnapshotV3(context.Background(), dir, device, api)
	if err != nil {
		return nil, nil, err
	}
	me := device.DeviceID
	usableSet := map[string]bool{}
	needsSet := map[string]bool{}
	for id, item := range snap.items {
		label := snap.labels[id]
		if label == "" {
			label = item.Label
		}
		if label == "" {
			continue
		}
		if itemUsableByAI(snap.state, item, me) {
			usableSet[label] = true
		} else {
			needsSet[label] = true
		}
	}
	for _, l := range snap.needsApproval {
		if l != "" && !usableSet[l] {
			needsSet[l] = true
		}
	}
	for l := range usableSet {
		usable = append(usable, l)
	}
	for l := range needsSet {
		if !usableSet[l] {
			needsApproval = append(needsApproval, l)
		}
	}
	sort.Strings(usable)
	sort.Strings(needsApproval)
	return usable, needsApproval, nil
}

// requestGrantV3 asks the owner to approve the AI's access to a key label; returns the approval link.
func requestGrantV3(api, label, reason string) (string, error) {
	p, err := defaultPrompter(os.Stdin, os.Stderr)
	if err != nil {
		return "", err
	}
	return requestGrantWithPrompter(context.Background(), api, label, "", reason, p)
}

func requestGrantWithPrompter(ctx context.Context, api, label, itemID, reason string, p humanPrompter) (string, error) {
	dir, err := stateDir()
	if err != nil {
		return "", err
	}
	device, err := client.NewKeyStore(dir).Load()
	if err != nil {
		return "", err
	}
	if _, _, err := loadV3Machine(dir); err != nil {
		return "", err
	}
	return requestGrantAs(ctx, dir, device, api, label, itemID, reason, p)
}

// requestGrantAs sends a machine-signed grant request as device (P12), saves the local record and
// shows it before the phone step (P13).
func requestGrantAs(ctx context.Context, dir string, device client.Device, api, label, itemID, reason string, p humanPrompter) (string, error) {
	c, err := newV3Client(device, api)
	if err != nil {
		return "", err
	}
	requestCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	resp, err := c.RequestApproval(requestCtx, client.ApprovalRequestV3{Kind: "grant", Label: label, Reason: reason})
	if err != nil {
		return "", err
	}
	req := localApproval{LocalApprovalRequest: core.LocalApprovalRequest{Kind: "grant", TargetID: device.DeviceID, Labels: []string{label}}, ApprovalID: resp.ApprovalID, TargetName: device.Name}
	if itemID != "" {
		req.Items = [][2]string{{itemID, label}}
	}
	if err := presentLocalApproval(ctx, dir, p, req, lk3Now()); err != nil {
		return "", cancelLocalApproval(c, resp.ApprovalID, err)
	}
	return resp.URL, nil
}
