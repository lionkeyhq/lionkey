package main

import (
	"context"
	"errors"
	"io"
	"net"
	"sort"

	core "lionkey.com.tw/core"
	client "lionkey.com.tw/core/client"
)

// oneSecretPrompter answers the single Secret question of addItemV3 with a value already obtained from a native SecretChoice dialog.
type oneSecretPrompter struct {
	humanPrompter
	value []byte
	used  bool
}

// Secret returns a copy of the preset value on the first call and errCancelled afterwards.
func (o *oneSecretPrompter) Secret(ctx context.Context, title, prompt string) ([]byte, error) {
	if o.used {
		return nil, errCancelled
	}
	o.used = true
	v := make([]byte, len(o.value))
	copy(v, o.value)
	return v, nil
}

// snapOf loads a fresh machine snapshot, the single entry point for per-call state.
func snapOf(ctx context.Context, dir string, device client.Device, api string) (machineSnapshotV3, error) {
	return loadMachineSnapshotV3(ctx, dir, device, api)
}

// dashDepsForMachine wires the dashboard handlers to this machine's verified v3 state; p is the agent's native prompter.
func dashDepsForMachine(dir string, device client.Device, api string, p humanPrompter) dashAPIDeps {
	d := dashAPIDeps{Now: lk3Now, Prompter: p}

	// itemsMap returns the id → dashItem view of a snapshot.
	itemsMap := func(snap machineSnapshotV3) map[string]dashItem {
		m := make(map[string]dashItem, len(snap.items))
		for id, item := range snap.items {
			label := snap.labels[id]
			if label == "" {
				label = item.Label
			}
			m[id] = dashItem{ID: id, Label: label, Version: item.Version,
				AllowAI: snap.state.AIAllowed[id], AuthorHere: itemAuthorV3(snap.state, item) == device.DeviceID}
		}
		return m
	}

	d.State = func(ctx context.Context) (any, error) {
		snap, err := snapOf(ctx, dir, device, api)
		if err != nil {
			var verification *verificationError
			if errors.As(err, &verification) {
				return nil, err
			}
			var networkErr net.Error
			if !errors.As(err, &networkErr) {
				return nil, err
			}
			trust, _, loadErr := client.LoadTrust(dir, lk3Verifier, lk3Now().UnixMilli())
			if loadErr != nil {
				return nil, loadErr
			}
			c, clientErr := newV3Client(device, api)
			if clientErr != nil {
				return nil, clientErr
			}
			snap = machineSnapshotV3{trust: trust, httpClient: c}
		}
		ts := snap.trust
		now := lk3Now()
		enc, _ := core.DecodeBase64(device.EncryptionPublic)
		sign, _ := core.DecodeBase64(device.SigningPublic)
		me := map[string]any{"id": device.DeviceID, "name": device.Name,
			"words": machineWordsText(enc, sign), "fp": machineFP(sign)}
		head := map[string]any{"seq": ts.Seq, "hash16": ""}
		if len(ts.Head) >= 16 {
			head["hash16"] = ts.Head[:16]
		}
		type itemRow struct {
			ID, Label, Version                 string
			AllowAI, AuthorHere, NeedsApproval bool
		}
		rows := make([]itemRow, 0, len(snap.items)+len(snap.needsApproval))
		for id, item := range snap.items {
			label := snap.labels[id]
			if label == "" {
				label = item.Label
			}
			rows = append(rows, itemRow{ID: id, Label: label, Version: item.Version,
				AllowAI: snap.state.AIAllowed[id], AuthorHere: itemAuthorV3(snap.state, item) == device.DeviceID})
		}
		for id, label := range snap.needsApproval {
			rows = append(rows, itemRow{ID: id, Label: label, NeedsApproval: true})
		}
		sort.Slice(rows, func(i, j int) bool { return rows[i].Label < rows[j].Label })
		items := make([]map[string]any, 0, len(rows))
		for _, r := range rows {
			items = append(items, map[string]any{"id": r.ID, "label": r.Label, "allow_ai": r.AllowAI,
				"author_here": r.AuthorHere, "version": r.Version, "needs_approval": r.NeedsApproval})
		}
		mIDs := make([]string, 0, len(ts.Machines))
		for id := range ts.Machines {
			mIDs = append(mIDs, id)
		}
		sort.Strings(mIDs)
		var cloudStatuses map[string]string
		if statuses, err := snap.httpClient.DeviceStatuses(ctx); err == nil {
			cloudStatuses = deviceStatusMap(statuses)
		}
		machines := make([]map[string]any, 0, len(mIDs))
		for _, id := range mIDs {
			m := ts.Machines[id]
			status := "revoked"
			if _, ok := ts.Active(id, now.UnixMilli()); ok {
				status = "active"
			}
			// The signed trust log decides "active"; the cloud's view is only a hint, so a
			// compromised cloud cannot hide a device or its Remove button (12/02 Neon review).
			cloudRetired := status == "active" && cloudStatuses != nil && cloudStatuses[id] == "revoked"
			machines = append(machines, map[string]any{"id": id, "cloud_unconfirmed": cloudStatuses == nil, "cloud_retired": cloudRetired,
				"words": machineWordsText(m.EncPub, m.SignPub), "fp": machineFP(m.SignPub),
				"me": id == device.DeviceID, "status": status})
		}
		cards := []map[string]any{}
		if cl, err := snap.httpClient.ListCards(ctx); err == nil {
			for _, c := range cl {
				cards = append(cards, map[string]any{"id": c.CardID, "created": c.Created,
					"locked_until": c.LockedUntil, "revoked": c.RevokedAt != nil})
			}
		}
		pairing := map[string]any{"state": "", "transport": "", "id": "", "qr": false}
		if cer := snap.state.Ceremony; cer != nil && cer.ID != "" {
			pairing["state"] = "pending"
			pairing["transport"] = cer.Transport
			pairing["id"] = cer.ID
			pairing["pair_code"] = cer.PairCode
			pairing["qr"] = cer.Text != ""
		}
		pending := []map[string]any{}
		for _, seq := range sortedRecoverySeqs(ts) {
			r := ts.Recoveries[seq]
			if !r.Cancelled && r.Effective > now.UnixMilli() {
				pending = append(pending, map[string]any{"seq": r.Seq, "machine": r.Machine, "effective": r.Effective})
			}
		}
		return map[string]any{"version": version, "machine": me, "head": head, "items": items,
			"machines": machines, "recovery": map[string]any{"kit": len(ts.RecoveryPub) == 32, "cards": cards, "pending": pending},
			"pairing": pairing}, nil
	}

	d.PairURL = func(ctx context.Context, id string) (string, error) {
		st, err := client.NewFileStateStore(dir).Load()
		if err != nil {
			return "", err
		}
		cer := st.Ceremony
		if cer == nil || cer.ID == "" || cer.ID != id || cer.Text == "" {
			return "", errors.New("not_found")
		}
		entries, err := (&client.TrustStore{Dir: dir}).Load()
		if err != nil {
			return "", err
		}
		ts, err := core.ApplyLog(core.TrustState{}, entries, lk3Verifier, lk3Now().UnixMilli())
		if err != nil || ts.Origin == "" {
			return "", errors.New("not_found")
		}
		return ts.Origin + "/#/c/" + cer.ID, nil
	}

	d.Items = func(ctx context.Context) (map[string]dashItem, error) {
		snap, err := snapOf(ctx, dir, device, api)
		if err != nil {
			return nil, err
		}
		return itemsMap(snap), nil
	}

	d.AddItem = func(ctx context.Context, label string, value []byte, allowAI bool) error {
		allow := allowAI
		return addItemV3(ctx, dir, device, addV3Options{label: label, title: label, api: api, allowAI: &allow},
			nil, &oneSecretPrompter{humanPrompter: p, value: value}, io.Discard)
	}

	d.SetAllowAI = func(ctx context.Context, id string, on bool) error {
		store := client.NewFileStateStore(dir)
		st, err := store.Load()
		if err != nil {
			return err
		}
		if st.AIAllowed == nil {
			st.AIAllowed = map[string]bool{}
		}
		if on {
			st.AIAllowed[id] = true
		} else {
			delete(st.AIAllowed, id)
		}
		return store.Save(st)
	}

	d.RequestAI = func(ctx context.Context, id string) (string, error) {
		snap, err := snapOf(ctx, dir, device, api)
		if err != nil {
			return "", err
		}
		label := snap.needsApproval[id]
		if label == "" {
			return "", errors.New("not_found")
		}
		// P12: signed with the dashboard's bound device; P13: local record + native review.
		return requestGrantAs(ctx, dir, device, api, label, id, "dashboard", p)
	}

	d.Rename = func(ctx context.Context, id, label string) error {
		snap, err := snapOf(ctx, dir, device, api)
		if err != nil {
			return err
		}
		return renameItem(ctx, &snap, id, label)
	}

	d.Delete = func(ctx context.Context, id string) error {
		snap, err := snapOf(ctx, dir, device, api)
		if err != nil {
			return err
		}
		return deleteItem(ctx, &snap, id)
	}

	d.RemoveHere = func(ctx context.Context, id string) error {
		snap, err := snapOf(ctx, dir, device, api)
		if err != nil {
			return err
		}
		return removeItemHere(ctx, &snap, id)
	}

	// clientTrust returns a fresh client and synchronized trust state for mutating ops.
	clientTrust := func(ctx context.Context) (*client.Client, core.TrustState, error) {
		c, err := newV3Client(device, api)
		if err != nil {
			return nil, core.TrustState{}, err
		}
		ts, err := syncTrustV3(ctx, c, dir, lk3Now())
		if err != nil {
			return nil, core.TrustState{}, err
		}
		return c, ts, nil
	}

	d.PairStart = func(ctx context.Context) error {
		c, ts, err := clientTrust(ctx)
		if err != nil {
			return err
		}
		st, err := client.NewFileStateStore(dir).Load()
		if err != nil {
			return err
		}
		if st.Ceremony != nil && st.Ceremony.ID != "" {
			return errors.New("already_pairing")
		}
		return armCeremony(ctx, c, dir, ts, &st, io.Discard, lk3Now())
	}

	d.PairCancel = func(ctx context.Context) error {
		st, err := client.NewFileStateStore(dir).Load()
		if err != nil {
			return err
		}
		if st.Ceremony == nil || st.Ceremony.ID == "" {
			return nil
		}
		if c, err := newV3Client(device, api); err == nil {
			_ = c.AbortCeremony(ctx, st.Ceremony.ID, "cancelled")
		}
		return clearCeremony(dir, &st)
	}

	d.RemoveMachine = func(ctx context.Context, id string) (string, error) {
		c, err := newV3Client(device, api)
		if err != nil {
			return "", err
		}
		ts, err := syncTrustV3(ctx, c, dir, lk3Now())
		if err != nil {
			return "", err
		}
		m := ts.Machines[id]
		if m == nil {
			return "", errors.New("unknown target")
		}
		resp, err := c.RequestApproval(ctx, client.ApprovalRequestV3{Kind: "revoke-machine", TargetID: id})
		if err != nil {
			return "", err
		}
		req := localApproval{LocalApprovalRequest: core.LocalApprovalRequest{Kind: "revoke-machine", TargetID: id}, ApprovalID: resp.ApprovalID, TargetName: "名稱未知，辨識字：" + machineWordsText(m.EncPub, m.SignPub)}
		if err := presentLocalApproval(ctx, dir, p, req, lk3Now()); err != nil {
			return "", cancelLocalApproval(c, resp.ApprovalID, err)
		}
		return resp.URL, nil
	}

	cardSetup := func(ctx context.Context) (*client.Client, core.TrustState, cardServer, string, error) {
		c, ts, err := clientTrust(ctx)
		if err != nil {
			return nil, core.TrustState{}, nil, "", err
		}
		return c, ts, newCardServer(c), cardAPIFor(selectAPI(api, &device)), nil
	}

	d.CardCreate = func(ctx context.Context) error {
		_, ts, srv, base, err := cardSetup(ctx)
		if err != nil {
			return err
		}
		return runCardCreate(ctx, p, io.Discard, srv, base, ts, device)
	}

	d.CardTest = func(ctx context.Context) error {
		_, ts, srv, base, err := cardSetup(ctx)
		if err != nil {
			return err
		}
		return runCardTest(ctx, p, io.Discard, srv, base, ts)
	}

	d.CardRevoke = func(ctx context.Context) error {
		_, _, srv, _, err := cardSetup(ctx)
		if err != nil {
			return err
		}
		return runCardRevoke(ctx, p, io.Discard, srv)
	}

	d.RecoveryCancel = func(ctx context.Context, seq int64) error {
		if seq <= 0 {
			return errors.New("invalid recovery sequence")
		}
		return recoveryCancelSeq(ctx, dir, device, api, p, io.Discard, defaultRecoverDeps(), uint64(seq))
	}

	return d
}

// sortedRecoverySeqs returns the pending-recovery sequence numbers in ascending order.
func sortedRecoverySeqs(ts core.TrustState) []uint64 {
	seqs := make([]uint64, 0, len(ts.Recoveries))
	for seq := range ts.Recoveries {
		seqs = append(seqs, seq)
	}
	sort.Slice(seqs, func(i, j int) bool { return seqs[i] < seqs[j] })
	return seqs
}
