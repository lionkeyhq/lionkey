package main

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	core "lionkey.com.tw/core"
	"lionkey.com.tw/core/client"
)

type scanImportedEntry struct {
	Fingerprint string `json:"fingerprint"`
	Label       string `json:"label"`
	Status      string `json:"status,omitempty"`
	ApprovalID  string `json:"approval_id,omitempty"`
}
type scanImportedIndex struct {
	key     []byte
	path    string
	entries []scanImportedEntry
}

func loadScanImported() (*scanImportedIndex, error) {
	dir, err := undoStateDir()
	if err != nil {
		return nil, err
	}
	device, err := undoDevice(dir)
	if err != nil {
		return nil, err
	}
	keys, err := device.Keys()
	if err != nil {
		return nil, err
	}
	defer zeroDeviceKeys(&keys)
	mac := hmac.New(sha256.New, keys.EncryptionPrivate)
	mac.Write([]byte("lionkey scan imported fingerprints v1"))
	idx := &scanImportedIndex{key: mac.Sum(nil), path: filepath.Join(dir, "scan-imported.json")}
	data, err := os.ReadFile(idx.path)
	if errors.Is(err, os.ErrNotExist) {
		return idx, nil
	}
	if err != nil {
		zeroBytes(idx.key)
		return nil, err
	}
	if err = json.Unmarshal(data, &idx.entries); err != nil {
		zeroBytes(idx.key)
		return nil, err
	}
	return idx, nil
}
func (idx *scanImportedIndex) fingerprint(value []byte) string {
	m := hmac.New(sha256.New, idx.key)
	m.Write(value)
	return hex.EncodeToString(m.Sum(nil))
}
func (idx *scanImportedIndex) save() error {
	data, err := json.Marshal(idx.entries)
	if err != nil {
		return err
	}
	return scanWriteFileAtomic(idx.path, data, 0600)
}

var (
	scanApprovalState   = defaultScanApprovalState
	scanApprovalMatch   = defaultScanApprovalMatch
	scanRequestApproval = defaultScanRequestApproval
	scanSyncApproval    = defaultScanSyncApproval
	scanApprovalTick    = func(ctx context.Context) bool {
		timer := time.NewTimer(5 * time.Second)
		defer timer.Stop()
		select {
		case <-ctx.Done():
			return false
		case <-timer.C:
			return true
		}
	}
)

var errScanItemMissing = errors.New("手機上拒絕或刪除了該項目")

// scanApprovalState distinguishes an inaccessible item from a missing or invalid item.
func defaultScanApprovalState(ctx context.Context, label, api string) (bool, error) {
	dir, err := stateDir()
	if err != nil {
		return false, err
	}
	device, _, err := loadV3Machine(dir)
	if err != nil {
		return false, err
	}
	snap, err := loadMachineSnapshotV3(ctx, dir, device, api)
	if err != nil {
		return false, err
	}
	item, ok, err := findItemByLabelV3(snap.items, snap.labels, label)
	if err != nil {
		return false, err
	}
	if ok {
		return !itemUsableByAI(snap.state, item, device.DeviceID), nil
	}
	for _, l := range snap.needsApproval {
		if l == label {
			return true, nil
		}
	}
	return false, errScanItemMissing
}
func defaultScanRequestApproval(ctx context.Context, label, api string, out io.Writer) (string, error) {
	dir, err := stateDir()
	if err != nil {
		return "", err
	}
	device, _, err := loadV3Machine(dir)
	if err != nil {
		return "", err
	}
	c, err := newV3Client(device, api)
	if err != nil {
		return "", err
	}
	resp, err := c.RequestApproval(ctx, client.ApprovalRequestV3{Kind: "grant", Label: label, Reason: "允許這台電腦上的 AI 使用這把金鑰"})
	if err != nil {
		return "", err
	}
	if resp.ApprovalID == "" {
		return "", errors.New("核准請求未回傳 approval_id")
	}
	// P13: the executing agent refuses a self-requested v2 approval without this local record.
	// scan often runs without a terminal (an AI tool); with no native window the request is only
	// recorded, never asked on stdin.
	p, perr := defaultPrompter(os.Stdin, out)
	if perr != nil {
		p = nil
	}
	req := localApproval{LocalApprovalRequest: core.LocalApprovalRequest{Kind: "grant", TargetID: device.DeviceID, Labels: []string{label}}, ApprovalID: resp.ApprovalID, TargetName: device.Name}
	if err := presentLocalApproval(ctx, dir, p, req, lk3Now()); err != nil {
		return "", cancelLocalApproval(c, resp.ApprovalID, err)
	}
	tellUser(out, "請用手機打開下面的連結，看清楚電腦和金鑰名稱後同意。")
	printApprovalLink(out, resp.URL, os.Getenv("NO_COLOR") != "")
	return resp.ApprovalID, nil
}

// Only the executed self-grant or a verified remote grant for this request qualifies.
func defaultScanApprovalMatch(ctx context.Context, label, api, id string) (bool, error) {
	dir, err := stateDir()
	if err != nil {
		return false, err
	}
	device, _, err := loadV3Machine(dir)
	if err != nil {
		return false, err
	}
	snap, err := loadMachineSnapshotV3(ctx, dir, device, api)
	if err != nil {
		return false, err
	}
	item, ok, err := findItemByLabelV3(snap.items, snap.labels, label)
	if err != nil {
		return false, err
	}
	if !ok {
		for _, l := range snap.needsApproval {
			if l == label {
				return false, nil
			}
		}
		return false, errScanItemMissing
	}
	if !itemUsableByAI(snap.state, item, device.DeviceID) || id == "" {
		return false, nil
	}
	return (snap.state.AIAllowed[item.ItemID] && snap.state.SelfGrantApprovals[item.ItemID] == id) || (item.GrantSignedBy != device.DeviceID && item.Approval != nil && item.Approval.ID == id), nil
}
func defaultScanSyncApproval(ctx context.Context, api string) error {
	dir, err := stateDir()
	if err != nil {
		return err
	}
	device, _, err := loadV3Machine(dir)
	if err != nil {
		return err
	}
	return agentPass(ctx, dir, device, api, io.Discard, time.Now(), nil)
}
func scanWaitForApprovals(ctx context.Context, labels []string, api string, out io.Writer, wait bool, record ...func(string, string) error) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	if len(labels) == 0 {
		return true, nil
	}
	fmt.Fprintf(out, "請用手機核准以下 %d 把金鑰：\n", len(labels))
	ids := map[string]string{}
	for _, label := range labels {
		fmt.Fprintf(out, "  %s\n", label)
		id, err := scanRequestApproval(ctx, label, api, out)
		if err != nil {
			return false, err
		}
		ids[label] = id
		if len(record) > 0 {
			if err := record[0](label, id); err != nil {
				return false, err
			}
		}
	}
	if !wait {
		return false, nil
	}
	parent := ctx
	ctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()
	for scanApprovalTick(ctx) {
		_ = scanSyncApproval(ctx, api)
		ready := true
		for _, label := range labels {
			pending, err := scanApprovalState(ctx, label, api)
			if err != nil {
				return false, err
			}
			if pending {
				ready = false
				continue
			}
			matched, err := scanApprovalMatch(ctx, label, api, ids[label])
			if err != nil {
				return false, err
			}
			if !matched {
				ready = false
			}
		}
		if ready {
			return true, nil
		}
	}
	if err := parent.Err(); err != nil {
		return false, err
	}
	return false, nil
}
