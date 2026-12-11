package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	core "lionkey.com.tw/core"
	"lionkey.com.tw/core/client"
)

const localApprovalLifetime = 7 * 24 * time.Hour

type localApproval struct {
	core.LocalApprovalRequest
	ApprovalID string    `json:"approval_id"`
	TargetName string    `json:"target_name"`
	Created    time.Time `json:"created"`
	Confirmed  bool      `json:"confirmed"`
}

func localApprovalPath(dir, id string) string {
	sum := sha256.Sum256([]byte(id))
	return filepath.Join(dir, "approval-requests", hex.EncodeToString(sum[:])+".json")
}

func pruneLocalApprovals(dir string, now time.Time) error {
	path := filepath.Join(dir, "approval-requests")
	entries, err := os.ReadDir(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}
		path := filepath.Join(path, entry.Name())
		// Age by the record's own Created time (the clock lionkey uses everywhere); fall back to
		// the file time only for unreadable records.
		created := time.Time{}
		if b, err := os.ReadFile(path); err == nil {
			var rec localApproval
			if json.Unmarshal(b, &rec) == nil {
				created = rec.Created
			}
		}
		if created.IsZero() {
			info, err := entry.Info()
			if err != nil {
				return err
			}
			created = info.ModTime()
		}
		if now.Sub(created) >= localApprovalLifetime {
			if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
				return err
			}
		}
	}
	return nil
}

func saveLocalApproval(dir string, req localApproval, now time.Time) error {
	if req.ApprovalID == "" || req.TargetID == "" {
		return errors.New("invalid local approval")
	}
	if err := os.MkdirAll(filepath.Join(dir, "approval-requests"), 0700); err != nil {
		return err
	}
	if err := pruneLocalApprovals(dir, now); err != nil {
		return err
	}
	data, err := json.Marshal(req)
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Join(dir, "approval-requests"), ".request-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if err = f.Chmod(0600); err == nil {
		_, err = f.Write(data)
	}
	if err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	return replaceLocalApprovalFile(f.Name(), localApprovalPath(dir, req.ApprovalID))
}

func checkLocalApproval(dir, id, text string, now time.Time) bool {
	if id == "" || pruneLocalApprovals(dir, now) != nil {
		return false
	}
	b, err := os.ReadFile(localApprovalPath(dir, id))
	if err != nil {
		return false
	}
	var req localApproval
	if json.Unmarshal(b, &req) != nil || req.ApprovalID != id || !req.Confirmed || req.Created.IsZero() || req.Created.After(now) || now.Sub(req.Created) >= localApprovalLifetime {
		return false
	}
	return core.ApprovalTextMatchesLocalRequest(text, req.LocalApprovalRequest)
}

func presentLocalApproval(ctx context.Context, dir string, p humanPrompter, req localApproval, now time.Time) error {
	// A confirmed reused request must remain intact.
	if b, err := os.ReadFile(localApprovalPath(dir, req.ApprovalID)); err == nil {
		var existing localApproval
		if json.Unmarshal(b, &existing) == nil && existing.ApprovalID == req.ApprovalID && existing.Confirmed && !existing.Created.IsZero() && !existing.Created.After(now) && now.Sub(existing.Created) < localApprovalLifetime {
			return nil
		}
	}
	req.Created = now
	// Unconfirmed records fail closed until the human has seen the details.
	if err := saveLocalApproval(dir, req, now); err != nil {
		return fmt.Errorf("無法保存請求，請不要在手機核准：%w", err)
	}
	text := fmt.Sprintf("電腦：%s\n電腦 ID：%s\n", req.TargetName, req.TargetID)
	if req.Kind == "grant" {
		text += "將取得的金鑰：\n"
		for _, label := range req.Labels {
			text += "• " + label + "\n"
		}
	} else {
		text += "將移除這台電腦。\n"
	}
	text += "\n手機畫面要跟這裡一樣，不一樣就不要按。若取消，請不要在手機核准。"
	// Only a native window counts as a human check here. A terminal fallback would read the same
	// stdin an AI tool (MCP) writes to, so the AI could "confirm" for the human. Without a window the
	// request is still recorded (the executor still matches it) and the phone text is the human check.
	if p != nil && p.HasGUI() {
		yes, err := p.YesNo(ctx, "請確認核准內容", text, "我已看過", "取消")
		if err != nil || !yes {
			_ = os.Remove(localApprovalPath(dir, req.ApprovalID))
			return errors.New("已取消；請不要在手機核准")
		}
	}
	req.Confirmed = true
	return saveLocalApproval(dir, req, now)
}

// This record does not defend against an attacker with the same user account:
// such an attacker can modify local state and perform other privileged actions.
// Remote or other-machine requests retain their existing execution rules.
func localRequesterMatches(dir, me string, row client.DutyApprovalV3, fields map[string]string, now time.Time) bool {
	if fields["requested_by"] != me || (row.Kind != "grant" && row.Kind != "revoke-machine") {
		return true
	}
	return checkLocalApproval(dir, row.ID, row.Text, now)
}

// cancelLocalApproval attempts server cancellation even if the caller context was cancelled.
func cancelLocalApproval(c *client.Client, id string, cause error) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := c.CancelApproval(ctx, id); err != nil {
		return fmt.Errorf("%v；無法取消伺服器請求，請不要在手機核准：%w", cause, err)
	}
	return cause
}
