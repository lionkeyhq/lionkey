package client

import (
	"context"
	"errors"
	"net/http"
	"strings"
)

// ErrStaleTier indicates that the submitted tier sequence number is not newer than the cloud state.
var ErrStaleTier = errors.New("tier sequence is not newer")

func validTierID(id string) bool {
	if id == "" || len(id) > 128 {
		return false
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_') {
			return false
		}
	}
	return true
}

func isTierConflictError(err error) bool {
	if err == nil {
		return false
	}
	var statusIface interface{ StatusCode() int }
	if errors.As(err, &statusIface) && statusIface.StatusCode() == http.StatusConflict {
		return true
	}
	msg := err.Error()
	return strings.Contains(msg, "409") || strings.Contains(msg, "stale")
}

// TierSeq fetches the latest recorded tier sequence number for an item (0 if none).
func (c *Client) TierSeq(ctx context.Context, itemID string) (uint64, error) {
	if !validTierID(itemID) {
		return 0, errors.New("client: invalid item id")
	}
	var out struct {
		Seq *uint64 `json:"seq"`
	}
	if err := c.v3Call(ctx, http.MethodGet, "/v3/tiers/"+itemID, nil, true, &out, "tier seq"); err != nil {
		return 0, err
	}
	if out.Seq == nil {
		return 0, errors.New("client: missing seq in tier response")
	}
	return *out.Seq, nil
}

// RecordTierSeq records a newly claimed tier sequence number for an item.
func (c *Client) RecordTierSeq(ctx context.Context, itemID, approvalID, text string, seq uint64) error {
	if !validTierID(itemID) {
		return errors.New("client: invalid item id")
	}
	if !validTierID(approvalID) {
		return errors.New("client: invalid approval id")
	}
	body := struct {
		ApprovalID string `json:"approval_id"`
		Seq        uint64 `json:"seq"`
		Text       string `json:"text"`
	}{
		ApprovalID: approvalID,
		Seq:        seq,
		Text:       text,
	}
	if err := c.v3Call(ctx, http.MethodPost, "/v3/tiers/"+itemID, body, true, nil, "record tier seq"); err != nil {
		if isTierConflictError(err) {
			return ErrStaleTier
		}
		return err
	}
	return nil
}
