package client

import (
	"context"
	"errors"
	"net/http"
)

func validMountHash(h string) bool {
	if len(h) != 64 {
		return false
	}
	for i := 0; i < len(h); i++ {
		c := h[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

// MountStatus checks whether a recorded per-project mount grant is still active in the cloud.
func (c *Client) MountStatus(ctx context.Context, textSHA256 string) (bool, error) {
	if !validMountHash(textSHA256) {
		return false, errors.New("client: invalid mount hash")
	}
	var out struct {
		Active *bool `json:"active"`
	}
	if err := c.v3Call(ctx, http.MethodGet, "/v3/mounts/"+textSHA256, nil, true, &out, "mount status"); err != nil {
		return false, err
	}
	if out.Active == nil {
		return false, errors.New("client: missing active in mount status response")
	}
	return *out.Active, nil
}

// RecordMount records a newly claimed per-project mount approval in the cloud.
func (c *Client) RecordMount(ctx context.Context, itemID, approvalID, text string) error {
	if !validTierID(itemID) {
		return errors.New("client: invalid item id")
	}
	if !validTierID(approvalID) {
		return errors.New("client: invalid approval id")
	}
	body := struct {
		Item       string `json:"item"`
		ApprovalID string `json:"approval_id"`
		Text       string `json:"text"`
	}{
		Item:       itemID,
		ApprovalID: approvalID,
		Text:       text,
	}
	return c.v3Call(ctx, http.MethodPost, "/v3/mounts", body, true, nil, "record mount")
}

// RevokeMount revokes a previously recorded per-project mount grant in the cloud.
func (c *Client) RevokeMount(ctx context.Context, textSHA256 string) error {
	if !validMountHash(textSHA256) {
		return errors.New("client: invalid mount hash")
	}
	return c.v3Call(ctx, http.MethodPost, "/v3/mounts/"+textSHA256+"/revoke", struct{}{}, true, nil, "revoke mount")
}
