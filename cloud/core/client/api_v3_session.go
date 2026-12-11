package client

import (
	"context"
	"errors"
	"net/http"
)

func validSessionHash(h string) bool {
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

// SessionStatus checks whether a recorded work-session grant is still active in the cloud.
func (c *Client) SessionStatus(ctx context.Context, textSHA256 string) (bool, error) {
	if !validSessionHash(textSHA256) {
		return false, errors.New("client: invalid session hash")
	}
	var out struct {
		Active *bool `json:"active"`
	}
	if err := c.v3Call(ctx, http.MethodGet, "/v3/sessions/"+textSHA256, nil, true, &out, "session status"); err != nil {
		return false, err
	}
	if out.Active == nil {
		return false, errors.New("client: missing active in session status response")
	}
	return *out.Active, nil
}

// RecordSession records a newly claimed work-session approval in the cloud.
func (c *Client) RecordSession(ctx context.Context, approvalID, text string) error {
	if !validTierID(approvalID) {
		return errors.New("client: invalid approval id")
	}
	body := struct {
		ApprovalID string `json:"approval_id"`
		Text       string `json:"text"`
	}{
		ApprovalID: approvalID,
		Text:       text,
	}
	return c.v3Call(ctx, http.MethodPost, "/v3/sessions", body, true, nil, "record session")
}

// RevokeSession revokes a previously recorded work-session grant in the cloud.
func (c *Client) RevokeSession(ctx context.Context, textSHA256 string) error {
	if !validSessionHash(textSHA256) {
		return errors.New("client: invalid session hash")
	}
	return c.v3Call(ctx, http.MethodPost, "/v3/sessions/"+textSHA256+"/revoke", struct{}{}, true, nil, "revoke session")
}
