package client

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
)

// ErrAlreadyClaimed indicates that a use approval has already been claimed or is not approved.
var ErrAlreadyClaimed = errors.New("use approval already claimed")

// UseStatusV3 is the status response for a v3 use approval request.
type UseStatusV3 struct {
	State             string `json:"state"`
	CredentialID      string `json:"credential_id,omitempty"`
	AuthenticatorData string `json:"authenticator_data,omitempty"`
	ClientDataJSON    string `json:"client_data_json,omitempty"`
	Signature         string `json:"signature,omitempty"`
}

func validUseApprovalID(id string) bool {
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

func isUseConflictError(err error) bool {
	if err == nil {
		return false
	}
	var statusIface interface{ StatusCode() int }
	if errors.As(err, &statusIface) && statusIface.StatusCode() == http.StatusConflict {
		return true
	}
	msg := err.Error()
	return strings.Contains(msg, "409") || strings.Contains(msg, "conflict")
}

// RequestUse submits a device-signed request for an owner-passkey use approval.
func (c *Client) RequestUse(ctx context.Context, text string) (ApprovalRequestResponseV3, error) {
	body := struct {
		Kind string `json:"kind"`
		Text string `json:"text"`
	}{
		Kind: "use",
		Text: text,
	}
	var out ApprovalRequestResponseV3
	if err := c.v3Call(ctx, http.MethodPost, "/v3/requests", body, true, &out, "request use"); err != nil {
		return ApprovalRequestResponseV3{}, err
	}
	return out, nil
}

// UseStatus fetches the current state and optional assertion for a use approval request.
func (c *Client) UseStatus(ctx context.Context, id string) (UseStatusV3, error) {
	if !validUseApprovalID(id) {
		return UseStatusV3{}, errors.New("client: invalid use approval id")
	}
	var out UseStatusV3
	if err := c.v3Call(ctx, http.MethodGet, "/v3/use/"+id, nil, true, &out, "use status"); err != nil {
		return UseStatusV3{}, err
	}
	switch out.State {
	case "pending", "approved", "claimed", "expired":
		return out, nil
	default:
		return UseStatusV3{}, fmt.Errorf("client: unknown use approval state %q", out.State)
	}
}

// ClaimUse marks an approved use request as claimed.
func (c *Client) ClaimUse(ctx context.Context, id string) error {
	if !validUseApprovalID(id) {
		return errors.New("client: invalid use approval id")
	}
	if err := c.v3Call(ctx, http.MethodPost, "/v3/use/"+id+"/claim", nil, true, nil, "claim use"); err != nil {
		if isUseConflictError(err) {
			return ErrAlreadyClaimed
		}
		return err
	}
	return nil
}
