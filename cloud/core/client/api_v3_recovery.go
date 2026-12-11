package client

import (
	"context"
	"net/http"
)

// RecoveryItemV3 is one item returned to a recovered machine by the server.
type RecoveryItemV3 struct {
	ItemID       string `json:"item_id"`
	Version      string `json:"version"`
	Label        string `json:"label"`
	Ciphertext   string `json:"ciphertext"`
	RecoveryWrap string `json:"recovery_wrap"`
	ItemSig      string `json:"item_sig"`
	ItemSignedBy string `json:"item_signed_by"`
}

// RecoveryItemsResponseV3 lists all items for a recovered machine.
type RecoveryItemsResponseV3 struct {
	Items []RecoveryItemV3 `json:"items"`
}

// RecoveryItems fetches the item set for a recovered machine; 403 until the server activated it.
func (c *Client) RecoveryItems(ctx context.Context) (RecoveryItemsResponseV3, error) {
	var out RecoveryItemsResponseV3
	if err := c.v3Call(ctx, http.MethodGet, "/v3/recovery/items", nil, true, &out, "recovery items"); err != nil {
		return RecoveryItemsResponseV3{}, err
	}
	return out, nil
}

// RequestCancelRecover requests an owner-passkey approval to cancel a pending recovery.
func (c *Client) RequestCancelRecover(ctx context.Context, recoverSeq uint64) (ApprovalRequestResponseV3, error) {
	return c.RequestApproval(ctx, ApprovalRequestV3{Kind: "cancel-recover", RecoverSeq: recoverSeq})
}

// RequestFreezeRecover requests an owner-passkey approval to extend a pending recovery.
func (c *Client) RequestFreezeRecover(ctx context.Context, recoverSeq uint64) (ApprovalRequestResponseV3, error) {
	return c.RequestApproval(ctx, ApprovalRequestV3{Kind: "freeze-recover", RecoverSeq: recoverSeq})
}
