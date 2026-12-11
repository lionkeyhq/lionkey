package client

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
)

// DeletedItemV3 is a signed item tombstone reported by machine sync.
type DeletedItemV3 struct {
	ItemID    string `json:"item_id"`
	Version   string `json:"version"`
	DeletedBy string `json:"deleted_by"`
	Sig       string `json:"sig"`
}

// CardCreatedV3 is the reply to POST /v3/cards.
type CardCreatedV3 struct {
	CardID  string `json:"card_id"`
	Created int64  `json:"created"`
}

// CardEvalV3 is an OPRF evaluation; Nonce and AttemptsLeft are set only for unsigned (counted) evaluations.
type CardEvalV3 struct {
	Evaluated    string `json:"evaluated"`
	Nonce        string `json:"nonce,omitempty"`
	AttemptsLeft int    `json:"attempts_left,omitempty"`
}

// CardInfoV3 is one recovery card as listed by GET /v3/cards.
type CardInfoV3 struct {
	CardID      string `json:"card_id"`
	Created     int64  `json:"created"`
	Attempts    int    `json:"attempts"`
	LockedUntil int64  `json:"locked_until"`
	RevokedAt   *int64 `json:"revoked_at"`
}

// ApprovalLinkV3 is an approval the owner opens on the phone.
type ApprovalLinkV3 struct {
	ApprovalID string `json:"approval_id"`
	URL        string `json:"url"`
}

// CardRevokeV3 is the reply to a card revoke: either done (OK) or an owner passkey approval to open (ApprovalID, URL).
type CardRevokeV3 struct {
	OK         bool   `json:"ok,omitempty"`
	ApprovalID string `json:"approval_id,omitempty"`
	URL        string `json:"url,omitempty"`
}

// CardLockedError reports a card locked after too many wrong passwords (HTTP 423) until Until (Unix ms).
type CardLockedError struct{ Until int64 }

// Error implements the error interface.
func (e *CardLockedError) Error() string { return "client: recovery card locked" }

// ErrCardRevoked is returned when the server reports the card revoked (HTTP 410).
var ErrCardRevoked = errors.New("client: recovery card revoked")

// cardErrLockedOrRevoked maps HTTP 423/410 card errors to CardLockedError/ErrCardRevoked.
func cardErrLockedOrRevoked(err error) error {
	var httpErr *HTTPError
	if !errors.As(err, &httpErr) {
		return err
	}
	switch httpErr.StatusCode {
	case http.StatusLocked:
		return &CardLockedError{Until: httpErr.LockedUntil}
	case http.StatusGone:
		return fmt.Errorf("%w", ErrCardRevoked)
	}
	return err
}

// cardErrRevoked maps an HTTP 410 revoke reply to ErrCardRevoked.
func cardErrRevoked(err error) error {
	var httpErr *HTTPError
	if errors.As(err, &httpErr) && httpErr.StatusCode == http.StatusGone {
		return fmt.Errorf("%w", ErrCardRevoked)
	}
	return err
}

// MarkLAN marks a ceremony as continuing over the LAN.
func (c *Client) MarkLAN(ctx context.Context, id string) error {
	if id == "" {
		return errors.New("client: MarkLAN: missing id")
	}
	var result OKResponseV3
	if err := c.v3Call(ctx, http.MethodPost, "/v3/ceremonies/"+url.PathEscape(id)+"/lan", struct{}{}, true, &result, "mark lan"); err != nil {
		return err
	}
	return v3RequireOK(result, "mark lan")
}

// RetryCeremony returns an approved ceremony to proposed after the owner's code did not verify (the third retry aborts it).
func (c *Client) RetryCeremony(ctx context.Context, id string) error {
	if id == "" {
		return errors.New("client: RetryCeremony: missing id")
	}
	var result OKResponseV3
	if err := c.v3Call(ctx, http.MethodPost, "/v3/ceremonies/"+url.PathEscape(id)+"/retry", struct{}{}, true, &result, "retry ceremony"); err != nil {
		return err
	}
	return v3RequireOK(result, "retry ceremony")
}

// CreateCard creates a new recovery card bound to a reset public key.
func (c *Client) CreateCard(ctx context.Context, resetPub string) (CardCreatedV3, error) {
	if resetPub == "" {
		return CardCreatedV3{}, errors.New("client: CreateCard: missing reset_pub")
	}
	body := struct {
		ResetPub string `json:"reset_pub"`
	}{resetPub}
	var result CardCreatedV3
	if err := c.v3Call(ctx, http.MethodPost, "/v3/cards", body, true, &result, "create card"); err != nil {
		return CardCreatedV3{}, err
	}
	return result, nil
}

// EvaluateCard evaluates the card OPRF on a blinded password, signed when signed is true.
func (c *Client) EvaluateCard(ctx context.Context, id, blinded string, signed bool, unlockToken ...string) (CardEvalV3, error) {
	if id == "" {
		return CardEvalV3{}, errors.New("client: EvaluateCard: missing id")
	}
	if blinded == "" {
		return CardEvalV3{}, errors.New("client: EvaluateCard: missing blinded")
	}
	body := struct {
		Blinded     string `json:"blinded"`
		UnlockToken string `json:"unlock_token,omitempty"`
	}{Blinded: blinded}
	if len(unlockToken) > 0 {
		body.UnlockToken = unlockToken[0]
	}
	if body.UnlockToken != "" {
		signed = true
	}
	var result CardEvalV3
	if err := c.v3Call(ctx, http.MethodPost, "/v3/cards/"+url.PathEscape(id)+"/evaluate", body, signed, &result, "evaluate card"); err != nil {
		return CardEvalV3{}, cardErrLockedOrRevoked(err)
	}
	if result.Evaluated == "" || ((!signed || body.UnlockToken != "") && result.Nonce == "") {
		return CardEvalV3{}, errors.New("client: EvaluateCard: empty evaluation")
	}
	return result, nil
}

// CardSuccess reports a successful recovery-card use with its nonce and signature.
func (c *Client) CardSuccess(ctx context.Context, id, nonce, sig string) error {
	if id == "" {
		return errors.New("client: CardSuccess: missing id")
	}
	if nonce == "" {
		return errors.New("client: CardSuccess: missing nonce")
	}
	if sig == "" {
		return errors.New("client: CardSuccess: missing sig")
	}
	body := struct {
		Nonce string `json:"nonce"`
		Sig   string `json:"sig"`
	}{nonce, sig}
	var result OKResponseV3
	if err := c.v3Call(ctx, http.MethodPost, "/v3/cards/"+url.PathEscape(id)+"/success", body, false, &result, "card success"); err != nil {
		return cardErrLockedOrRevoked(err)
	}
	return v3RequireOK(result, "card success")
}

// CardUnlockTokens returns unconsumed unlock tokens bound to this device.
func (c *Client) CardUnlockTokens(ctx context.Context) ([]CardUnlockTokenV3, error) {
	var result struct {
		Tokens []CardUnlockTokenV3 `json:"card_unlock_tokens"`
	}
	err := c.v3Call(ctx, http.MethodGet, "/v3/cards/unlock-tokens", nil, true, &result, "card unlock tokens")
	return result.Tokens, err
}

// CardUnlockRequest asks the server for an owner approval link to unlock a card.
func (c *Client) CardUnlockRequest(ctx context.Context, id string) (ApprovalLinkV3, error) {
	if id == "" {
		return ApprovalLinkV3{}, errors.New("client: CardUnlockRequest: missing id")
	}
	var result ApprovalLinkV3
	if err := c.v3Call(ctx, http.MethodPost, "/v3/cards/"+url.PathEscape(id)+"/unlock-request", struct{}{}, true, &result, "card unlock request"); err != nil {
		return ApprovalLinkV3{}, cardErrLockedOrRevoked(err)
	}
	return result, nil
}

// RevokeCard revokes a card, possibly returning an owner approval to open instead.
func (c *Client) RevokeCard(ctx context.Context, id string) (CardRevokeV3, error) {
	if id == "" {
		return CardRevokeV3{}, errors.New("client: RevokeCard: missing id")
	}
	var result CardRevokeV3
	if err := c.v3Call(ctx, http.MethodPost, "/v3/cards/"+url.PathEscape(id)+"/revoke", struct{}{}, true, &result, "revoke card"); err != nil {
		return CardRevokeV3{}, cardErrRevoked(err)
	}
	if !result.OK && (result.ApprovalID == "" || result.URL == "") {
		return CardRevokeV3{}, errors.New("client: RevokeCard: incomplete reply")
	}
	return result, nil
}

// ListCards lists the caller's recovery cards.
func (c *Client) ListCards(ctx context.Context) ([]CardInfoV3, error) {
	var out struct {
		Cards []CardInfoV3 `json:"cards"`
	}
	if err := c.v3Call(ctx, http.MethodGet, "/v3/cards", nil, true, &out, "list cards"); err != nil {
		return nil, err
	}
	if out.Cards == nil {
		out.Cards = []CardInfoV3{}
	}
	return out.Cards, nil
}

// DeleteItem signs and posts an item tombstone for the given version.
func (c *Client) DeleteItem(ctx context.Context, id, version, sig string) error {
	if id == "" {
		return errors.New("client: DeleteItem: missing id")
	}
	if version == "" {
		return errors.New("client: DeleteItem: missing version")
	}
	if sig == "" {
		return errors.New("client: DeleteItem: missing sig")
	}
	body := struct {
		Version string `json:"version"`
		Sig     string `json:"sig"`
	}{version, sig}
	var result OKResponseV3
	if err := c.v3Call(ctx, http.MethodPost, "/v3/items/"+url.PathEscape(id)+"/delete", body, true, &result, "delete item"); err != nil {
		return err
	}
	return v3RequireOK(result, "delete item")
}

// RemoveOwnGrants removes the caller's grants on an item.
func (c *Client) RemoveOwnGrants(ctx context.Context, itemID string) error {
	if itemID == "" {
		return errors.New("client: RemoveOwnGrants: missing item_id")
	}
	body := struct {
		ItemID string `json:"item_id"`
	}{itemID}
	var result OKResponseV3
	if err := c.v3Call(ctx, http.MethodPost, "/v3/grants/remove", body, true, &result, "remove own grants"); err != nil {
		return err
	}
	return v3RequireOK(result, "remove own grants")
}
