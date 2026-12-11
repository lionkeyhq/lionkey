package client

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"

	core "lionkey.com.tw/core"
)

var (
	// ErrMissingStepUp indicates that vault initialization lacks its token.
	ErrMissingStepUp = errors.New("client: missing step-up token")
)

// PublicDevice is the device portion of vault initialization.
type PublicDevice struct {
	Kind    string `json:"kind"`
	Name    string `json:"name"`
	Alg     string `json:"alg"`
	EncPub  string `json:"enc_pub"`
	SignPub string `json:"sign_pub"`
}

// MachineSyncResponse is the strict response shape of /v2/machine/sync.
type MachineSyncResponse struct {
	Rosters []core.Roster `json:"rosters"`
	Items   []MachineItem `json:"items"`
}

// MachineItem is the opaque, signed item record returned to a machine.
type MachineItem struct {
	ItemID           string `json:"item_id"`
	Version          string `json:"version"`
	Label            string `json:"label"`
	Ciphertext       string `json:"ciphertext"`
	ItemSig          string `json:"item_sig"`
	ItemSignedByPub  string `json:"item_signed_by_pub"`
	WrappedDEK       string `json:"wrapped_dek"`
	GrantSig         string `json:"grant_sig"`
	GrantSignedByPub string `json:"grant_signed_by_pub"`
	// AllowedCommands is the owner-set command policy: a JSON string such as
	// `[["git","push"]]`, or null when the item is unrestricted. It is unsigned.
	AllowedCommands *string `json:"allowed_commands"`
}

// PutItemPolicy replaces the item policy for the given item. A nil allowed
// list clears the policy on the server.
func (c *Client) PutItemPolicy(ctx context.Context, itemID string, allowed [][]string) error {
	if itemID == "" {
		return ErrInvalidState
	}
	data, err := json.Marshal(struct {
		ItemID          string     `json:"item_id"`
		AllowedCommands [][]string `json:"allowed_commands"`
	}{itemID, allowed})
	if err != nil {
		return fmt.Errorf("client: encode item policy: %w", err)
	}
	response, err := c.request(ctx, http.MethodPut, "/v3/item-policies", data, true, nil)
	if err != nil {
		return err
	}
	var result struct {
		OK bool `json:"ok"`
	}
	if err := decodeStrict(response, &result); err != nil {
		return fmt.Errorf("client: decode item policy response: %w", err)
	}
	if !result.OK {
		return errors.New("client: item policy was not accepted")
	}
	return nil
}

// EnrollmentMessage returns the exact message signed by an enrolling device.
func EnrollmentMessage(kind, name, encPub, signPub string, timestamp int64) string {
	return "lk2/enroll|" + kind + "|" + name + "|" + encPub + "|" + signPub + "|" + strconv.FormatInt(timestamp, 10)
}

// SignEnrollment signs the exact Worker enrollment proof message.
func SignEnrollment(private ed25519.PrivateKey, kind, name, encPub, signPub string, timestamp int64) (string, error) {
	if len(private) != ed25519.PrivateKeySize {
		return "", ErrInvalidState
	}
	return core.EncodeBase64(ed25519.Sign(private, []byte(EnrollmentMessage(kind, name, encPub, signPub, timestamp)))), nil
}

// EnrollmentMessageV3 binds the pairing code and commitment to the device proof.
func EnrollmentMessageV3(name, encPub, signPub string, timestamp int64, pairCode, commit string) string {
	return "lk3/enroll|machine|" + name + "|" + encPub + "|" + signPub + "|" + strconv.FormatInt(timestamp, 10) + "|" + pairCode + "|" + commit
}

// SignEnrollmentV3 signs the enrollment proof for a pairing ceremony.
func SignEnrollmentV3(private ed25519.PrivateKey, name, encPub, signPub string, timestamp int64, pairCode, commit string) (string, error) {
	if len(private) != ed25519.PrivateKeySize {
		return "", ErrInvalidState
	}
	return core.EncodeBase64(ed25519.Sign(private, []byte(EnrollmentMessageV3(name, encPub, signPub, timestamp, pairCode, commit)))), nil
}
