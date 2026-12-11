package client

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
)

// VaultStatusV3 is the status of a vault as reported by the v3 API.
type VaultStatusV3 struct {
	VaultID     string `json:"vault_id,omitempty"`
	Initialized bool   `json:"initialized"`
	Armed       bool   `json:"armed"`
	RPID        string `json:"rp_id"`
	RecoveryKit bool   `json:"recovery_kit"`
}

// GenesisStartRequestV3 starts the genesis ceremony for a new vault.
type GenesisStartRequestV3 struct {
	Name                  string `json:"name"`
	Alg                   string `json:"alg"`
	EncPub                string `json:"enc_pub"`
	SignPub               string `json:"sign_pub"`
	Timestamp             int64  `json:"timestamp"`
	Proof                 string `json:"proof"`
	RegistrationChallenge string `json:"registration_challenge"`
	GenesisCode           string `json:"genesis_code"`
}

// GenesisStartResponseV3 is the reply to a genesis start request.
type GenesisStartResponseV3 struct {
	DeviceID   string `json:"device_id"`
	CeremonyID string `json:"ceremony_id"`
	URL        string `json:"url"`
}

// RecoverStartRequestV3 starts recovery of an existing vault.
type RecoverStartRequestV3 struct {
	Name      string `json:"name"`
	Alg       string `json:"alg"`
	EncPub    string `json:"enc_pub"`
	SignPub   string `json:"sign_pub"`
	Timestamp int64  `json:"timestamp"`
	Proof     string `json:"proof"`
}

// RecoverStartResponseV3 is the reply to a recovery start request.
type RecoverStartResponseV3 struct {
	DeviceID string `json:"device_id"`
}

// RegistrationStateV3 is the state of a WebAuthn registration ceremony.
type RegistrationStateV3 struct {
	State             string `json:"state"`
	CredentialID      string `json:"credential_id,omitempty"`
	AttestationObject string `json:"attestation_object,omitempty"`
	ClientDataJSON    string `json:"client_data_json,omitempty"`
}

// AppendLogResponseV3 reports the result of appending one log entry.
type AppendLogResponseV3 struct {
	OK   bool   `json:"ok"`
	Seq  uint64 `json:"seq"`
	Hash string `json:"hash"`
}

// LogPageV3 is one page of the append-only log. HeadSeq is -1 for an
// empty log.
type LogPageV3 struct {
	Entries []string `json:"entries"`
	HeadSeq int64    `json:"head_seq"`
}

// ArmResponseV3 reports that the vault is armed for a ceremony.
type ArmResponseV3 struct {
	CeremonyID string `json:"ceremony_id"`
	ArmedUntil int64  `json:"armed_until"`
	PairCode   string `json:"pair_code"`
}

// EnrollStartRequestV3 starts enrollment of a new device.
type EnrollStartRequestV3 struct {
	PairCode  string `json:"pair_code"`
	Name      string `json:"name"`
	Alg       string `json:"alg"`
	EncPub    string `json:"enc_pub"`
	SignPub   string `json:"sign_pub"`
	Timestamp int64  `json:"timestamp"`
	Proof     string `json:"proof"`
	Commit    string `json:"commit"`
}

// EnrollStartResponseV3 is the reply to an enrollment start request.
type EnrollStartResponseV3 struct {
	DeviceID   string `json:"device_id"`
	CeremonyID string `json:"ceremony_id"`
}

// CeremonyDeviceV3 describes the enrolling device in a ceremony.
type CeremonyDeviceV3 struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	EncPub  string `json:"enc_pub"`
	SignPub string `json:"sign_pub"`
}

// AssertionV3 is a WebAuthn assertion reported to the server.
type AssertionV3 struct {
	CredentialID      string `json:"credential_id"`
	AuthenticatorData string `json:"authenticator_data"`
	ClientDataJSON    string `json:"client_data_json"`
	Signature         string `json:"signature"`
}

// CeremonyStateV3 is the state of an enrollment ceremony.
type CeremonyStateV3 struct {
	State           string            `json:"state"`
	CommitCount     int               `json:"commit_count"`
	Device          *CeremonyDeviceV3 `json:"device,omitempty"`
	Commit          string            `json:"commit,omitempty"`
	NonceM          string            `json:"nonce_m,omitempty"`
	VerifierSignPub string            `json:"verifier_sign_pub,omitempty"`
	VaultID         string            `json:"vault_id,omitempty"`
	RN              string            `json:"r_n,omitempty"`
	Text            string            `json:"text,omitempty"`
	Approval        *AssertionV3      `json:"approval,omitempty"`
	Transport       string            `json:"transport,omitempty"`
	SasAttempts     int               `json:"sas_attempts,omitempty"`
}

// OKResponseV3 is the generic success reply of the v3 API.
type OKResponseV3 struct {
	OK      bool `json:"ok"`
	Already bool `json:"already,omitempty"`
}

// ProposalResponseV3 carries the URL of a proposed action.
type ProposalResponseV3 struct {
	URL string `json:"url"`
}

// ApprovalRequestV3 requests a new human approval.
type ApprovalRequestV3 struct {
	Kind     string `json:"kind"`
	Text     string `json:"text,omitempty"`
	Label    string `json:"label,omitempty"`
	Reason   string `json:"reason,omitempty"`
	TargetID string `json:"target_id,omitempty"`
	// RecoverSeq is the recover-machine log seq a cancel-recover request names.
	RecoverSeq uint64 `json:"recover_seq,omitempty"`
}

// ApprovalRequestResponseV3 is the reply to an approval request.
type ApprovalRequestResponseV3 struct {
	ApprovalID string `json:"approval_id"`
	URL        string `json:"url"`
	Existing   bool   `json:"existing,omitempty"`
}

// CancelApproval invalidates an unapproved request owned by this machine.
func (c *Client) CancelApproval(ctx context.Context, id string) error {
	return c.v3Call(ctx, http.MethodPost, "/v3/requests/"+url.PathEscape(id)+"/cancel", struct{}{}, true, nil, "cancel approval")
}

// DutyApprovalV3 is a pending human approval assigned to this device.
type DutyApprovalV3 struct {
	ID                string `json:"id"`
	Kind              string `json:"kind"`
	Text              string `json:"text"`
	CredentialID      string `json:"credential_id"`
	AuthenticatorData string `json:"authenticator_data"`
	ClientDataJSON    string `json:"client_data_json"`
	Signature         string `json:"signature"`
}

// DutyCeremonyV3 is a pending ceremony assigned to this device.
type DutyCeremonyV3 struct {
	ID    string `json:"id"`
	State string `json:"state"`
}

// RecoveryWrapNeedV3 is an item whose recovery wrap is missing.
type RecoveryWrapNeedV3 struct {
	ItemID  string `json:"item_id"`
	Version string `json:"version"`
}

// PendingRecoveryV3 is a recovery that has not taken effect yet.
type PendingRecoveryV3 struct {
	Seq         uint64 `json:"seq"`
	DeviceName  string `json:"device_name"`
	EffectiveAt int64  `json:"effective_at"`
}

type CardUnlockTokenV3 struct {
	ApprovalID  string `json:"approval_id"`
	UnlockToken string `json:"unlock_token"`
}

// DutiesV3 lists everything this device is expected to do.
type DutiesV3 struct {
	CardUnlockTokens    []CardUnlockTokenV3  `json:"card_unlock_tokens"`
	Approvals           []DutyApprovalV3     `json:"approvals"`
	Ceremonies          []DutyCeremonyV3     `json:"ceremonies"`
	RecoveryWrapsNeeded []RecoveryWrapNeedV3 `json:"recovery_wraps_needed"`
	PendingRecoveries   []PendingRecoveryV3  `json:"pending_recoveries"`
}

// PutItemRequestV3 stores a new item version.
type PutItemRequestV3 struct {
	ID              string `json:"id"`
	Version         string `json:"version"`
	Label           string `json:"label"`
	Title           string `json:"title"`
	Ciphertext      string `json:"ciphertext"`
	RecoveryWrap    string `json:"recovery_wrap"`
	RecoverySignPub string `json:"recovery_sign_pub,omitempty"`
	Sig             string `json:"sig"`
}

// GrantRequestV3 grants an item version to a device. ApprovalID is nil for
// a self-wrap, which is encoded as a JSON null.
type GrantRequestV3 struct {
	ItemID     string  `json:"item_id"`
	Version    string  `json:"version"`
	DeviceID   string  `json:"device_id"`
	WrappedDEK string  `json:"wrapped_dek"`
	Sig        string  `json:"sig"`
	ApprovalID *string `json:"approval_id"`
}

// LogHeadV3 is the head of the append-only log.
type LogHeadV3 struct {
	Seq  uint64 `json:"seq"`
	Hash string `json:"hash"`
}

// ApprovalRecordV3 records the human approval behind a grant.
type ApprovalRecordV3 struct {
	ID                string `json:"id"`
	Text              string `json:"text"`
	CredentialID      string `json:"credential_id"`
	AuthenticatorData string `json:"authenticator_data"`
	ClientDataJSON    string `json:"client_data_json"`
	Signature         string `json:"signature"`
}

// MachineItemV3 is one item version visible to a machine device.
type MachineItemV3 struct {
	ItemID          string            `json:"item_id"`
	Version         string            `json:"version"`
	Label           string            `json:"label"`
	Ciphertext      string            `json:"ciphertext"`
	RecoveryWrap    string            `json:"recovery_wrap"`
	ItemSig         string            `json:"item_sig"`
	ItemSignedBy    string            `json:"item_signed_by"`
	WrappedDEK      string            `json:"wrapped_dek"`
	GrantSig        string            `json:"grant_sig"`
	GrantSignedBy   string            `json:"grant_signed_by"`
	Approval        *ApprovalRecordV3 `json:"approval"`
	AllowedCommands *string           `json:"allowed_commands"`
}

// MachineSyncResponseV3 is the machine view of the vault. LogHead is nil
// for an empty log.
type MachineSyncResponseV3 struct {
	LogHead *LogHeadV3      `json:"log_head"`
	Items   []MachineItemV3 `json:"items"`
	Deleted []DeletedItemV3 `json:"deleted,omitempty"`
}

// ErrRecoveryWrapAlreadySet is returned by PutRecoveryWrap when the server
// reports that a recovery wrap is already set for the item.
var ErrRecoveryWrapAlreadySet = errors.New("client: recovery wrap already set")

// v3Call marshals body (a nil body sends no request body), performs the
// request, and decodes the response into out when out is non-nil.
func (c *Client) v3Call(ctx context.Context, method, path string, body any, sign bool, out any, what string) error {
	var data []byte
	if body != nil {
		var err error
		data, err = json.Marshal(body)
		if err != nil {
			return fmt.Errorf("client: encode %s: %w", what, err)
		}
	}
	response, err := c.request(ctx, method, path, data, sign, nil)
	if err != nil {
		return err
	}
	if out == nil {
		return nil
	}
	if err := decodeStrict(response, out); err != nil {
		return fmt.Errorf("client: decode %s response: %w", what, err)
	}
	return nil
}

// v3RequireOK turns a negative OKResponseV3 into an error.
func v3RequireOK(result OKResponseV3, what string) error {
	if !result.OK {
		return fmt.Errorf("client: %s rejected", what)
	}
	return nil
}

// GetVault fetches the vault status.
func (c *Client) GetVault(ctx context.Context) (VaultStatusV3, error) {
	var result VaultStatusV3
	err := c.v3Call(ctx, http.MethodGet, "/v3/vault", nil, false, &result, "vault status")
	return result, err
}

// GenesisStart starts the genesis ceremony for a new vault.
func (c *Client) GenesisStart(ctx context.Context, value GenesisStartRequestV3) (GenesisStartResponseV3, error) {
	var result GenesisStartResponseV3
	err := c.v3Call(ctx, http.MethodPost, "/v3/genesis", value, false, &result, "genesis start")
	return result, err
}

// RecoverStart starts recovery of an existing vault.
func (c *Client) RecoverStart(ctx context.Context, value RecoverStartRequestV3) (RecoverStartResponseV3, error) {
	var result RecoverStartResponseV3
	err := c.v3Call(ctx, http.MethodPost, "/v3/recover/start", value, false, &result, "recover start")
	return result, err
}

// Registration fetches the state of a WebAuthn registration ceremony.
func (c *Client) Registration(ctx context.Context, ceremonyID string) (RegistrationStateV3, error) {
	var result RegistrationStateV3
	err := c.v3Call(ctx, http.MethodGet, "/v3/registrations/"+url.PathEscape(ceremonyID), nil, true, &result, "registration")
	return result, err
}

// AppendLog appends one log entry; entryJSON must be valid JSON.
func (c *Client) AppendLog(ctx context.Context, entryJSON []byte) (AppendLogResponseV3, error) {
	var result AppendLogResponseV3
	if !json.Valid(entryJSON) {
		return result, errors.New("client: append log: entry is not valid JSON")
	}
	body := struct {
		Entry string `json:"entry"`
	}{string(entryJSON)}
	err := c.v3Call(ctx, http.MethodPost, "/v3/log", body, true, &result, "append log")
	return result, err
}

// GetLog fetches log entries after the given sequence number; after < 0
// fetches from the beginning.
func (c *Client) GetLog(ctx context.Context, after int64) (LogPageV3, error) {
	path := "/v3/log"
	if after >= 0 {
		path = fmt.Sprintf("/v3/log?after=%d", after)
	}
	var result LogPageV3
	err := c.v3Call(ctx, http.MethodGet, path, nil, true, &result, "get log")
	return result, err
}

// Arm arms the vault for a ceremony.
func (c *Client) Arm(ctx context.Context) (ArmResponseV3, error) {
	var result ArmResponseV3
	err := c.v3Call(ctx, http.MethodPost, "/v3/arm", struct{}{}, true, &result, "arm")
	return result, err
}

// EnrollStart starts enrollment of a new device.
func (c *Client) EnrollStart(ctx context.Context, value EnrollStartRequestV3) (EnrollStartResponseV3, error) {
	var result EnrollStartResponseV3
	err := c.v3Call(ctx, http.MethodPost, "/v3/enroll", value, false, &result, "enroll start")
	return result, err
}

// CeremonyState fetches the state of an enrollment ceremony.
func (c *Client) CeremonyState(ctx context.Context, id string) (CeremonyStateV3, error) {
	var result CeremonyStateV3
	err := c.v3Call(ctx, http.MethodGet, "/v3/ceremonies/"+url.PathEscape(id)+"/state", nil, true, &result, "ceremony state")
	return result, err
}

// PostNonce submits the device nonce for a ceremony.
func (c *Client) PostNonce(ctx context.Context, id, nonceM string) error {
	body := struct {
		NonceM string `json:"nonce_m"`
	}{nonceM}
	var result OKResponseV3
	if err := c.v3Call(ctx, http.MethodPost, "/v3/ceremonies/"+url.PathEscape(id)+"/nonce", body, true, &result, "post nonce"); err != nil {
		return err
	}
	return v3RequireOK(result, "post nonce")
}

// PostReveal submits the reveal value for a ceremony.
func (c *Client) PostReveal(ctx context.Context, id, rN string) error {
	body := struct {
		RN string `json:"r_n"`
	}{rN}
	var result OKResponseV3
	if err := c.v3Call(ctx, http.MethodPost, "/v3/ceremonies/"+url.PathEscape(id)+"/reveal", body, true, &result, "post reveal"); err != nil {
		return err
	}
	return v3RequireOK(result, "post reveal")
}

// PostProposal submits the proposal text for a ceremony.
func (c *Client) PostProposal(ctx context.Context, id, text string) (ProposalResponseV3, error) {
	body := struct {
		Text string `json:"text"`
	}{text}
	var result ProposalResponseV3
	err := c.v3Call(ctx, http.MethodPost, "/v3/ceremonies/"+url.PathEscape(id)+"/proposal", body, true, &result, "post proposal")
	return result, err
}

// AbortCeremony aborts a ceremony.
func (c *Client) AbortCeremony(ctx context.Context, id, reason string) error {
	body := struct {
		Reason string `json:"reason"`
	}{reason}
	var result OKResponseV3
	if err := c.v3Call(ctx, http.MethodPost, "/v3/ceremonies/"+url.PathEscape(id)+"/abort", body, true, &result, "abort ceremony"); err != nil {
		return err
	}
	return v3RequireOK(result, "abort ceremony")
}

// RequestApproval requests a new human approval.
func (c *Client) RequestApproval(ctx context.Context, value ApprovalRequestV3) (ApprovalRequestResponseV3, error) {
	switch value.Kind {
	case "set-recovery":
		if value.Text == "" || value.Label != "" || value.Reason != "" || value.TargetID != "" || value.RecoverSeq != 0 {
			return ApprovalRequestResponseV3{}, errors.New("client: invalid set-recovery approval request")
		}
	case "grant":
		if value.Label == "" || value.TargetID != "" || value.RecoverSeq != 0 {
			return ApprovalRequestResponseV3{}, errors.New("client: invalid grant approval request")
		}
	case "revoke-machine":
		if value.TargetID == "" || value.Label != "" || value.Reason != "" || value.RecoverSeq != 0 {
			return ApprovalRequestResponseV3{}, errors.New("client: invalid revoke-machine approval request")
		}
	case "cancel-recover", "freeze-recover":
		if value.RecoverSeq < 1 || value.Label != "" || value.Reason != "" || value.TargetID != "" {
			return ApprovalRequestResponseV3{}, errors.New("client: invalid recovery approval request")
		}
	default:
		return ApprovalRequestResponseV3{}, fmt.Errorf("client: invalid approval kind %q", value.Kind)
	}
	if value.Kind != "set-recovery" && value.Text != "" {
		return ApprovalRequestResponseV3{}, errors.New("client: unexpected approval text")
	}
	var result ApprovalRequestResponseV3
	err := c.v3Call(ctx, http.MethodPost, "/v3/requests", value, true, &result, "request approval")
	return result, err
}

// Duties fetches the duties assigned to this device.
func (c *Client) Duties(ctx context.Context) (DutiesV3, error) {
	var result DutiesV3
	err := c.v3Call(ctx, http.MethodGet, "/v3/machine/duties", nil, true, &result, "duties")
	return result, err
}

// ReportApproval reports the execution result of an approval. Result must
// be "done" or "rejected".
func (c *Client) ReportApproval(ctx context.Context, id, result, reason string) (OKResponseV3, error) {
	if result != "done" && result != "rejected" {
		return OKResponseV3{}, fmt.Errorf("client: invalid approval result %q", result)
	}
	body := struct {
		Result string `json:"result"`
		Reason string `json:"reason,omitempty"`
	}{result, reason}
	var decoded OKResponseV3
	if err := c.v3Call(ctx, http.MethodPost, "/v3/approvals/"+url.PathEscape(id)+"/executed", body, true, &decoded, "report approval"); err != nil {
		return OKResponseV3{}, err
	}
	if !decoded.OK {
		return decoded, errors.New("client: report approval rejected")
	}
	return decoded, nil
}

// PutItemV3 stores a new item version.
func (c *Client) PutItemV3(ctx context.Context, value PutItemRequestV3) error {
	var result OKResponseV3
	if err := c.v3Call(ctx, http.MethodPut, "/v3/items", value, true, &result, "put item"); err != nil {
		return err
	}
	return v3RequireOK(result, "put item")
}

// PutRecoveryWrap stores the recovery wrap for an item version. A 409
// "already_set" response is reported as ErrRecoveryWrapAlreadySet so that
// callers can treat it as fine with errors.Is.
func (c *Client) PutRecoveryWrap(ctx context.Context, itemID, version, wrap, recoverySignPub string) error {
	body := struct {
		ItemID          string `json:"item_id"`
		Version         string `json:"version"`
		RecoveryWrap    string `json:"recovery_wrap"`
		RecoverySignPub string `json:"recovery_sign_pub"`
	}{itemID, version, wrap, recoverySignPub}
	data, err := json.Marshal(body)
	if err != nil {
		return fmt.Errorf("client: encode recovery wrap: %w", err)
	}
	response, err := c.request(ctx, http.MethodPost, "/v3/items/recovery-wrap", data, true, nil)
	if err != nil {
		var httpErr *HTTPError
		if errors.As(err, &httpErr) && httpErr.StatusCode == http.StatusConflict && httpErr.ServerError == "already_set" {
			return ErrRecoveryWrapAlreadySet
		}
		return err
	}
	var result OKResponseV3
	if err := decodeStrict(response, &result); err != nil {
		return fmt.Errorf("client: decode recovery wrap response: %w", err)
	}
	return v3RequireOK(result, "recovery wrap")
}

// PutGrantV3 grants an item version to a device.
func (c *Client) PutGrantV3(ctx context.Context, value GrantRequestV3) error {
	var result OKResponseV3
	if err := c.v3Call(ctx, http.MethodPost, "/v3/grants", value, true, &result, "put grant"); err != nil {
		return err
	}
	return v3RequireOK(result, "put grant")
}

// MachineSyncV3 fetches the machine view of the vault.
func (c *Client) MachineSyncV3(ctx context.Context) (MachineSyncResponseV3, error) {
	var result MachineSyncResponseV3
	err := c.v3Call(ctx, http.MethodGet, "/v3/machine/sync", nil, true, &result, "machine sync")
	return result, err
}

// RetireSelf revokes the signing device after a failed confirmation.
func (c *Client) RetireSelf(ctx context.Context) error {
	var result OKResponseV3
	if err := c.v3Call(ctx, http.MethodPost, "/v3/devices/self/retire", struct{}{}, true, &result, "retire device"); err != nil {
		return err
	}
	return v3RequireOK(result, "retire device")
}

// ConfirmSelf completes enrollment on the server after the local confirmation code was checked.
func (c *Client) ConfirmSelf(ctx context.Context) error {
	var result OKResponseV3
	if err := c.v3Call(ctx, http.MethodPost, "/v3/devices/self/confirm", struct{}{}, true, &result, "confirm device"); err != nil {
		return err
	}
	return v3RequireOK(result, "confirm device")
}

// DeviceStatusV3 is the minimal cloud status of a device.
type DeviceStatusV3 struct {
	ID     string `json:"id"`
	Status string `json:"status"`
}

// DeviceStatuses fetches the cloud status overlay using device authentication.
func (c *Client) DeviceStatuses(ctx context.Context) ([]DeviceStatusV3, error) {
	var rows []DeviceStatusV3
	if err := c.v3Call(ctx, http.MethodGet, "/v3/devices/status", nil, true, &rows, "device statuses"); err != nil {
		return nil, err
	}
	return rows, nil
}
