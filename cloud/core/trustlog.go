package core

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"
)

// RecoveryDelayMS is the waiting period before a recovered machine becomes active.
const RecoveryDelayMS = 72 * 60 * 60 * 1000

// RecoveryFreezeMS is the extension added by each freeze.
const RecoveryFreezeMS = 7 * 24 * 60 * 60 * 1000

// Assertion describes a passkey assertion.
type Assertion struct {
	CredentialID      string `json:"credential_id"`
	AuthenticatorData string `json:"authenticator_data"`
	ClientDataJSON    string `json:"client_data_json"`
	Signature         string `json:"signature"`
}

// Passkey describes a registered passkey.
type Passkey struct {
	ID   string `json:"id"`
	COSE string `json:"cose"`
}

// LogEntry describes a signed trust log entry.
type LogEntry struct {
	Seq      uint64     `json:"seq"`
	Prev     string     `json:"prev"`
	Type     string     `json:"type"`
	Text     string     `json:"text"`
	Approval *Assertion `json:"approval,omitempty"`
	Passkeys []Passkey  `json:"passkeys,omitempty"`
	Extra    string     `json:"extra,omitempty"`
	Signer   string     `json:"signer"`
	Sig      string     `json:"sig"`
}

// Machine describes a machine in the trust state.
type Machine struct {
	ID, NameSHA256  string
	EncPub, SignPub []byte
	AddedSeq        uint64
	Revoked         bool
	RevokedFrom     int64
	ViaRecovery     bool
	ActiveFrom      int64
}

// PendingRecovery describes a recovery operation and its status.
type PendingRecovery struct {
	Seq               uint64
	Machine           string
	Revoke            []string
	Issued, Effective int64
	Cancelled         bool
	FreezeCount       uint64
}

// Relabel records a signed label change.
type RecoveryRotation struct {
	Seq                                uint64
	Signer                             string
	Salt, RecoveryPub, RecoverySignPub []byte
	Effective                          int64
}

type Relabel struct {
	Seq               uint64
	Machine, From, To string
}

// TrustState describes the accumulated trust log state.
type TrustState struct {
	VaultID, RPID, Origin, Head                string
	Seq                                        uint64
	Initialized                                bool
	Passkeys                                   map[string][]byte
	Machines                                   map[string]*Machine
	Recoveries                                 map[uint64]*PendingRecovery
	Rotation                                   *RecoveryRotation
	RecoverySalt, RecoveryPub, RecoverySignPub []byte
	GrantRevocations                           map[string]int64
	Nonces                                     map[string]uint64
	Relabels                                   map[string][]Relabel
}

// Verifier describes passkey verification operations.
type Verifier interface {
	// VerifyAssertion checks an assertion against a passkey.
	VerifyAssertion(cose []byte, rpID, origin, text string, a Assertion) error
	// CheckCOSE validates a passkey public key.
	CheckCOSE(cose []byte) error
}

// LogError describes an entry rejection and its reason.
type LogError struct {
	Seq    uint64
	Reason string
}

// Error returns the entry rejection message.
func (e *LogError) Error() string { return fmt.Sprintf("trust log entry %d: %s", e.Seq, e.Reason) }

// ErrUntrustedPasskey indicates an assertion uses an unknown passkey.
var ErrUntrustedPasskey = errors.New("untrusted passkey")
var logType = regexp.MustCompile(`^[a-z][a-z-]{0,31}$`)

func logObject(raw []byte, required, optional []string) (map[string]json.RawMessage, error) {
	var m map[string]json.RawMessage
	if !utf8.Valid(raw) || json.Unmarshal(raw, &m) != nil || m == nil {
		return nil, errInput
	}
	allowed := map[string]bool{}
	for _, k := range required {
		allowed[k] = true
	}
	for _, k := range optional {
		allowed[k] = true
	}
	for k, v := range m {
		if !allowed[k] || string(v) == "null" {
			return nil, errInput
		}
	}
	for _, k := range required {
		if _, ok := m[k]; !ok {
			return nil, errInput
		}
	}
	return m, nil
}
func logString(raw json.RawMessage, newline bool) (string, error) {
	var s string
	if json.Unmarshal(raw, &s) != nil {
		return "", errInput
	}
	for i := 0; i < len(s); i++ {
		if (s[i] < 32 || s[i] > 126) && !(newline && s[i] == '\n') {
			return "", errInput
		}
	}
	return s, nil
}
func logID(s string, n int) bool { return canonicalIDValid(s, n) }
func logB64(s string, n int) bool {
	if len(s) == 0 || len(s) > n {
		return false
	}
	b, e := DecodeBase64(s)
	return e == nil && len(b) > 0
}
func logNumbersValid(b []byte) bool {
	for i := 0; i < len(b); i++ {
		if b[i] == '"' {
			for i++; i < len(b); i++ {
				if b[i] == '\\' {
					i++
				} else if b[i] == '"' {
					break
				}
			}
			continue
		}
		if b[i] == '-' || b[i] >= '0' && b[i] <= '9' {
			start := i
			for i+1 < len(b) && (b[i+1] >= '0' && b[i+1] <= '9' || strings.ContainsRune(".eE+-", rune(b[i+1]))) {
				i++
			}
			if !canonicalDecimal.Match(b[start : i+1]) {
				return false
			}
		}
	}
	return true
}

// ParseLogEntryJSON parses and validates a JSON log entry.
func ParseLogEntryJSON(b []byte) (LogEntry, error) {
	var e LogEntry
	fail := func() (LogEntry, error) { return LogEntry{}, errInput }
	if len(b) > 65536 || !logNumbersValid(b) {
		return fail()
	}
	m, err := logObject(b, []string{"seq", "prev", "type", "text", "signer", "sig"}, []string{"approval", "passkeys", "extra"})
	if err != nil {
		return fail()
	}
	seq := string(m["seq"])
	if !canonicalDecimal.MatchString(seq) {
		return fail()
	}
	e.Seq, err = strconv.ParseUint(seq, 10, 64)
	if err != nil || e.Seq > 1<<53-1 {
		return fail()
	}
	fields := []struct {
		k       string
		p       *string
		newline bool
	}{{"prev", &e.Prev, false}, {"type", &e.Type, false}, {"text", &e.Text, true}, {"signer", &e.Signer, false}, {"sig", &e.Sig, false}}
	for _, f := range fields {
		*f.p, err = logString(m[f.k], f.newline)
		if err != nil {
			return fail()
		}
	}
	sig, err := DecodeBase64(e.Sig)
	if (e.Prev != "-" && !ValidVaultIDHex(e.Prev)) || !logType.MatchString(e.Type) || len(e.Text) == 0 || len(e.Text) > 16384 || !logID(e.Signer, 128) || err != nil || len(sig) != 64 {
		return fail()
	}
	if raw, ok := m["approval"]; ok {
		a, er := logObject(raw, []string{"credential_id", "authenticator_data", "client_data_json", "signature"}, nil)
		if er != nil {
			return fail()
		}
		e.Approval = &Assertion{}
		for _, f := range []struct {
			k string
			p *string
		}{{"credential_id", &e.Approval.CredentialID}, {"authenticator_data", &e.Approval.AuthenticatorData}, {"client_data_json", &e.Approval.ClientDataJSON}, {"signature", &e.Approval.Signature}} {
			*f.p, err = logString(a[f.k], false)
			if err != nil {
				return fail()
			}
		}
		if !logID(e.Approval.CredentialID, 1366) || !logB64(e.Approval.AuthenticatorData, 65536) || !logB64(e.Approval.ClientDataJSON, 65536) || !logB64(e.Approval.Signature, 65536) {
			return fail()
		}
	}
	if raw, ok := m["passkeys"]; ok {
		var list []json.RawMessage
		if json.Unmarshal(raw, &list) != nil || len(list) == 0 {
			return fail()
		}
		for _, item := range list {
			p, er := logObject(item, []string{"id", "cose"}, nil)
			if er != nil {
				return fail()
			}
			id, er := logString(p["id"], false)
			if er != nil {
				return fail()
			}
			cose, er := logString(p["cose"], false)
			if er != nil || !logID(id, 1366) || !logB64(cose, 2048) {
				return fail()
			}
			e.Passkeys = append(e.Passkeys, Passkey{ID: id, COSE: cose})
		}
	}
	if raw, ok := m["extra"]; ok {
		e.Extra, err = logString(raw, false)
		if err != nil || !logID(e.Extra, 1024) {
			return fail()
		}
	}
	return e, nil
}

// MarshalLogEntryJSON serializes a log entry as canonical JSON.
func MarshalLogEntryJSON(e LogEntry) ([]byte, error) {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(e); err != nil {
		return nil, err
	}
	out := bytes.TrimSuffix(b.Bytes(), []byte("\n"))
	if _, err := ParseLogEntryJSON(out); err != nil {
		return nil, err
	}
	return out, nil
}
func logHash(s string) string { h := sha256.Sum256([]byte(s)); return hex.EncodeToString(h[:]) }

// EntrySigningMessage returns the signed message for an entry.
func EntrySigningMessage(e LogEntry) string {
	a := ""
	if e.Approval != nil {
		a = strings.Join([]string{e.Approval.CredentialID, e.Approval.AuthenticatorData, e.Approval.ClientDataJSON, e.Approval.Signature}, "\n")
	}
	p := append([]Passkey(nil), e.Passkeys...)
	sort.SliceStable(p, func(i, j int) bool { return p[i].ID < p[j].ID })
	var b strings.Builder
	for _, k := range p {
		b.WriteString(k.ID + "=" + k.COSE + "\n")
	}
	return strings.Join([]string{"lionkey-log-v1", strconv.FormatUint(e.Seq, 10), e.Prev, e.Type, logHash(e.Text), logHash(a), logHash(b.String()), logHash(e.Extra), e.Signer}, "\n")
}

// EntryHash returns the hash of a signed entry.
func EntryHash(e LogEntry) string { return logHash(EntrySigningMessage(e) + "\n" + e.Sig) }

// SignEntry signs an entry with the given key.
func SignEntry(e *LogEntry, signer string, sk ed25519.PrivateKey) error {
	if e == nil || len(sk) != ed25519.PrivateKeySize {
		return errInput
	}
	e.Signer = signer
	e.Sig = EncodeBase64(ed25519.Sign(sk, []byte(EntrySigningMessage(*e))))
	return nil
}

// NewTrustState returns an empty trust state.
func NewTrustState() TrustState {
	return TrustState{Passkeys: map[string][]byte{}, Machines: map[string]*Machine{}, Recoveries: map[uint64]*PendingRecovery{}, GrantRevocations: map[string]int64{}, Nonces: map[string]uint64{}, Relabels: map[string][]Relabel{}}
}

// Clone returns a deep copy of the trust state.
func (s TrustState) Clone() TrustState {
	n := s
	if s.Rotation != nil {
		r := *s.Rotation
		r.Salt = append([]byte(nil), r.Salt...)
		r.RecoveryPub = append([]byte(nil), r.RecoveryPub...)
		r.RecoverySignPub = append([]byte(nil), r.RecoverySignPub...)
		n.Rotation = &r
	}
	n.RecoverySalt = append([]byte(nil), s.RecoverySalt...)
	n.RecoveryPub = append([]byte(nil), s.RecoveryPub...)
	n.RecoverySignPub = append([]byte(nil), s.RecoverySignPub...)
	n.Passkeys = map[string][]byte{}
	for k, v := range s.Passkeys {
		n.Passkeys[k] = append([]byte(nil), v...)
	}
	n.Machines = map[string]*Machine{}
	for k, v := range s.Machines {
		if v != nil {
			m := *v
			m.EncPub = append([]byte(nil), v.EncPub...)
			m.SignPub = append([]byte(nil), v.SignPub...)
			n.Machines[k] = &m
		} else {
			n.Machines[k] = nil
		}
	}
	n.Recoveries = map[uint64]*PendingRecovery{}
	for k, v := range s.Recoveries {
		if v != nil {
			r := *v
			r.Revoke = append([]string(nil), v.Revoke...)
			n.Recoveries[k] = &r
		} else {
			n.Recoveries[k] = nil
		}
	}
	n.GrantRevocations = map[string]int64{}
	for k, v := range s.GrantRevocations {
		n.GrantRevocations[k] = v
	}
	n.Nonces = map[string]uint64{}
	for k, v := range s.Nonces {
		n.Nonces[k] = v
	}
	n.Relabels = map[string][]Relabel{}
	for k, v := range s.Relabels {
		n.Relabels[k] = append([]Relabel(nil), v...)
	}
	return n
}

// EffectiveLabel follows applicable label changes in sequence order.
func (s TrustState) EffectiveLabel(item, signedLabel, author string) (string, []string) {
	label := signedLabel
	chain := []string{label}
	entries := append([]Relabel(nil), s.Relabels[item]...)
	sort.SliceStable(entries, func(i, j int) bool { return entries[i].Seq < entries[j].Seq })
	for _, r := range entries {
		if r.Machine == author && r.From == label {
			label = r.To
			chain = append(chain, label)
		}
	}
	return label, chain
}

// Passkey returns the registered passkey for an identifier.
func (s TrustState) Passkey(id string) ([]byte, bool) {
	b, ok := s.Passkeys[id]
	return append([]byte(nil), b...), ok
}

// Active reports whether a machine is active at the given time.
func (s TrustState) Active(id string, t int64) (*Machine, bool) {
	m, ok := s.Machines[id]
	if !ok || m == nil || m.Revoked || t < m.ActiveFrom {
		return nil, false
	}
	if m.ViaRecovery {
		found := false
		for _, r := range s.Recoveries {
			if r != nil && r.Machine == id && !r.Cancelled && t >= r.Effective {
				found = true
			}
		}
		if !found {
			return nil, false
		}
	}
	for _, r := range s.Recoveries {
		if r != nil && !r.Cancelled && t >= r.Effective {
			for _, v := range r.Revoke {
				if v == id {
					return nil, false
				}
			}
		}
	}
	return m, true
}

// PendingRecovery returns a recovery that has not yet taken effect.
func (s TrustState) PendingRecovery(now int64) (*PendingRecovery, bool) {
	for _, r := range s.Recoveries {
		if r != nil && !r.Cancelled && now < r.Effective {
			return r, true
		}
	}
	return nil, false
}

// EffectiveRecovery returns the kit valid at now without changing replay state.
func (s TrustState) EffectiveRecovery(now int64) (salt, pub, signPub []byte) {
	if s.Rotation != nil && now >= s.Rotation.Effective {
		return s.Rotation.Salt, s.Rotation.RecoveryPub, s.Rotation.RecoverySignPub
	}
	return s.RecoverySalt, s.RecoveryPub, s.RecoverySignPub
}

func (s TrustState) PendingRecoveryRotation(now int64) (*RecoveryRotation, bool) {
	if s.Rotation != nil && now < s.Rotation.Effective {
		return s.Rotation, true
	}
	return nil, false
}

// VerifyApproval verifies a passkey approval.
func VerifyApproval(s TrustState, v Verifier, text string, a Assertion, now int64) (string, map[string]string, error) {
	h, values, err := ParseCanonical(text)
	if err != nil || (h != ApprovalHeader && h != ApprovalHeaderV2 && h != "lionkey-cancel-recover-v1" && h != "lionkey-freeze-recover-v1" && h != "lionkey-recovery-v1") || values["vault"] != s.VaultID || (h != "lionkey-recovery-v1" && values["rp"] != s.RPID) {
		return "", nil, errInput
	}
	cose, ok := s.Passkey(a.CredentialID)
	if !ok {
		return "", nil, fmt.Errorf("%w: %s", ErrUntrustedPasskey, a.CredentialID)
	}
	if v == nil || v.VerifyAssertion(cose, s.RPID, s.Origin, text, a) != nil {
		return "", nil, errInput
	}
	return h, values, nil
}

// VerifyApprovalPreimage verifies an approval assertion over a supplied preimage.
func VerifyApprovalPreimage(s TrustState, v Verifier, text, preimage string, a Assertion, now int64) (string, map[string]string, error) {
	h, values, err := ParseCanonical(text)
	if err != nil || h != ApprovalHeader || values["vault"] != s.VaultID || values["rp"] != s.RPID || preimage == "" {
		return "", nil, errInput
	}
	cose, ok := s.Passkey(a.CredentialID)
	if !ok {
		return "", nil, fmt.Errorf("%w: %s", ErrUntrustedPasskey, a.CredentialID)
	}
	if v == nil || v.VerifyAssertion(cose, s.RPID, s.Origin, preimage, a) != nil {
		return "", nil, errInput
	}
	return h, values, nil
}

// ApplyEntry validates and applies one entry without mutating its input.
func ApplyEntry(s TrustState, e LogEntry, v Verifier, now int64) (TrustState, error) {
	fail := func(reason string) (TrustState, error) { return s, &LogError{Seq: e.Seq, Reason: reason} }
	if !s.Initialized {
		if e.Seq != 0 || e.Type != "genesis" {
			return fail("seq")
		}
		if e.Prev != "-" {
			return fail("prev")
		}
	} else {
		if e.Type == "genesis" || s.Seq >= 1<<53-1 || e.Seq != s.Seq+1 {
			return fail("seq")
		}
		if e.Prev != s.Head {
			return fail("prev")
		}
	}
	headers := map[string]string{"genesis": "lionkey-genesis-v1", "set-recovery": "lionkey-recovery-v1", "enroll": ApprovalHeader, "revoke-machine": ApprovalHeader, "revoke-grant": ApprovalHeader, "recover-machine": "lionkey-recover-machine-v1", "cancel-recover": "lionkey-cancel-recover-v1", "freeze-recover": "lionkey-freeze-recover-v1", "relabel": "lionkey-relabel-v1"}
	expected, ok := headers[e.Type]
	if !ok {
		return fail("type")
	}
	requires := e.Type == "set-recovery" || e.Type == "enroll" || e.Type == "revoke-machine" || e.Type == "revoke-grant" || e.Type == "cancel-recover"
	if e.Type != "freeze-recover" && requires != (e.Approval != nil) {
		return fail("approval")
	}
	if e.Type != "genesis" && len(e.Passkeys) > 0 || e.Type != "enroll" && e.Extra != "" {
		return fail("json")
	}
	if e.Type == "enroll" && e.Extra == "" {
		return fail("commit")
	}
	h, x, err := ParseCanonical(e.Text)
	if err != nil || (h != expected && !(e.Type == "revoke-machine" && h == ApprovalHeaderV2)) || ((h == ApprovalHeader || h == ApprovalHeaderV2) && x["kind"] != e.Type && !(e.Type == "enroll" && x["kind"] == "enroll2")) {
		return fail("text")
	}
	if e.Type == "genesis" && x["machine"] == "recovery" {
		return fail("duplicate")
	}
	teKey := "issued"
	if e.Type == "genesis" {
		teKey = "created"
	}
	te, _ := strconv.ParseInt(x[teKey], 10, 64)
	if te > now && te-now > 300000 {
		return fail("window")
	}
	if s.Rotation != nil && te >= s.Rotation.Effective {
		s = s.Clone()
		s.RecoverySalt = s.Rotation.Salt
		s.RecoveryPub = s.Rotation.RecoveryPub
		s.RecoverySignPub = s.Rotation.RecoverySignPub
		s.Rotation = nil
	}
	if e.Type == "recover-machine" {
		if e.Signer != "recovery" {
			return fail("signer")
		}
		if len(s.RecoverySignPub) == 0 {
			return fail("recovery_required")
		}
	} else if e.Signer == "recovery" {
		return fail("signer")
	}
	if e.Type == "genesis" && e.Signer != x["machine"] || e.Type == "enroll" && e.Signer != x["verifier"] || e.Type == "relabel" && e.Signer != x["machine"] {
		return fail("signer")
	}
	var key []byte
	if e.Type == "genesis" {
		key, _ = DecodeBase64(x["sign-pub"])
	} else if e.Signer == "recovery" {
		key = s.RecoverySignPub
	} else {
		m, exists := s.Machines[e.Signer]
		if !exists || m == nil {
			return fail("signer")
		}
		if _, active := s.Active(e.Signer, te); !active {
			return fail("revoked")
		}
		key = m.SignPub
	}
	signature, er := DecodeBase64(e.Sig)
	if er != nil || len(signature) != ed25519.SignatureSize || len(key) != ed25519.PublicKeySize || !ed25519.Verify(ed25519.PublicKey(key), []byte(EntrySigningMessage(e)), signature) {
		return fail("sig")
	}
	if e.Type != "genesis" && (x["vault"] != "" && x["vault"] != s.VaultID || x["rp"] != "" && x["rp"] != s.RPID) {
		return fail("vault")
	}
	nonce := x["nonce"]
	if e.Type == "enroll" {
		nonce = x["nonce-m"]
	}
	if nonce != "" {
		if _, exists := s.Nonces[nonce]; exists {
			return fail("duplicate")
		}
	}
	if e.Type == "enroll" && len(s.RecoveryPub) == 0 {
		return fail("recovery_required")
	}
	if (requires || e.Type == "freeze-recover" && e.Approval != nil) && !(e.Type == "enroll" && x["kind"] == "enroll2") {
		if _, _, er := VerifyApproval(s, v, e.Text, *e.Approval, now); er != nil {
			return fail("approval")
		}
	}
	n := s.Clone()
	decode := func(k string) []byte { b, _ := DecodeBase64(x[k]); return b }
	makeMachine := func() *Machine {
		return &Machine{ID: x["machine"], NameSHA256: x["name-sha256"], EncPub: decode("enc-pub"), SignPub: decode("sign-pub"), AddedSeq: e.Seq, ActiveFrom: te}
	}
	duplicate := func() bool {
		if x["machine"] == "recovery" {
			return true
		}
		if _, ok := s.Machines[x["machine"]]; ok {
			return true
		}
		pub := decode("sign-pub")
		for _, m := range s.Machines {
			if m != nil && bytes.Equal(pub, m.SignPub) {
				return true
			}
		}
		return false
	}
	switch e.Type {
	case "genesis":
		if len(e.Passkeys) != 1 || e.Passkeys[0].ID != x["passkey-id"] {
			return fail("cose")
		}
		cose, er := DecodeBase64(e.Passkeys[0].COSE)
		if er != nil || logHash(string(cose)) != x["passkey-cose-sha256"] || v == nil || v.CheckCOSE(cose) != nil {
			return fail("cose")
		}
		if x["origin"] != "https://"+x["rp"] {
			return fail("vault")
		}
		n.VaultID = logHash(e.Text)
		n.RPID = x["rp"]
		n.Origin = x["origin"]
		n.Passkeys[e.Passkeys[0].ID] = append([]byte(nil), cose...)
		n.Machines[x["machine"]] = makeMachine()
		n.Initialized = true
	case "set-recovery":
		if len(s.RecoveryPub) != 0 {
			prev, err := DecodeBase64(x["prev-recovery-sign-pub"])
			effective, er := strconv.ParseInt(x["effective"], 10, 64)
			if err != nil || !bytes.Equal(prev, s.RecoverySignPub) {
				return fail("recovery")
			}
			if er != nil || effective != te+RecoveryDelayMS {
				return fail("window")
			}
			if s.Rotation != nil {
				return fail("pending")
			}
			n.Rotation = &RecoveryRotation{Seq: e.Seq, Signer: e.Signer, Salt: decode("salt"), RecoveryPub: decode("recovery-pub"), RecoverySignPub: decode("recovery-sign-pub"), Effective: effective}
			break
		}
		if x["effective"] != "" || x["prev-recovery-sign-pub"] != "" {
			return fail("recovery")
		}
		n.RecoverySalt = decode("salt")
		n.RecoveryPub = decode("recovery-pub")
		n.RecoverySignPub = decode("recovery-sign-pub")
	case "enroll":
		rn, er := DecodeBase64(e.Extra)
		if er != nil || len(rn) != 32 {
			return fail("commit")
		}
		bundle, _ := PKBundle(decode("enc-pub"), decode("sign-pub"))
		commit, er := EnrollCommit(bundle, rn)
		if er != nil || hex.EncodeToString(commit) != x["commit"] {
			return fail("commit")
		}
		if x["kind"] == "enroll2" {
			transport, er := TransportByte(x["transport"])
			if er != nil {
				return fail("text")
			}
			sas, _, er := EnrollSASv2(transport, bundle, rn, decode("nonce-m"), s.Machines[e.Signer].SignPub, s.VaultID, x["ceremony"])
			if er != nil {
				return fail("sas")
			}
			preimage, er := EnrollChallengePreimage(e.Text, sas)
			if er != nil {
				return fail("sas")
			}
			if _, _, er = VerifyApprovalPreimage(s, v, e.Text, preimage, *e.Approval, now); er != nil {
				return fail("approval")
			}
		} else {
			_, sas, _, er := EnrollSAS(bundle, rn, decode("nonce-m"), s.Machines[e.Signer].SignPub, s.VaultID)
			if er != nil || JoinWords(sas) != x["sas"] {
				return fail("sas")
			}
		}
		words, er := MachineWords(decode("enc-pub"), decode("sign-pub"))
		if er != nil || JoinWords(words) != x["machine-words"] {
			return fail("words")
		}
		expires, _ := strconv.ParseInt(x["expires"], 10, 64)
		if expires <= te || expires-te > 900000 {
			return fail("window")
		}
		if duplicate() {
			return fail("duplicate")
		}
		n.Machines[x["machine"]] = makeMachine()
	case "relabel":
		if x["from"] == x["to"] {
			return fail("relabel")
		}
		n.Relabels[x["item"]] = append(n.Relabels[x["item"]], Relabel{Seq: e.Seq, Machine: x["machine"], From: x["from"], To: x["to"]})
	case "revoke-machine", "revoke-grant":
		m, ok := s.Machines[x["target"]]
		if !ok || m == nil {
			return fail("signer")
		}
		if e.Type == "revoke-machine" && m.Revoked {
			return fail("revoked")
		}
		fp := sha256.Sum256(m.SignPub)
		if hex.EncodeToString(fp[:8]) != x["target-fp"] {
			return fail("words")
		}
		if e.Type == "revoke-machine" {
			words, er := MachineWords(m.EncPub, m.SignPub)
			if er != nil || JoinWords(words) != x["target-words"] {
				return fail("words")
			}
			n.Machines[x["target"]].Revoked = true
			n.Machines[x["target"]].RevokedFrom = te
		} else {
			items, er := ParseItems(x["items"])
			if er != nil {
				return fail("text")
			}
			for _, item := range items {
				k := item[0] + "|" + x["target"]
				if old, ok := n.GrantRevocations[k]; !ok || te > old {
					n.GrantRevocations[k] = te
				}
			}
		}
	case "recover-machine":
		effective, _ := strconv.ParseInt(x["effective"], 10, 64)
		if effective != te+RecoveryDelayMS {
			return fail("window")
		}
		if _, ok := s.PendingRecovery(te); ok {
			return fail("pending")
		}
		if duplicate() {
			return fail("duplicate")
		}
		var revoke []string
		if x["revoke"] != "-" {
			revoke = strings.Split(x["revoke"], ",")
			for _, id := range revoke {
				if m, ok := s.Machines[id]; !ok || m == nil {
					return fail("recovery")
				}
			}
		}
		m := makeMachine()
		m.ViaRecovery = true
		m.ActiveFrom = effective
		n.Machines[m.ID] = m
		n.Recoveries[e.Seq] = &PendingRecovery{Seq: e.Seq, Machine: m.ID, Revoke: revoke, Issued: te, Effective: effective}
	case "freeze-recover":
		seq, _ := strconv.ParseUint(x["recover-seq"], 10, 64)
		r, ok := s.Recoveries[seq]
		if !ok || r == nil || x["machine"] != r.Machine {
			return fail("recovery")
		}
		if r.Cancelled {
			return fail("duplicate")
		}
		if m, ok := s.Machines[r.Machine]; !ok || m == nil {
			return fail("recovery")
		}
		if te >= r.Effective || r.Effective > (1<<53-1)-RecoveryFreezeMS {
			return fail("window")
		}
		if e.Signer == r.Machine {
			return fail("signer")
		}
		if r.FreezeCount >= 2 && e.Approval == nil {
			return fail("approval")
		}
		n.Recoveries[seq].Effective += RecoveryFreezeMS
		n.Recoveries[seq].FreezeCount++
		n.Machines[r.Machine].ActiveFrom = n.Recoveries[seq].Effective
	case "cancel-recover":
		seq, _ := strconv.ParseUint(x["recover-seq"], 10, 64)
		if s.Rotation != nil && s.Rotation.Seq == seq {
			if te >= s.Rotation.Effective {
				return fail("window")
			}
			if e.Signer == s.Rotation.Signer {
				return fail("signer")
			}
			n.Rotation = nil
			break
		}
		r, ok := s.Recoveries[seq]
		if !ok || r == nil {
			return fail("recovery")
		}
		if r.Cancelled {
			return fail("duplicate")
		}
		if x["machine"] != r.Machine {
			return fail("recovery")
		}
		if te >= r.Effective {
			return fail("window")
		}
		if e.Signer == r.Machine {
			return fail("signer")
		}
		n.Recoveries[seq].Cancelled = true
	}
	if nonce != "" {
		n.Nonces[nonce] = e.Seq
	}
	n.Seq = e.Seq
	n.Head = EntryHash(e)
	return n, nil
}

// ApplyLog applies entries until the first rejection.
func ApplyLog(s TrustState, entries []LogEntry, v Verifier, now int64) (TrustState, error) {
	for _, e := range entries {
		next, err := ApplyEntry(s, e, v, now)
		if err != nil {
			return s, err
		}
		s = next
	}
	return s, nil
}
