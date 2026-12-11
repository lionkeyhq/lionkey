package client

import (
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"

	"github.com/fxamacker/cbor/v2"

	core "lionkey.com.tw/core"
)

const (
	// WebAuthnOrigin is the only origin an owner passkey assertion may carry.
	WebAuthnOrigin = "https://app.lionkey.com.tw"
	// WebAuthnRPID is the relying party id the passkeys are bound to.
	WebAuthnRPID = "app.lionkey.com.tw"
	// ActionPrefix starts every passkey-signed owner action.
	ActionPrefix = "lk2/action"
)

var (
	// ErrBadCOSEKey indicates a COSE key this verifier cannot use.
	ErrBadCOSEKey = errors.New("client: unsupported or malformed COSE key")
	// ErrBadAssertion indicates a WebAuthn assertion that failed verification.
	ErrBadAssertion = errors.New("client: webauthn assertion rejected")
	// ErrBadAction indicates an action text that does not follow the lk2/action format.
	ErrBadAction = errors.New("client: malformed action")
)

// PasskeyFingerprint is the lowercase SHA-256 hex digest of the raw COSE key bytes.
func PasskeyFingerprint(cose []byte) string {
	sum := sha256.Sum256(cose)
	return hex.EncodeToString(sum[:])
}

// RP identifies the relying party and its expected origin.
type RP struct{ ID, Origin string }

var ProductionRP = RP{ID: WebAuthnRPID, Origin: WebAuthnOrigin}
var ErrBadRegistration = errors.New("client: webauthn registration rejected")
var ErrPasskeyNotSynced = errors.New("client: passkey is not backup eligible")

var webauthnDec = func() cbor.DecMode {
	dm, err := (cbor.DecOptions{DupMapKey: cbor.DupMapKeyEnforcedAPF, IndefLength: cbor.IndefLengthForbidden, TagsMd: cbor.TagsForbidden, MaxNestedLevels: 4, MaxArrayElements: 16, MaxMapPairs: 16}).DecMode()
	if err != nil {
		panic(err)
	}
	return dm
}()
var rpPattern = regexp.MustCompile(`^[a-z0-9.-]{1,253}$`)

var tenantAPIHost = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,18}[a-z0-9]-api\.lionkey\.com\.tw$`)

// RPForAPI derives the pinned relying party for an API endpoint.
func RPForAPI(apiBase string) (RP, error) {
	u, err := url.Parse(apiBase)
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return RP{}, errors.New("invalid API URL")
	}
	host := u.Hostname()
	prefix := ""
	if tenantAPIHost.MatchString(host) {
		host = strings.TrimSuffix(host, "-api.lionkey.com.tw") + "-app.lionkey.com.tw"
		prefix = "tenant"
	} else if strings.HasPrefix(host, "staging-api.") && len(host) > len("staging-api.") {
		prefix = "staging-app."
		host = strings.TrimPrefix(host, "staging-api.")
	} else if strings.HasPrefix(host, "api.") && len(host) > len("api.") {
		prefix = "app."
		host = strings.TrimPrefix(host, "api.")
	}
	if prefix != "" {
		id := prefix + host
		if prefix == "tenant" {
			id = host
		}
		if u.Scheme != "https" || u.Port() != "" || (u.Path != "" && u.Path != "/") || !rpPattern.MatchString(id) {
			return RP{}, errors.New("invalid API URL")
		}
		return RP{ID: id, Origin: "https://" + id}, nil
	}
	id, origin := os.Getenv("LIONKEY_RP_ID"), os.Getenv("LIONKEY_RP_ORIGIN")
	if !rpPattern.MatchString(id) {
		return RP{}, errors.New("invalid RP ID")
	}
	if origin != "https://"+id {
		o, err := url.Parse(origin)
		if err != nil || (id != "localhost" && id != "127.0.0.1") || o.Scheme != "http" || o.Hostname() != id || o.User != nil || o.Path != "" || o.RawQuery != "" || o.Fragment != "" {
			return RP{}, errors.New("invalid RP origin")
		}
	}
	return RP{ID: id, Origin: origin}, nil
}

// ---- COSE public keys ----

// COSEKey is a parsed passkey public key that can verify WebAuthn signatures.
type COSEKey struct {
	// Alg is "ES256", "EdDSA" or "RS256".
	Alg string
	ec  *ecdsa.PublicKey
	ed  ed25519.PublicKey
	rsa *rsa.PublicKey
}

// ParseCOSEKey decodes an ES256 (kty 2/crv 1), Ed25519 (kty 1/crv 6) or RS256 (kty 3) COSE_Key.
func ParseCOSEKey(data []byte) (COSEKey, error) {
	var m map[int]cbor.RawMessage
	if err := webauthnDec.Unmarshal(data, &m); err != nil || m == nil {
		return COSEKey{}, ErrBadCOSEKey
	}
	integer := func(label int) (int, bool) {
		var v int
		raw, ok := m[label]
		if !ok || webauthnDec.Unmarshal(raw, &v) != nil {
			return 0, false
		}
		return v, true
	}
	bytesAt := func(label int) ([]byte, bool) {
		var v []byte
		raw, ok := m[label]
		if !ok || webauthnDec.Unmarshal(raw, &v) != nil || v == nil {
			return nil, false
		}
		return v, true
	}
	kty, ok := integer(1)
	if !ok {
		return COSEKey{}, ErrBadCOSEKey
	}
	alg, ok := integer(3)
	if !ok {
		return COSEKey{}, ErrBadCOSEKey
	}
	allowed := map[int]bool{1: true, 3: true, -1: true, -2: true}
	if kty == 2 {
		allowed[-3] = true
	}
	if len(m) != len(allowed) {
		return COSEKey{}, ErrBadCOSEKey
	}
	for label := range m {
		if !allowed[label] {
			return COSEKey{}, ErrBadCOSEKey
		}
	}
	switch kty {
	case 2:
		crv, ok := integer(-1)
		x, xok := bytesAt(-2)
		y, yok := bytesAt(-3)
		if !ok || crv != 1 || alg != -7 || !xok || !yok || len(x) != 32 || len(y) != 32 {
			break
		}
		point := append([]byte{4}, append(append([]byte(nil), x...), y...)...)
		if _, err := ecdh.P256().NewPublicKey(point); err != nil {
			break
		}
		return COSEKey{Alg: "ES256", ec: &ecdsa.PublicKey{Curve: elliptic.P256(), X: new(big.Int).SetBytes(x), Y: new(big.Int).SetBytes(y)}}, nil
	case 1:
		crv, ok := integer(-1)
		x, xok := bytesAt(-2)
		if !ok || crv != 6 || alg != -8 || !xok || len(x) != ed25519.PublicKeySize {
			break
		}
		return COSEKey{Alg: "EdDSA", ed: ed25519.PublicKey(append([]byte(nil), x...))}, nil
	case 3:
		n, nok := bytesAt(-1)
		e, eok := bytesAt(-2)
		if alg != -257 || !nok || !eok || len(n) < 256 || len(n) > 1024 || n[0] == 0 || len(e) == 0 || len(e) > 4 {
			break
		}
		exp := 0
		for _, b := range e {
			exp = exp<<8 | int(b)
		}
		if exp < 3 || exp%2 == 0 {
			break
		}
		return COSEKey{Alg: "RS256", rsa: &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: exp}}, nil
	}
	return COSEKey{}, ErrBadCOSEKey
}

func (k COSEKey) verify(message, signature []byte) bool {
	switch k.Alg {
	case "ES256":
		digest := sha256.Sum256(message)
		return ecdsa.VerifyASN1(k.ec, digest[:], signature)
	case "EdDSA":
		return ed25519.Verify(k.ed, message, signature)
	case "RS256":
		digest := sha256.Sum256(message)
		return rsa.VerifyPKCS1v15(k.rsa, crypto.SHA256, digest[:], signature) == nil
	}
	return false
}

// ---- assertion verification ----

// ActionChallenge returns the base64url WebAuthn challenge for an action text.
func ActionChallenge(action string) string {
	sum := sha256.Sum256([]byte(action))
	return core.EncodeBase64(sum[:])
}

// VerifyAssertion checks a WebAuthn get() assertion over the exact action text.
// The checks are: clientDataJSON type/challenge/origin, rpIdHash, UP and UV flags,
// and the signature over authenticatorData || sha256(clientDataJSON).
func VerifyAssertion(coseKey []byte, action string, authenticatorData, clientDataJSON, signature []byte) error {
	return VerifyAssertionRP(ProductionRP, coseKey, action, authenticatorData, clientDataJSON, signature)
}

func checkClientData(data []byte, typ, challenge, origin string) error {
	var m map[string]json.RawMessage
	if json.Unmarshal(data, &m) != nil || m == nil {
		return errors.New("client data")
	}
	for k := range m {
		for _, field := range []string{"type", "challenge", "origin", "crossOrigin"} {
			if k != field && strings.EqualFold(k, field) {
				return errors.New("client data key")
			}
		}
	}
	for k, expected := range map[string]string{"type": typ, "challenge": challenge, "origin": origin} {
		var v string
		raw, ok := m[k]
		if !ok || string(raw) == "null" || json.Unmarshal(raw, &v) != nil || v != expected {
			return errors.New(k)
		}
	}
	if raw, ok := m["crossOrigin"]; ok {
		var v bool
		if string(raw) == "null" || json.Unmarshal(raw, &v) != nil || v {
			return errors.New("crossOrigin")
		}
	}
	return nil
}

func decodeExtension(data []byte) error {
	var m map[any]any
	rest, err := webauthnDec.UnmarshalFirst(data, &m)
	if err != nil || m == nil || len(rest) != 0 {
		return errors.New("invalid extensions")
	}
	return nil
}

// VerifyAssertionRP verifies an assertion against a pinned relying party.
func VerifyAssertionRP(rp RP, coseKey []byte, text string, authenticatorData, clientDataJSON, signature []byte) error {
	key, err := ParseCOSEKey(coseKey)
	if err != nil {
		return err
	}
	if err := checkClientData(clientDataJSON, "webauthn.get", ActionChallenge(text), rp.Origin); err != nil {
		return fmt.Errorf("%w: %v", ErrBadAssertion, err)
	}
	if len(authenticatorData) < 37 {
		return fmt.Errorf("%w: authenticator data", ErrBadAssertion)
	}
	hash := sha256.Sum256([]byte(rp.ID))
	flags := authenticatorData[32]
	if subtle.ConstantTimeCompare(authenticatorData[:32], hash[:]) != 1 || flags&0x05 != 0x05 || flags&0x40 != 0 {
		return fmt.Errorf("%w: rp or flags", ErrBadAssertion)
	}
	if flags&0x80 == 0 {
		if len(authenticatorData) != 37 {
			return fmt.Errorf("%w: trailing data", ErrBadAssertion)
		}
	} else if decodeExtension(authenticatorData[37:]) != nil {
		return fmt.Errorf("%w: extensions", ErrBadAssertion)
	}
	clientHash := sha256.Sum256(clientDataJSON)
	message := append(append([]byte(nil), authenticatorData...), clientHash[:]...)
	if !key.verify(message, signature) {
		return fmt.Errorf("%w: signature", ErrBadAssertion)
	}
	return nil
}

// Registration contains the credential and authenticator backup flags.
type Registration struct {
	CredentialID, COSE       []byte
	Flags                    byte
	BackupEligible, BackedUp bool
}

// ParseRegistration validates a none-attestation registration.
func ParseRegistration(rp RP, challenge string, attestationObject, clientDataJSON []byte) (Registration, error) {
	bad := func(reason string) (Registration, error) {
		return Registration{}, fmt.Errorf("%w: %s", ErrBadRegistration, reason)
	}
	if err := checkClientData(clientDataJSON, "webauthn.create", challenge, rp.Origin); err != nil {
		return bad(err.Error())
	}
	var fields map[string]cbor.RawMessage
	if webauthnDec.Unmarshal(attestationObject, &fields) != nil || len(fields) != 3 {
		return bad("attestation object")
	}
	for _, k := range []string{"fmt", "attStmt", "authData"} {
		if _, ok := fields[k]; !ok {
			return bad("attestation fields")
		}
	}
	var obj struct {
		Format    string                     `cbor:"fmt"`
		Statement map[string]cbor.RawMessage `cbor:"attStmt"`
		AuthData  []byte                     `cbor:"authData"`
	}
	if webauthnDec.Unmarshal(attestationObject, &obj) != nil || obj.Format != "none" || obj.Statement == nil || len(obj.Statement) != 0 {
		return bad("attestation format")
	}
	data := obj.AuthData
	if len(data) < 55 {
		return bad("authenticator data")
	}
	hash := sha256.Sum256([]byte(rp.ID))
	flags := data[32]
	if subtle.ConstantTimeCompare(data[:32], hash[:]) != 1 || flags&0x45 != 0x45 {
		return bad("rp or flags")
	}
	if flags&0x08 == 0 {
		return Registration{}, ErrPasskeyNotSynced
	}
	n := int(binary.BigEndian.Uint16(data[53:55]))
	if n == 0 || n > 1023 || n > len(data)-55 {
		return bad("credential id")
	}
	tail := data[55+n:]
	var raw cbor.RawMessage
	rest, err := webauthnDec.UnmarshalFirst(tail, &raw)
	if err != nil {
		return bad("COSE")
	}
	cose := tail[:len(tail)-len(rest)]
	if flags&0x80 == 0 {
		if len(rest) != 0 {
			return bad("trailing data")
		}
	} else if decodeExtension(rest) != nil {
		return bad("extensions")
	}
	if _, err := ParseCOSEKey(cose); err != nil {
		return bad("COSE")
	}
	return Registration{CredentialID: append([]byte(nil), data[55:55+n]...), COSE: append([]byte(nil), cose...), Flags: flags, BackupEligible: true, BackedUp: flags&0x10 != 0}, nil
}

// CoreVerifier provides the core verification operations without dependencies on core interfaces.
type CoreVerifier struct{}

func (CoreVerifier) CheckCOSE(cose []byte) error { _, err := ParseCOSEKey(cose); return err }
func (CoreVerifier) VerifyAssertionB64(cose []byte, rpID, origin, text, authenticatorData, clientDataJSON, signature string) error {
	values := make([][]byte, 3)
	for i, s := range []string{authenticatorData, clientDataJSON, signature} {
		b, err := base64.RawURLEncoding.Strict().DecodeString(s)
		if err != nil || base64.RawURLEncoding.EncodeToString(b) != s {
			return ErrBadAssertion
		}
		values[i] = b
	}
	return VerifyAssertionRP(RP{ID: rpID, Origin: origin}, cose, text, values[0], values[1], values[2])
}

// ---- action text ----

// Action is a parsed lk2/action message. Fields hold the kind-specific values in order.
type Action struct {
	Kind     string
	Fields   []string
	IssuedAt int64 // milliseconds since the Unix epoch
	Nonce    string
}

var actionFieldCount = map[string]int{"approve-device": 5, "grant": 6, "grant-batch": 5, "revoke-device": 1, "revoke-grant": 2}

// ParseAction parses "lk2/action|kind|fields...|issued_at_ms|nonce".
func ParseAction(text string) (Action, error) {
	parts := strings.Split(text, "|")
	if len(parts) < 5 || parts[0] != ActionPrefix {
		return Action{}, ErrBadAction
	}
	count, ok := actionFieldCount[parts[1]]
	if !ok || len(parts) != 2+count+2 {
		return Action{}, ErrBadAction
	}
	issued := parts[len(parts)-2]
	if issued == "" || len(issued) > 16 || (len(issued) > 1 && issued[0] == '0') {
		return Action{}, ErrBadAction
	}
	issuedAt, err := strconv.ParseInt(issued, 10, 64)
	if err != nil || issuedAt <= 0 {
		return Action{}, ErrBadAction
	}
	nonce := parts[len(parts)-1]
	if len(nonce) < 16 || len(nonce) > 64 {
		return Action{}, ErrBadAction
	}
	for _, c := range nonce {
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			return Action{}, ErrBadAction
		}
	}
	fields := append([]string(nil), parts[2:2+count]...)
	for _, f := range fields {
		if f == "" {
			return Action{}, ErrBadAction
		}
	}
	return Action{Kind: parts[1], Fields: fields, IssuedAt: issuedAt, Nonce: nonce}, nil
}

// VerifyAssertion implements core.Verifier.
func (c CoreVerifier) VerifyAssertion(cose []byte, rpID, origin, text string, a core.Assertion) error {
	return c.VerifyAssertionB64(cose, rpID, origin, text, a.AuthenticatorData, a.ClientDataJSON, a.Signature)
}

var _ core.Verifier = CoreVerifier{}
