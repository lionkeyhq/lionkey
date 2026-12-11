package core

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"sort"
	"strings"

	"github.com/cloudflare/circl/hpke"
	"golang.org/x/crypto/argon2"
)

var errInput = errors.New("core: invalid input")

type DeviceKeys struct {
	Alg                                                                string
	EncryptionPublic, EncryptionPrivate, SigningPublic, SigningPrivate []byte
}

func EncodeBase64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }
func DecodeBase64(s string) ([]byte, error) {
	b, e := base64.RawURLEncoding.Strict().DecodeString(s)
	if e != nil || EncodeBase64(b) != s {
		return nil, errInput
	}
	return b, nil
}
func randomBytes(r io.Reader, n int) ([]byte, error) {
	if r == nil {
		return nil, errInput
	}
	b := make([]byte, n)
	_, e := io.ReadFull(r, b)
	if e != nil {
		return nil, e
	}
	return b, nil
}
func GenerateDeviceKeys(r io.Reader) (DeviceKeys, error) {
	b, e := randomBytes(r, 32)
	if e != nil {
		return DeviceKeys{}, e
	}
	k, e := ecdh.X25519().NewPrivateKey(b)
	if e != nil {
		return DeviceKeys{}, e
	}
	seed, e := randomBytes(r, 32)
	if e != nil {
		return DeviceKeys{}, e
	}
	sk := ed25519.NewKeyFromSeed(seed)
	return DeviceKeys{"x25519-ed25519", k.PublicKey().Bytes(), k.Bytes(), append([]byte(nil), sk[32:]...), sk}, nil
}
func NewOVK() ([]byte, error)  { return randomBytes(rand.Reader, 32) }
func NewDEK() ([]byte, error)  { return randomBytes(rand.Reader, 32) }
func validField(s string) bool { return s != "" && !strings.Contains(s, "|") }
func context(prefix, id, version string) (string, error) {
	if !validField(id) || !validField(version) {
		return "", errInput
	}
	return prefix + "|" + id + "|" + version, nil
}
func seal(r io.Reader, key, plain []byte, aad string) (string, error) {
	if len(key) != 32 {
		return "", errInput
	}
	block, e := aes.NewCipher(key)
	if e != nil {
		return "", e
	}
	g, e := cipher.NewGCM(block)
	if e != nil {
		return "", e
	}
	n, e := randomBytes(r, g.NonceSize())
	if e != nil {
		return "", e
	}
	return "lk2." + EncodeBase64(n) + "." + EncodeBase64(g.Seal(nil, n, plain, []byte(aad))), nil
}
func open(key []byte, blob, aad string) ([]byte, error) {
	if len(key) != 32 {
		return nil, errInput
	}
	p := strings.Split(blob, ".")
	if len(p) != 3 || p[0] != "lk2" {
		return nil, errInput
	}
	n, e := DecodeBase64(p[1])
	if e != nil || len(n) != 12 {
		return nil, errInput
	}
	c, e := DecodeBase64(p[2])
	if e != nil || len(c) < 16 {
		return nil, errInput
	}
	b, e := aes.NewCipher(key)
	if e != nil {
		return nil, e
	}
	g, e := cipher.NewGCM(b)
	if e != nil {
		return nil, e
	}
	return g.Open(nil, n, c, []byte(aad))
}
func SealItem(dek, plaintext []byte, id, version string) (string, error) {
	a, e := context("lk2/item", id, version)
	if e != nil {
		return "", e
	}
	return seal(rand.Reader, dek, plaintext, a)
}
func OpenItem(dek []byte, blob, id, version string) ([]byte, error) {
	a, e := context("lk2/item", id, version)
	if e != nil {
		return nil, e
	}
	return open(dek, blob, a)
}
func WrapDEKWithOVK(ovk, dek []byte, id, version string) (string, error) {
	if len(dek) != 32 {
		return "", errInput
	}
	a, e := context("lk2/dek", id, version)
	if e != nil {
		return "", e
	}
	return seal(rand.Reader, ovk, dek, a)
}
func UnwrapDEKWithOVK(ovk []byte, blob, id, version string) ([]byte, error) {
	a, e := context("lk2/dek", id, version)
	if e != nil {
		return nil, e
	}
	b, e := open(ovk, blob, a)
	if e != nil {
		return nil, e
	}
	if len(b) != 32 {
		return nil, errInput
	}
	return b, nil
}
func wrapContext(purpose, device, id, version string) (string, string, error) {
	if !validField(device) || (purpose != "ovk" && purpose != "dek") {
		return "", "", errInput
	}
	if purpose == "ovk" {
		if id != "" || version != "" {
			return "", "", errInput
		}
	} else if !validField(id) || !validField(version) {
		return "", "", errInput
	}
	info := "lk2/wrap|" + purpose + "|" + device
	return info, info + "|" + id + "|" + version, nil
}
func wrapDevice(r io.Reader, pub, key []byte, purpose, device, id, version string) (string, error) {
	info, aad, e := wrapContext(purpose, device, id, version)
	if e != nil || len(pub) != 32 || len(key) != 32 || r == nil {
		return "", errInput
	}
	scheme := hpke.KEM_X25519_HKDF_SHA256.Scheme()
	pk, e := scheme.UnmarshalBinaryPublicKey(pub)
	if e != nil {
		return "", e
	}
	suite := hpke.NewSuite(hpke.KEM_X25519_HKDF_SHA256, hpke.KDF_HKDF_SHA256, hpke.AEAD_AES256GCM)
	s, e := suite.NewSender(pk, []byte(info))
	if e != nil {
		return "", e
	}
	enc, ctx, e := s.Setup(r)
	if e != nil {
		return "", e
	}
	ct, e := ctx.Seal(key, []byte(aad))
	if e != nil {
		return "", e
	}
	return "lk2." + EncodeBase64(enc) + "." + EncodeBase64(ct), nil
}
func WrapToDevice(pub, key []byte, purpose, device, id, version string) (string, error) {
	return wrapDevice(rand.Reader, pub, key, purpose, device, id, version)
}
func UnwrapForDevice(priv []byte, blob, purpose, device, id, version string) ([]byte, error) {
	info, aad, e := wrapContext(purpose, device, id, version)
	if e != nil || len(priv) != 32 {
		return nil, errInput
	}
	p := strings.Split(blob, ".")
	if len(p) != 3 || p[0] != "lk2" {
		return nil, errInput
	}
	enc, e := DecodeBase64(p[1])
	if e != nil || len(enc) != 32 {
		return nil, errInput
	}
	ct, e := DecodeBase64(p[2])
	if e != nil || len(ct) != 48 {
		return nil, errInput
	}
	sk, e := hpke.KEM_X25519_HKDF_SHA256.Scheme().UnmarshalBinaryPrivateKey(priv)
	if e != nil {
		return nil, e
	}
	suite := hpke.NewSuite(hpke.KEM_X25519_HKDF_SHA256, hpke.KDF_HKDF_SHA256, hpke.AEAD_AES256GCM)
	r, e := suite.NewReceiver(sk, []byte(info))
	if e != nil {
		return nil, e
	}
	ctx, e := r.Setup(enc)
	if e != nil {
		return nil, e
	}
	return ctx.Open(ct, []byte(aad))
}
func signedMessage(prefix, id, version, blob, extra string) ([]byte, error) {
	if !validField(id) || !validField(version) || blob == "" || !validField(extra) {
		return nil, errInput
	}
	h := sha256.Sum256([]byte(blob))
	return []byte(prefix + "|" + id + "|" + version + "|" + hex.EncodeToString(h[:]) + "|" + extra), nil
}
func sign(sk []byte, msg []byte) ([]byte, error) {
	if len(sk) != ed25519.PrivateKeySize {
		return nil, errInput
	}
	expected := ed25519.NewKeyFromSeed(sk[:32])
	if subtle.ConstantTimeCompare(expected, sk) != 1 {
		return nil, errInput
	}
	return ed25519.Sign(ed25519.PrivateKey(sk), msg), nil
}
func verify(pk, msg, sig []byte) error {
	if len(pk) != 32 || len(sig) != 64 {
		return errInput
	}
	if !ed25519.Verify(ed25519.PublicKey(pk), msg, sig) {
		return errors.New("core: invalid signature")
	}
	return nil
}
func SignItem(sk []byte, id, version, ciphertext, label string) ([]byte, error) {
	m, e := signedMessage("lk2/item-sig", id, version, ciphertext, label)
	if e != nil {
		return nil, e
	}
	return sign(sk, m)
}
func VerifyItem(pk []byte, id, version, ciphertext, label string, sig []byte) error {
	m, e := signedMessage("lk2/item-sig", id, version, ciphertext, label)
	if e != nil {
		return e
	}
	return verify(pk, m, sig)
}
func grantMessage(id, version, device, blob string) ([]byte, error) {
	if !validField(id) || !validField(version) || !validField(device) || blob == "" {
		return nil, errInput
	}
	h := sha256.Sum256([]byte(blob))
	return []byte("lk2/grant-sig|" + id + "|" + version + "|" + device + "|" + hex.EncodeToString(h[:])), nil
}
func SignGrant(sk []byte, id, version, device, blob string) ([]byte, error) {
	m, e := grantMessage(id, version, device, blob)
	if e != nil {
		return nil, e
	}
	return sign(sk, m)
}
func VerifyGrant(pk []byte, id, version, device, blob string, sig []byte) error {
	m, e := grantMessage(id, version, device, blob)
	if e != nil {
		return e
	}
	return verify(pk, m, sig)
}

// Roster serializes fields as sorted JSON object keys; members are sorted base64url keys.
type Roster struct {
	Version  uint64   `json:"version"`
	Members  []string `json:"members"`
	PrevHash string   `json:"prev_hash"`
	Signer   string   `json:"signer"`
	Sig      string   `json:"sig"`
}

func canonical(v interface{}) ([]byte, error) { return json.Marshal(v) }
func rosterBody(r Roster) ([]byte, error) {
	return canonical(map[string]interface{}{"members": r.Members, "prev_hash": r.PrevHash, "signer": r.Signer, "version": r.Version})
}
func rosterHash(r Roster) (string, error) {
	b, e := canonical(map[string]interface{}{"members": r.Members, "prev_hash": r.PrevHash, "sig": r.Sig, "signer": r.Signer, "version": r.Version})
	if e != nil {
		return "", e
	}
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:]), nil
}

// maxRosterVersion keeps versions exactly representable in JSON numbers for every client
// (JavaScript loses integer precision above 2^53-1).
const maxRosterVersion = 1<<53 - 1

func rosterValid(r Roster) error {
	if r.Version == 0 || r.Version > maxRosterVersion || len(r.Members) == 0 {
		return errInput
	}
	if r.Version == 1 {
		if r.PrevHash != "" {
			return errInput
		}
	} else {
		b, e := hex.DecodeString(r.PrevHash)
		if e != nil || len(b) != 32 || hex.EncodeToString(b) != r.PrevHash {
			return errInput
		}
	}
	for i, k := range r.Members {
		b, e := DecodeBase64(k)
		if e != nil || len(b) != 32 || (i > 0 && r.Members[i-1] >= k) {
			return errInput
		}
	}
	b, e := DecodeBase64(r.Signer)
	if e != nil || len(b) != 32 {
		return errInput
	}
	b, e = DecodeBase64(r.Sig)
	if e != nil || len(b) != 64 {
		return errInput
	}
	return nil
}
func member(r Roster, pk []byte) bool {
	if len(pk) != 32 {
		return false
	}
	found := 0
	for _, s := range r.Members {
		b, e := DecodeBase64(s)
		if e == nil && len(b) == 32 {
			found |= subtle.ConstantTimeCompare(b, pk)
		}
	}
	return found == 1
}
func rosterCreate(version uint64, prev string, members [][]byte, sk []byte) (Roster, error) {
	if len(sk) != 64 || len(members) == 0 {
		return Roster{}, errInput
	}
	names := make([]string, len(members))
	for i, k := range members {
		if len(k) != 32 {
			return Roster{}, errInput
		}
		names[i] = EncodeBase64(k)
	}
	sort.Strings(names)
	for i := 1; i < len(names); i++ {
		if names[i] == names[i-1] {
			return Roster{}, errInput
		}
	}
	r := Roster{Version: version, Members: names, PrevHash: prev, Signer: EncodeBase64(sk[32:])}
	b, e := rosterBody(r)
	if e != nil {
		return Roster{}, e
	}
	sig, e := sign(sk, b)
	if e != nil {
		return Roster{}, e
	}
	r.Sig = EncodeBase64(sig)
	return r, nil
}
func NewGenesisRoster(signer []byte) (Roster, error) {
	if len(signer) != 64 {
		return Roster{}, errInput
	}
	return rosterCreate(1, "", [][]byte{signer[32:]}, signer)
}
func NextRoster(prev Roster, members [][]byte, signer []byte) (Roster, error) {
	if rosterValid(prev) != nil || len(signer) != 64 || !member(prev, signer[32:]) || prev.Version >= maxRosterVersion {
		return Roster{}, errInput
	}
	h, e := rosterHash(prev)
	if e != nil {
		return Roster{}, e
	}
	return rosterCreate(prev.Version+1, h, members, signer)
}

// verifyRosterSignature checks that r.Sig is a valid signature by r.Signer over the roster body.
func verifyRosterSignature(r Roster) error {
	pk, e := DecodeBase64(r.Signer)
	if e != nil {
		return errInput
	}
	sig, e := DecodeBase64(r.Sig)
	if e != nil {
		return errInput
	}
	body, e := rosterBody(r)
	if e != nil {
		return e
	}
	return verify(pk, body, sig)
}

// VerifyPinnedRoster checks a roster a device is about to pin (trust anchor). It is always
// signature-checked; a genesis roster (version 1) must additionally be self-signed by one of its
// own members. A pinned roster with version > 1 must have come from an owner device (out of band,
// e.g. countersigned enrollment) — its signer cannot be checked against an earlier roster here.
func VerifyPinnedRoster(r Roster) error {
	if e := rosterValid(r); e != nil {
		return e
	}
	if r.Version == 1 {
		pk, e := DecodeBase64(r.Signer)
		if e != nil || !member(r, pk) {
			return errors.New("core: genesis roster signer is not a member")
		}
	}
	return verifyRosterSignature(r)
}

func VerifyRosterChain(pinned Roster, chain []Roster) error {
	if e := VerifyPinnedRoster(pinned); e != nil {
		return e
	}
	prev := pinned
	for _, r := range chain {
		if e := rosterValid(r); e != nil {
			return e
		}
		h, e := rosterHash(prev)
		if e != nil {
			return e
		}
		if r.Version != prev.Version+1 || subtle.ConstantTimeCompare([]byte(h), []byte(r.PrevHash)) != 1 {
			return errors.New("core: broken roster chain")
		}
		pk, e := DecodeBase64(r.Signer)
		if e != nil || !member(prev, pk) {
			return errors.New("core: roster signer not trusted")
		}
		sig, e := DecodeBase64(r.Sig)
		if e != nil {
			return e
		}
		body, e := rosterBody(r)
		if e != nil {
			return e
		}
		if e = verify(pk, body, sig); e != nil {
			return e
		}
		prev = r
	}
	return nil
}
func VerifyItemWithRoster(r Roster, pk []byte, id, version, ciphertext, label string, sig []byte) error {
	if rosterValid(r) != nil || !member(r, pk) {
		return errors.New("core: signer not in roster")
	}
	return VerifyItem(pk, id, version, ciphertext, label, sig)
}
func VerifyGrantWithRoster(r Roster, pk []byte, id, version, device, blob string, sig []byte) error {
	if rosterValid(r) != nil || !member(r, pk) {
		return errors.New("core: signer not in roster")
	}
	return VerifyGrant(pk, id, version, device, blob, sig)
}
func NewRecoveryCode(r io.Reader) (string, error) {
	b, e := randomBytes(r, 16)
	if e != nil {
		return "", e
	}
	s := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(b)
	var parts []string
	for len(s) > 4 {
		parts = append(parts, s[:4])
		s = s[4:]
	}
	parts = append(parts, s)
	return strings.Join(parts, "-"), nil
}
func ParseRecoveryCode(code string) ([]byte, error) {
	s := strings.ToUpper(strings.ReplaceAll(strings.ReplaceAll(code, "-", ""), " ", ""))
	b, e := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(s)
	if e != nil || len(b) != 16 || base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(b) != s {
		return nil, errInput
	}
	return b, nil
}
func DeriveRecoveryKey(code string, salt []byte) ([]byte, error) {
	b, e := ParseRecoveryCode(code)
	if e != nil || len(salt) < 16 {
		return nil, errInput
	}
	return argon2.IDKey(b, salt, 3, 64*1024, 4, 32), nil
}
func WrapOVKWithRecovery(key, ovk []byte) (string, error) {
	if len(ovk) != 32 {
		return "", errInput
	}
	return seal(rand.Reader, key, ovk, "lk2/recovery")
}
func UnwrapOVKWithRecovery(key []byte, blob string) ([]byte, error) {
	b, e := open(key, blob, "lk2/recovery")
	if e != nil {
		return nil, e
	}
	if len(b) != 32 {
		return nil, errInput
	}
	return b, nil
}
