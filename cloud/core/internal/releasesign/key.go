package releasesign

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"strings"
)

type keyFile struct {
	Version    int    `json:"version"`
	KeyID      string `json:"key_id"`
	Salt       string `json:"salt"`
	Nonce      string `json:"nonce"`
	Ciphertext string `json:"ciphertext"`
}

func wipe(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
func EncryptKey(id string, private ed25519.PrivateKey, password []byte) ([]byte, error) {
	if id == "" || len(private) != ed25519.PrivateKeySize || len(password) == 0 {
		return nil, errors.New("invalid key or empty password")
	}
	salt := make([]byte, 32)
	nonce := make([]byte, 12)
	if _, e := io.ReadFull(rand.Reader, salt); e != nil {
		return nil, e
	}
	if _, e := io.ReadFull(rand.Reader, nonce); e != nil {
		return nil, e
	}
	key := derive(password, salt)
	defer wipe(key)
	block, e := aes.NewCipher(key)
	if e != nil {
		return nil, e
	}
	g, e := cipher.NewGCM(block)
	if e != nil {
		return nil, e
	}
	ct := g.Seal(nil, nonce, private, []byte("lionkey-keyfile-v1\n"+id))
	return json.Marshal(keyFile{1, id, base64.StdEncoding.EncodeToString(salt), base64.StdEncoding.EncodeToString(nonce), base64.StdEncoding.EncodeToString(ct)})
}
func DecryptKey(raw, password []byte) (string, ed25519.PrivateKey, error) {
	var f keyFile
	if len(raw) > 8192 || json.Unmarshal(raw, &f) != nil || f.Version != 1 || f.KeyID == "" || len(password) == 0 {
		return "", nil, errors.New("invalid key file")
	}
	salt, e := base64.StdEncoding.Strict().DecodeString(f.Salt)
	if e != nil || len(salt) != 32 {
		return "", nil, errors.New("invalid salt")
	}
	nonce, e := base64.StdEncoding.Strict().DecodeString(f.Nonce)
	if e != nil || len(nonce) != 12 {
		return "", nil, errors.New("invalid nonce")
	}
	ct, e := base64.StdEncoding.Strict().DecodeString(f.Ciphertext)
	if e != nil || len(ct) != 80 {
		return "", nil, errors.New("invalid ciphertext")
	}
	key := derive(password, salt)
	defer wipe(key)
	block, e := aes.NewCipher(key)
	if e != nil {
		return "", nil, e
	}
	g, e := cipher.NewGCM(block)
	if e != nil {
		return "", nil, e
	}
	private, e := g.Open(nil, nonce, ct, []byte("lionkey-keyfile-v1\n"+f.KeyID))
	if e != nil {
		return "", nil, errors.New("wrong password or damaged key file")
	}
	if !hmacEqual(private, ed25519.NewKeyFromSeed(private[:32])) {
		wipe(private)
		return "", nil, errors.New("invalid private key")
	}
	return f.KeyID, ed25519.PrivateKey(private), nil
}
func hmacEqual(a, b []byte) bool { return len(a) == len(b) && subtleEqual(a, b) }
func subtleEqual(a, b []byte) bool {
	var x byte
	for i := range a {
		x |= a[i] ^ b[i]
	}
	return x == 0
}
func Fingerprint(pub []byte) string {
	sum := sha256.Sum256(pub)
	s := strings.ToUpper(hex.EncodeToString(sum[:]))
	parts := make([]string, 0, 16)
	for i := 0; i < len(s); i += 4 {
		parts = append(parts, s[i:i+4])
	}
	return "LK-REL-" + strings.Join(parts, "-")
}
func PublicString(priv ed25519.PrivateKey) string {
	return base64.StdEncoding.EncodeToString(priv.Public().(ed25519.PublicKey))
}
