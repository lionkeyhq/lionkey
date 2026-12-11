package releasesign

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
)

const ManifestDomain = "lionkey-release-manifest-v1\n"
const RotationDomain = "lionkey-key-rotation-v1\n"

type RotationPayload struct {
	SchemaVersion int    `json:"schema_version"`
	OldKeyID      string `json:"old_key_id"`
	NewKeyID      string `json:"new_key_id"`
	NewPublicKey  string `json:"new_public_key"`
	EffectiveAt   string `json:"effective_at"`
	RetireOldAt   string `json:"retire_old_at"`
	Reason        string `json:"reason"`
}
type Rotation struct {
	RotationPayload
	SigByOld string `json:"sig_by_old"`
	SigByNew string `json:"sig_by_new"`
}
type Signature struct {
	KeyID string `json:"key_id"`
	Sig   string `json:"sig"`
}
type SignatureFile struct {
	SchemaVersion  int         `json:"schema_version"`
	Algorithm      string      `json:"algorithm"`
	ManifestSHA256 string      `json:"manifest_sha256"`
	Signatures     []Signature `json:"signatures"`
	Rotation       *Rotation   `json:"rotation"`
}

func RotationBytes(payload RotationPayload) ([]byte, error) {
	var b bytes.Buffer
	e := json.NewEncoder(&b)
	e.SetEscapeHTML(false)
	if err := e.Encode(payload); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(b.Bytes(), []byte("\n")), nil
}
func ManifestMessage(raw []byte) []byte { return append([]byte(ManifestDomain), raw...) }
func SignManifest(raw []byte, id string, private ed25519.PrivateKey) SignatureFile {
	sum := sha256.Sum256(raw)
	return SignatureFile{1, "ed25519", hex.EncodeToString(sum[:]), []Signature{{id, base64.StdEncoding.EncodeToString(ed25519.Sign(private, ManifestMessage(raw)))}}, nil}
}
func SignRotation(p RotationPayload, old, new ed25519.PrivateKey) (Rotation, error) {
	b, e := RotationBytes(p)
	if e != nil {
		return Rotation{}, e
	}
	msg := append([]byte(RotationDomain), b...)
	return Rotation{p, base64.StdEncoding.EncodeToString(ed25519.Sign(old, msg)), base64.StdEncoding.EncodeToString(ed25519.Sign(new, msg))}, nil
}
