// lionkey-sign is an offline owner tool; it is not part of the lionkey client.
package main

import (
	"bufio"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"lionkey.com.tw/core/internal/releasesign"
)

type signer interface {
	ID() string
	Public() ed25519.PublicKey
	Sign([]byte) ([]byte, error)
	Close()
}
type fileSigner struct {
	id  string
	key ed25519.PrivateKey
}

func (s *fileSigner) ID() string                    { return s.id }
func (s *fileSigner) Public() ed25519.PublicKey     { return s.key.Public().(ed25519.PublicKey) }
func (s *fileSigner) Sign(b []byte) ([]byte, error) { return ed25519.Sign(s.key, b), nil }
func (s *fileSigner) Close() {
	for i := range s.key {
		s.key[i] = 0
	}
}

// TODO: Implement only after owner tests OpenPGP card signing on actual hardware.
// gpg detached signatures sign an OpenPGP packet hash, not ManifestMessage;
// extracting their Ed25519 components does not yield a raw manifest signature.
func openSigner(backend, path string) (signer, error) {
	if backend != "keyfile" {
		return nil, errors.New("YubiKey backend not implemented; requires hardware validation")
	}
	raw, e := os.ReadFile(path)
	if e != nil {
		return nil, e
	}
	pass, e := password()
	if e != nil {
		return nil, e
	}
	defer clearBytes(pass)
	id, key, e := releasesign.DecryptKey(raw, pass)
	if e != nil {
		return nil, e
	}
	return &fileSigner{id, key}, nil
}
func clearBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

var passReader = bufio.NewReader(os.Stdin)

func password() ([]byte, error) {
	info, e := os.Stdin.Stat()
	if e != nil {
		return nil, e
	}
	terminal := info.Mode()&os.ModeCharDevice != 0
	if terminal {
		fmt.Fprint(os.Stderr, "密碼：")
		cmd := exec.Command("stty", "-echo")
		cmd.Stdin = os.Stdin
		if e = cmd.Run(); e != nil {
			return nil, e
		}
		defer func() { c := exec.Command("stty", "echo"); c.Stdin = os.Stdin; _ = c.Run(); fmt.Fprintln(os.Stderr) }()
	}
	line, e := passReader.ReadString('\n')
	if e != nil && e != io.EOF {
		return nil, e
	}
	line = strings.TrimSuffix(strings.TrimSuffix(line, "\n"), "\r")
	if line == "" {
		return nil, errors.New("empty password")
	}
	return []byte(line), nil
}
func writeNew(path string, b []byte, mode os.FileMode) error {
	f, e := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if e != nil {
		return e
	}
	_, e = f.Write(b)
	if e == nil {
		e = f.Sync()
	}
	closeErr := f.Close()
	if e != nil {
		_ = os.Remove(path)
		return e
	}
	return closeErr
}
func read(path string, limit int64) ([]byte, error) {
	f, e := os.Open(path)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	b, e := io.ReadAll(io.LimitReader(f, limit+1))
	if e != nil {
		return nil, e
	}
	if int64(len(b)) > limit {
		return nil, errors.New("file too large")
	}
	return b, nil
}
func flags(name string) *flag.FlagSet {
	f := flag.NewFlagSet(name, flag.ContinueOnError)
	f.SetOutput(os.Stderr)
	return f
}
func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: lionkey-sign {keygen-file|sign|verify|verify-artifacts|rotate-key}")
		os.Exit(2)
	}
	if e := run(os.Args[1], os.Args[2:]); e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
}
func run(cmd string, args []string) error {
	switch cmd {
	case "keygen-file":
		f := flags(cmd)
		id := f.String("key-id", "", "key ID")
		out := f.String("out", "", "new key file")
		if e := f.Parse(args); e != nil {
			return e
		}
		if *id == "" || *out == "" {
			return errors.New("--key-id and --out required")
		}
		pass, e := password()
		if e != nil {
			return e
		}
		defer clearBytes(pass)
		pub, priv, e := ed25519.GenerateKey(rand.Reader)
		if e != nil {
			return e
		}
		defer clearBytes(priv)
		b, e := releasesign.EncryptKey(*id, priv, pass)
		if e != nil {
			return e
		}
		if e = writeNew(*out, b, 0600); e != nil {
			return e
		}
		fmt.Printf("Key ID: %s\nPublic key (base64): %s\nFingerprint: %s\n", *id, base64.StdEncoding.EncodeToString(pub), releasesign.Fingerprint(pub))
		return nil
	case "sign":
		f := flags(cmd)
		in := f.String("in", "", "manifest input")
		out := f.String("out", "manifest.json", "manifest output")
		sigout := f.String("sig-out", "manifest.json.sig", "signature output")
		key := f.String("key", "", "encrypted key")
		id := f.String("key-id", "", "key ID")
		backend := f.String("backend", "keyfile", "keyfile or yubikey")
		rotation := f.String("rotation", "", "optional rotation JSON")
		if e := f.Parse(args); e != nil {
			return e
		}
		raw, e := read(*in, 64<<10)
		if e != nil {
			return e
		}
		if !json.Valid(raw) {
			return errors.New("invalid manifest JSON")
		}
		s, e := openSigner(*backend, *key)
		if e != nil {
			return e
		}
		defer s.Close()
		if *id != "" && *id != s.ID() {
			return errors.New("key ID mismatch")
		}
		signature, e := s.Sign(releasesign.ManifestMessage(raw))
		if e != nil {
			return e
		}
		sum := sha256.Sum256(raw)
		sf := releasesign.SignatureFile{SchemaVersion: 1, Algorithm: "ed25519", ManifestSHA256: hex.EncodeToString(sum[:]), Signatures: []releasesign.Signature{{KeyID: s.ID(), Sig: base64.StdEncoding.EncodeToString(signature)}}}
		if *rotation != "" {
			b, e := read(*rotation, 16<<10)
			if e != nil {
				return e
			}
			var r releasesign.Rotation
			if e = json.Unmarshal(b, &r); e != nil {
				return e
			}
			sf.Rotation = &r
		}
		b, e := json.MarshalIndent(sf, "", "  ")
		if e != nil {
			return e
		}
		if e = writeNew(*out, raw, 0644); e != nil {
			return e
		}
		if e = writeNew(*sigout, append(b, '\n'), 0644); e != nil {
			_ = os.Remove(*out)
			return e
		}
		return nil
	case "verify":
		f := flags(cmd)
		manifest := f.String("manifest", "manifest.json", "manifest")
		sig := f.String("sig", "manifest.json.sig", "signature")
		id := f.String("key-id", "", "trusted key ID")
		pub := f.String("public-key", "", "trusted base64 public key")
		if e := f.Parse(args); e != nil {
			return e
		}
		raw, e := read(*manifest, 64<<10)
		if e != nil {
			return e
		}
		b, e := read(*sig, 16<<10)
		if e != nil {
			return e
		}
		pk, e := base64.StdEncoding.Strict().DecodeString(*pub)
		if e != nil || len(pk) != 32 || *id == "" {
			return errors.New("--key-id and trusted --public-key required")
		}
		var sf releasesign.SignatureFile
		if e = json.Unmarshal(b, &sf); e != nil {
			return e
		}
		sum := sha256.Sum256(raw)
		if sf.SchemaVersion != 1 || sf.Algorithm != "ed25519" || sf.ManifestSHA256 != hex.EncodeToString(sum[:]) {
			return errors.New("invalid signature envelope")
		}
		for _, s := range sf.Signatures {
			v, e := base64.StdEncoding.Strict().DecodeString(s.Sig)
			if e == nil && s.KeyID == *id && ed25519.Verify(pk, releasesign.ManifestMessage(raw), v) {
				fmt.Println("簽章有效")
				return nil
			}
		}
		return errors.New("signature verification failed")
	case "verify-artifacts":
		f := flags(cmd)
		manifest := f.String("manifest", "", "manifest")
		dir := f.String("dir", "", "artifact directory")
		if e := f.Parse(args); e != nil {
			return e
		}
		return verifyArtifacts(*manifest, *dir)
	case "rotate-key":
		f := flags(cmd)
		old := f.String("old-key", "", "old key file")
		newkey := f.String("new-key", "", "new key file")
		effective := f.String("effective-at", "", "UTC RFC3339")
		retire := f.String("retire-old-at", "", "UTC RFC3339")
		reason := f.String("reason", "", "reason")
		out := f.String("out", "rotation.json", "output")
		if e := f.Parse(args); e != nil {
			return e
		}
		a, e := openSigner("keyfile", *old)
		if e != nil {
			return e
		}
		defer a.Close()
		b, e := openSigner("keyfile", *newkey)
		if e != nil {
			return e
		}
		defer b.Close()
		t1, e := time.Parse(time.RFC3339, *effective)
		if e != nil || !strings.HasSuffix(*effective, "Z") {
			return errors.New("invalid effective time")
		}
		t2, e := time.Parse(time.RFC3339, *retire)
		if e != nil || !strings.HasSuffix(*retire, "Z") || !t2.After(t1) || a.ID() == b.ID() {
			return errors.New("invalid retirement time or key IDs")
		}
		p := releasesign.RotationPayload{SchemaVersion: 1, OldKeyID: a.ID(), NewKeyID: b.ID(), NewPublicKey: base64.StdEncoding.EncodeToString(b.Public()), EffectiveAt: *effective, RetireOldAt: *retire, Reason: *reason}
		payload, e := releasesign.RotationBytes(p)
		if e != nil {
			return e
		}
		msg := append([]byte(releasesign.RotationDomain), payload...)
		sa, e := a.Sign(msg)
		if e != nil {
			return e
		}
		sb, e := b.Sign(msg)
		if e != nil {
			return e
		}
		r := releasesign.Rotation{RotationPayload: p, SigByOld: base64.StdEncoding.EncodeToString(sa), SigByNew: base64.StdEncoding.EncodeToString(sb)}
		raw, e := json.MarshalIndent(r, "", "  ")
		if e != nil {
			return e
		}
		return writeNew(*out, append(raw, '\n'), 0644)
	}
	return errors.New("unknown command")
}
func verifyArtifacts(manifest, dir string) error {
	raw, e := read(manifest, 64<<10)
	if e != nil {
		return e
	}
	var m struct {
		Artifacts map[string]struct {
			BinaryRelpath string `json:"binary_relpath"`
			SHA256        string `json:"sha256"`
			Size          int64  `json:"size"`
		} `json:"artifacts"`
	}
	if e = json.Unmarshal(raw, &m); e != nil {
		return e
	}
	if len(m.Artifacts) == 0 || dir == "" {
		return errors.New("missing artifacts or directory")
	}
	root, e := filepath.Abs(dir)
	if e != nil {
		return e
	}
	root, e = filepath.EvalSymlinks(root)
	if e != nil {
		return e
	}
	for platform, a := range m.Artifacts {
		if platform == "" || filepath.Base(platform) != platform || platform == "." || platform == ".." || strings.ContainsAny(platform, "/\\") || filepath.IsAbs(a.BinaryRelpath) || a.BinaryRelpath == "" || strings.Contains(a.BinaryRelpath, "\\") || filepath.Clean(a.BinaryRelpath) != a.BinaryRelpath || a.BinaryRelpath == ".." || strings.HasPrefix(a.BinaryRelpath, "../") {
			return errors.New("invalid artifact path")
		}
		p := filepath.Join(root, platform, filepath.FromSlash(a.BinaryRelpath))
		rel, e := filepath.Rel(root, p)
		if e != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return errors.New("artifact escapes directory")
		}
		resolved, e := filepath.EvalSymlinks(p)
		if e != nil {
			return e
		}
		if resolved != p {
			return errors.New("artifact symlink rejected")
		}
		file, e := os.Open(p)
		if e != nil {
			return e
		}
		info, e := file.Stat()
		if e != nil {
			file.Close()
			return e
		}
		if !info.Mode().IsRegular() || info.Size() != a.Size || a.Size <= 0 {
			file.Close()
			return fmt.Errorf("artifact %s size mismatch", platform)
		}
		h := sha256.New()
		_, e = io.Copy(h, file)
		file.Close()
		if e != nil {
			return e
		}
		expected, e := hex.DecodeString(a.SHA256)
		if e != nil || len(expected) != 32 || a.SHA256 != strings.ToLower(a.SHA256) || subtle.ConstantTimeCompare(expected, h.Sum(nil)) != 1 {
			return fmt.Errorf("artifact %s SHA-256 mismatch", platform)
		}
	}
	fmt.Println("所有 artifact 雜湊與大小相符")
	return nil
}
