// Package lanpair implements LAN pairing and filters mDNS peers to avoid remote,
// tunnel-routed, or local-machine impersonators.
package lanpair

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"unicode"
	"unicode/utf8"

	"lionkey.com.tw/core"
)

// ErrVersion indicates an unsupported hello protocol version.
var ErrVersion = errors.New("lanpair: unsupported version")

var errFrame = errors.New("lanpair: invalid frame")

// Frame contains the fields of one LAN pairing message.
type Frame struct {
	T               string `json:"t"`
	V               int    `json:"v"`
	Ceremony        string `json:"ceremony"`
	Device          string `json:"device"`
	Name            string `json:"name"`
	EncPub          string `json:"enc_pub"`
	SignPub         string `json:"sign_pub"`
	Commit          string `json:"commit"`
	NonceM          string `json:"nonce_m"`
	Vault           string `json:"vault"`
	Verifier        string `json:"verifier"`
	VerifierSignPub string `json:"verifier_sign_pub"`
	RN              string `json:"r_n"`
	Reason          string `json:"reason"`
}

func validID(s string) bool {
	if len(s) < 1 || len(s) > 128 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '-') {
			return false
		}
	}
	return true
}

func validName(s string) bool {
	if !utf8.ValidString(s) || utf8.RuneCountInString(s) < 1 || utf8.RuneCountInString(s) > 60 {
		return false
	}
	for _, r := range s {
		if !unicode.IsLetter(r) && !unicode.IsNumber(r) && r != ' ' && r != '.' && r != '_' && r != ':' && r != '-' {
			return false
		}
	}
	return true
}

func validB64(s string, n int) bool {
	b, err := core.DecodeBase64(s)
	return err == nil && len(b) == n
}

func encodeFrame(f Frame, allowVersion bool) ([]byte, error) {
	var v any
	switch f.T {
	case "hello":
		if !validID(f.Ceremony) {
			return nil, errFrame
		}
		if f.V != 1 && !allowVersion {
			return nil, ErrVersion
		}
		v = struct {
			T        string `json:"t"`
			V        int    `json:"v"`
			Ceremony string `json:"ceremony"`
		}{f.T, f.V, f.Ceremony}
	case "commit":
		if !validID(f.Device) || !validName(f.Name) || !validB64(f.EncPub, 32) || !validB64(f.SignPub, 32) || !core.ValidVaultIDHex(f.Commit) {
			return nil, errFrame
		}
		v = struct {
			T       string `json:"t"`
			Device  string `json:"device"`
			Name    string `json:"name"`
			EncPub  string `json:"enc_pub"`
			SignPub string `json:"sign_pub"`
			Commit  string `json:"commit"`
		}{f.T, f.Device, f.Name, f.EncPub, f.SignPub, f.Commit}
	case "nonce":
		if !validB64(f.NonceM, 16) || !core.ValidVaultIDHex(f.Vault) || !validID(f.Verifier) || !validB64(f.VerifierSignPub, 32) {
			return nil, errFrame
		}
		v = struct {
			T               string `json:"t"`
			NonceM          string `json:"nonce_m"`
			Vault           string `json:"vault"`
			Verifier        string `json:"verifier"`
			VerifierSignPub string `json:"verifier_sign_pub"`
		}{f.T, f.NonceM, f.Vault, f.Verifier, f.VerifierSignPub}
	case "reveal":
		if !validB64(f.RN, 32) {
			return nil, errFrame
		}
		v = struct {
			T  string `json:"t"`
			RN string `json:"r_n"`
		}{f.T, f.RN}
	case "abort":
		if f.Reason != "busy" && f.Reason != "version" && f.Reason != "mismatch" && f.Reason != "timeout" {
			return nil, errFrame
		}
		v = struct {
			T      string `json:"t"`
			Reason string `json:"reason"`
		}{f.T, f.Reason}
	default:
		return nil, errFrame
	}
	var b bytes.Buffer
	e := json.NewEncoder(&b)
	e.SetEscapeHTML(false)
	if err := e.Encode(v); err != nil {
		return nil, errFrame
	}
	return bytes.TrimSuffix(b.Bytes(), []byte("\n")), nil
}

// EncodeFrame validates and encodes a frame as canonical JSON.
func EncodeFrame(f Frame) ([]byte, error) { return encodeFrame(f, false) }

// DecodeFrame accepts only valid, canonically encoded frames.
func DecodeFrame(payload []byte) (Frame, error) {
	var f Frame
	if len(payload) == 0 || len(payload) > 4096 || !utf8.Valid(payload) || json.Unmarshal(payload, &f) != nil {
		return Frame{}, errFrame
	}
	b, err := encodeFrame(f, true)
	if err != nil || !bytes.Equal(b, payload) {
		return Frame{}, errFrame
	}
	if f.T == "hello" && f.V != 1 {
		return Frame{}, ErrVersion
	}
	return f, nil
}

// WriteFrame writes one length-prefixed frame in a single write.
func WriteFrame(w io.Writer, f Frame) error {
	b, err := EncodeFrame(f)
	if err != nil {
		return err
	}
	if len(b) > 4096 {
		return errFrame
	}
	out := make([]byte, 4+len(b))
	binary.BigEndian.PutUint32(out, uint32(len(b)))
	copy(out[4:], b)
	n, err := w.Write(out)
	if err != nil {
		return err
	}
	if n != len(out) {
		return io.ErrShortWrite
	}
	return nil
}

// ReadFrame reads and validates one bounded length-prefixed frame.
func ReadFrame(r io.Reader) (Frame, error) {
	var header [4]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return Frame{}, err
	}
	n := binary.BigEndian.Uint32(header[:])
	if n == 0 || n > 4096 {
		return Frame{}, errFrame
	}
	b := make([]byte, n)
	if _, err := io.ReadFull(r, b); err != nil {
		return Frame{}, err
	}
	return DecodeFrame(b)
}
