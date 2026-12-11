package lanpair

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"strings"
	"testing"
)

func frames(in ResponderInput, m InitiatorInput) []Frame {
	return []Frame{{T: "hello", V: 1, Ceremony: in.Ceremony}, commitFrame(in.Device, in.Name, in.EncPub, in.SignPub, in.Commit), {T: "nonce", NonceM: m.NonceM, Vault: m.Vault, Verifier: m.Verifier, VerifierSignPub: m.VerifierSignPub}, {T: "reveal", RN: in.RN}, {T: "abort", Reason: "busy"}}
}

func wire(t testing.TB, f Frame) []byte {
	t.Helper()
	var b bytes.Buffer
	if err := WriteFrame(&b, f); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func TestFrameRoundTrip(t *testing.T) {
	n, m := fixture(t)
	for _, f := range frames(n, m) {
		t.Run(f.T, func(t *testing.T) {
			b := wire(t, f)
			got, err := ReadFrame(bytes.NewReader(b))
			if err != nil || got != f {
				t.Fatalf("got %#v, %v; want %#v", got, err, f)
			}
		})
	}
}

func TestDecodeFrameRejects(t *testing.T) {
	n, m := fixture(t)
	commit, _ := EncodeFrame(frames(n, m)[1])
	c := string(commit)
	hello := `{"t":"hello","v":1,"ceremony":"CER1"}`
	cases := map[string]string{
		"unknown type": `{"t":"other"}`, "missing": `{"t":"hello","v":1}`,
		"unknown key":    `{"t":"hello","v":1,"ceremony":"CER1","x":1}`,
		"duplicate":      `{"t":"hello","t":"hello","v":1,"ceremony":"CER1"}`,
		"case":           `{"T":"hello","v":1,"ceremony":"CER1"}`,
		"float":          `{"t":"hello","v":1.0,"ceremony":"CER1"}`,
		"string version": `{"t":"hello","v":"1","ceremony":"CER1"}`,
		"escape":         `{"t":"\u0068ello","v":1,"ceremony":"CER1"}`,
		"whitespace":     strings.Replace(hello, ",", ", ", 1),
		"uppercase hex":  strings.Replace(c, n.Commit, strings.Repeat("A", 64), 1),
		"padding":        strings.Replace(c, n.EncPub, n.EncPub+"=", 1),
		"short key":      strings.Replace(c, n.EncPub, n.EncPub[:len(n.EncPub)-2], 1),
		"control":        strings.Replace(c, n.Name, `bad\nname`, 1),
		"long name":      strings.Replace(c, n.Name, strings.Repeat("a", 61), 1),
		"emoji":          strings.Replace(c, n.Name, "😀", 1),
		"abort reason":   `{"t":"abort","reason":"nope"}`,
		"invalid utf8":   string([]byte{'{', 0xff, '}'}),
	}
	for name, payload := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := DecodeFrame([]byte(payload)); !errors.Is(err, errFrame) {
				t.Fatalf("error = %v, want errFrame", err)
			}
		})
	}
}

func FuzzReadFrame(f *testing.F) {
	n, m := fixture(f)
	for _, frame := range frames(n, m) {
		f.Add(wire(f, frame))
	}
	f.Add([]byte{0, 0, 0, 0})
	f.Add([]byte{0, 0, 16, 1})
	f.Add([]byte{0, 0, 0, 2, '{'})
	f.Fuzz(func(t *testing.T, b []byte) {
		r := bytes.NewReader(b)
		frame, err := ReadFrame(r)
		if err != nil {
			return
		}
		length := int(binary.BigEndian.Uint32(b[:4]))
		if length != len(b)-r.Len()-4 {
			t.Fatal("length differs from consumed payload")
		}
		encoded, err := EncodeFrame(frame)
		if err != nil || !bytes.Equal(encoded, b[4:4+length]) {
			t.Fatalf("non-canonical successful read: %v", err)
		}
		_, _ = io.Copy(io.Discard, r)
	})
}
