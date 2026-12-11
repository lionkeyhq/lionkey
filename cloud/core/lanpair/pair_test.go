package lanpair

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"lionkey.com.tw/core"
)

func fixture(t testing.TB) (ResponderInput, InitiatorInput) {
	t.Helper()
	random := func(n int) []byte {
		b := make([]byte, n)
		if _, err := rand.Read(b); err != nil {
			t.Fatal(err)
		}
		return b
	}
	enc, sign, rn := random(32), random(32), random(32)
	bundle, err := core.PKBundle(enc, sign)
	if err != nil {
		t.Fatal(err)
	}
	commit, err := core.EnrollCommit(bundle, rn)
	if err != nil {
		t.Fatal(err)
	}
	n := ResponderInput{Ceremony: "CER1", Device: "device", Name: "Device", EncPub: core.EncodeBase64(enc), SignPub: core.EncodeBase64(sign), Commit: hex.EncodeToString(commit), RN: core.EncodeBase64(rn), Gate: &RevealGate{}}
	m := InitiatorInput{Ceremony: n.Ceremony, Device: n.Device, Name: n.Name, EncPub: n.EncPub, SignPub: n.SignPub, Commit: n.Commit, NonceM: core.EncodeBase64(random(16)), Vault: hex.EncodeToString(random(32)), Verifier: "verifier", VerifierSignPub: core.EncodeBase64(random(32))}
	return n, m
}

type recordingConn struct {
	net.Conn
	written bytes.Buffer
}

func (c *recordingConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	c.written.Write(p[:n])
	return n, err
}

func TestHappyPath(t *testing.T) {
	n, m := fixture(t)
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	type result struct {
		value ResponderResult
		err   error
	}
	ch := make(chan result, 1)
	go func() { v, err := Respond(context.Background(), a, n); ch <- result{v, err} }()
	rn, err := Initiate(context.Background(), b, m)
	if err != nil || rn != n.RN {
		t.Fatalf("Initiate returned the wrong value or error: %v", err)
	}
	r := <-ch
	if r.err != nil || r.value != (ResponderResult{m.NonceM, m.Vault, m.Verifier, m.VerifierSignPub}) {
		t.Fatalf("Respond = %#v, %v", r.value, r.err)
	}
	if transport, ok := n.Gate.Claimed(); !ok || transport != core.TransportLAN {
		t.Fatalf("gate = %v, %v", transport, ok)
	}
}

func TestInitiatorRejects(t *testing.T) {
	for _, tc := range []struct {
		name      string
		makeReply func(*testing.T, ResponderInput, InitiatorInput, net.Conn)
		want      error
		reason    string
	}{
		{"device", func(t *testing.T, n ResponderInput, m InitiatorInput, c net.Conn) {
			n.Device = "other"
			WriteFrame(c, commitFrame(n.Device, n.Name, n.EncPub, n.SignPub, n.Commit))
		}, ErrMismatch, "busy"},
		{"commit", func(t *testing.T, n ResponderInput, m InitiatorInput, c net.Conn) {
			n.Commit = strings.Repeat("a", 64)
			WriteFrame(c, commitFrame(n.Device, n.Name, n.EncPub, n.SignPub, n.Commit))
		}, ErrMismatch, "busy"},
		{"bad reveal", func(t *testing.T, n ResponderInput, m InitiatorInput, c net.Conn) {
			WriteFrame(c, frames(n, m)[1])
			ReadFrame(c)
			WriteFrame(c, Frame{T: "reveal", RN: core.EncodeBase64(make([]byte, 32))})
		}, ErrMismatch, "mismatch"},
		{"extra key", func(t *testing.T, n ResponderInput, m InitiatorInput, c net.Conn) {
			p, _ := EncodeFrame(frames(n, m)[1])
			raw(c, append(p[:len(p)-1], []byte(`,"x":1}`)...))
		}, errFrame, "mismatch"},
		{"oversize", func(t *testing.T, n ResponderInput, m InitiatorInput, c net.Conn) { c.Write([]byte{0, 0, 16, 1}) }, errFrame, "mismatch"},
		{"zero", func(t *testing.T, n ResponderInput, m InitiatorInput, c net.Conn) { c.Write([]byte{0, 0, 0, 0}) }, errFrame, "mismatch"},
		{"truncated", func(t *testing.T, n ResponderInput, m InitiatorInput, c net.Conn) {
			c.Write(append([]byte{0, 0, 0, 100}, []byte("1234567890")...))
			c.Close()
		}, io.ErrUnexpectedEOF, ""},
		{"wrong type", func(t *testing.T, n ResponderInput, m InitiatorInput, c net.Conn) { WriteFrame(c, frames(n, m)[2]) }, ErrMismatch, "mismatch"},
		{"whitespace", func(t *testing.T, n ResponderInput, m InitiatorInput, c net.Conn) {
			p, _ := EncodeFrame(frames(n, m)[1])
			raw(c, []byte(strings.Replace(string(p), ",", ", ", 1)))
		}, errFrame, "mismatch"},
		{"peer abort", func(t *testing.T, n ResponderInput, m InitiatorInput, c net.Conn) {
			WriteFrame(c, Frame{T: "abort", Reason: "busy"})
		}, nil, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			n, m := fixture(t)
			a, b := net.Pipe()
			defer a.Close()
			defer b.Close()
			received := make(chan Frame, 1)
			go func() {
				defer b.Close()
				ReadFrame(b)
				tc.makeReply(t, n, m, b)
				if tc.reason != "" {
					f, _ := ReadFrame(b)
					received <- f
				}
			}()
			_, err := Initiate(context.Background(), a, m)
			if tc.name == "peer abort" {
				var ae *AbortError
				if !errors.As(err, &ae) || ae.Reason != "busy" {
					t.Fatalf("abort = %v", err)
				}
			} else if !errors.Is(err, tc.want) {
				t.Fatalf("error = %v, want %v", err, tc.want)
			}
			if tc.reason != "" {
				if f := <-received; f.T != "abort" || f.Reason != tc.reason {
					t.Fatalf("abort = %#v", f)
				}
			}
		})
	}
}

func raw(w io.Writer, payload []byte) {
	var h [4]byte
	binary.BigEndian.PutUint32(h[:], uint32(len(payload)))
	w.Write(append(h[:], payload...))
}

type memoryConn struct {
	input  *bytes.Reader
	output bytes.Buffer
}

func (c *memoryConn) Read(p []byte) (int, error)       { return c.input.Read(p) }
func (c *memoryConn) Write(p []byte) (int, error)      { return c.output.Write(p) }
func (c *memoryConn) Close() error                     { return nil }
func (c *memoryConn) LocalAddr() net.Addr              { return &net.TCPAddr{} }
func (c *memoryConn) RemoteAddr() net.Addr             { return &net.TCPAddr{} }
func (c *memoryConn) SetDeadline(time.Time) error      { return nil }
func (c *memoryConn) SetReadDeadline(time.Time) error  { return nil }
func (c *memoryConn) SetWriteDeadline(time.Time) error { return nil }

func checkNoReveal(t *testing.T, output []byte, rn string) {
	t.Helper()
	if bytes.Contains(output, []byte(`"t":"reveal"`)) || bytes.Contains(output, []byte(rn)) {
		t.Fatal("secret revealed")
	}
}
func outputFrames(t *testing.T, b []byte) []Frame {
	t.Helper()
	r := bytes.NewReader(b)
	var out []Frame
	for r.Len() > 0 {
		f, err := ReadFrame(r)
		if err != nil {
			t.Fatalf("output frame: %v", err)
		}
		out = append(out, f)
	}
	return out
}

func TestResponderRejects(t *testing.T) {
	for _, tc := range []struct {
		name   string
		input  func(*testing.T, ResponderInput, InitiatorInput) []byte
		want   error
		reason string
	}{
		{"ceremony", func(t *testing.T, n ResponderInput, m InitiatorInput) []byte {
			return wire(t, Frame{T: "hello", V: 1, Ceremony: "other"})
		}, ErrWrongCeremony, "busy"},
		{"version", func(t *testing.T, n ResponderInput, m InitiatorInput) []byte {
			var b bytes.Buffer
			raw(&b, []byte(`{"t":"hello","v":2,"ceremony":"CER1"}`))
			return b.Bytes()
		}, ErrVersion, "version"},
		{"short nonce", func(t *testing.T, n ResponderInput, m InitiatorInput) []byte {
			var b bytes.Buffer
			b.Write(wire(t, frames(n, m)[0]))
			p, _ := EncodeFrame(frames(n, m)[2])
			raw(&b, []byte(strings.Replace(string(p), m.NonceM, core.EncodeBase64(make([]byte, 15)), 1)))
			return b.Bytes()
		}, errFrame, "mismatch"},
		{"uppercase vault", func(t *testing.T, n ResponderInput, m InitiatorInput) []byte {
			m.Vault = strings.Repeat("A", 64)
			var b bytes.Buffer
			b.Write(wire(t, frames(n, m)[0]))
			p := `{"t":"nonce","nonce_m":"` + m.NonceM + `","vault":"` + m.Vault + `","verifier":"` + m.Verifier + `","verifier_sign_pub":"` + m.VerifierSignPub + `"}`
			raw(&b, []byte(p))
			return b.Bytes()
		}, errFrame, "mismatch"},
		{"wrong type", func(t *testing.T, n ResponderInput, m InitiatorInput) []byte {
			return append(wire(t, frames(n, m)[0]), wire(t, frames(n, m)[3])...)
		}, ErrMismatch, "mismatch"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			n, m := fixture(t)
			c := &memoryConn{input: bytes.NewReader(tc.input(t, n, m))}
			_, err := Respond(context.Background(), c, n)
			if !errors.Is(err, tc.want) {
				t.Fatalf("error = %v, want %v", err, tc.want)
			}
			checkNoReveal(t, c.output.Bytes(), n.RN)
			out := outputFrames(t, c.output.Bytes())
			if len(out) == 0 || out[len(out)-1].T != "abort" || out[len(out)-1].Reason != tc.reason {
				t.Fatalf("output = %#v", out)
			}
		})
	}
}

func TestGateSingleReveal(t *testing.T) {
	for _, stage := range []string{"before hello", "after commit", "after success"} {
		t.Run(stage, func(t *testing.T) {
			n, m := fixture(t)
			if stage == "after success" {
				c := &memoryConn{input: bytes.NewReader(append(wire(t, frames(n, m)[0]), wire(t, frames(n, m)[2])...))}
				if _, err := Respond(context.Background(), c, n); err != nil {
					t.Fatal(err)
				}
			}
			if stage == "before hello" && !n.Gate.Claim(core.TransportRelay) {
				t.Fatal("claim failed")
			}
			a, b := net.Pipe()
			defer a.Close()
			defer b.Close()
			rec := &recordingConn{Conn: a}
			done := make(chan error, 1)
			go func() { _, err := Respond(context.Background(), rec, n); done <- err }()
			if err := WriteFrame(b, frames(n, m)[0]); err != nil {
				t.Fatal(err)
			}
			if stage == "after commit" {
				f, err := ReadFrame(b)
				if err != nil || f.T != "commit" {
					t.Fatalf("commit: %#v %v", f, err)
				}
				if !n.Gate.Claim(core.TransportRelay) {
					t.Fatal("claim failed")
				}
				if err := WriteFrame(b, frames(n, m)[2]); err != nil {
					t.Fatal(err)
				}
			}
			f, err := ReadFrame(b)
			if err != nil || f.T != "abort" || f.Reason != "busy" {
				t.Fatalf("abort: %#v %v", f, err)
			}
			if err := <-done; !errors.Is(err, ErrGateClaimed) {
				t.Fatalf("error = %v", err)
			}
			checkNoReveal(t, rec.written.Bytes(), n.RN)
		})
	}
}

func TestTimeouts(t *testing.T) {
	oldRead, oldTotal, oldNow := readTimeout, totalTimeout, now
	t.Cleanup(func() { readTimeout, totalTimeout, now = oldRead, oldTotal, oldNow })
	for _, tc := range []struct {
		name                string
		read, total         time.Duration
		hello, past, cancel bool
	}{
		{"read", 100 * time.Millisecond, 2 * time.Second, false, false, false}, {"total", 2 * time.Second, 150 * time.Millisecond, true, false, false},
		{"clock", 2 * time.Second, 2 * time.Second, false, true, false}, {"cancel", 2 * time.Second, 2 * time.Second, false, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			readTimeout, totalTimeout = tc.read, tc.total
			now = time.Now
			if tc.past {
				now = func() time.Time { return time.Now().Add(-10 * time.Minute) }
			}
			n, m := fixture(t)
			a, b := net.Pipe()
			defer a.Close()
			defer b.Close()
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			done := make(chan error, 1)
			start := time.Now()
			go func() { _, err := Respond(ctx, a, n); done <- err }()
			if tc.hello {
				if err := WriteFrame(b, frames(n, m)[0]); err != nil {
					t.Fatal(err)
				}
				if _, err := ReadFrame(b); err != nil {
					t.Fatal(err)
				}
			}
			if tc.cancel {
				cancel()
			} else {
				b.SetReadDeadline(time.Now().Add(time.Second))
				f, err := ReadFrame(b)
				if tc.past { // An expired overall write deadline can prevent the abort.
					if err == nil && (f.T != "abort" || f.Reason != "timeout") {
						t.Fatalf("abort = %#v", f)
					}
				} else if err != nil || f.T != "abort" || f.Reason != "timeout" {
					t.Fatalf("abort = %#v, %v", f, err)
				}
			}
			want := ErrTimeout
			if tc.cancel {
				want = context.Canceled
			}
			if err := <-done; !errors.Is(err, want) {
				t.Fatalf("error = %v, want %v", err, want)
			}
			if tc.name == "total" && time.Since(start) > totalTimeout+abortWriteTimeout+500*time.Millisecond {
				t.Fatal("total timeout exceeded abort write window")
			}
			if time.Since(start) >= 2*time.Second {
				t.Fatal("timeout or cancellation was not prompt")
			}
		})
	}
}

func FuzzResponder(f *testing.F) {
	n, m := fixture(f)
	valid := append(wire(f, frames(n, m)[0]), wire(f, frames(n, m)[2])...)
	f.Add(valid)
	f.Add([]byte{})
	f.Add(valid[:4])
	f.Add(wire(f, frames(n, m)[0]))
	f.Fuzz(func(t *testing.T, b []byte) {
		in := n
		in.Gate = &RevealGate{}
		c := &memoryConn{input: bytes.NewReader(b)}
		r := bytes.NewReader(b)
		hello, e1 := ReadFrame(r)
		nonce, e2 := ReadFrame(r)
		want := e1 == nil && hello.T == "hello" && hello.V == 1 && hello.Ceremony == "CER1" && e2 == nil && nonce.T == "nonce"
		_, _ = Respond(context.Background(), c, in)
		found := false
		for _, frame := range outputFrames(t, c.output.Bytes()) {
			if frame.T == "reveal" {
				found = true
				if frame.RN != in.RN {
					t.Fatal("wrong reveal")
				}
			}
		}
		if found != want {
			t.Fatalf("reveal = %v, want %v", found, want)
		}
	})
}

func TestServe(t *testing.T) {
	for _, mode := range []string{"success after bad", "five bad", "disallowed", "relay while accepting"} {
		t.Run(mode, func(t *testing.T) {
			n, m := fixture(t)
			listener, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { listener.Close() })
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			type result struct {
				value ResponderResult
				err   error
			}
			done := make(chan result, 1)
			allow := func(netip.Addr) bool { return mode != "disallowed" }
			go func() { v, err := Serve(ctx, listener, n, allow); done <- result{v, err} }()
			if mode == "relay while accepting" {
				if !n.Gate.Claim(core.TransportRelay) {
					t.Fatal("claim failed")
				}
				select {
				case r := <-done:
					if !errors.Is(r.err, ErrGateClaimed) {
						t.Fatalf("error = %v", r.err)
					}
				case <-time.After(time.Second):
					t.Fatal("Serve did not stop")
				}
				return
			}
			count := 1
			if mode == "five bad" || mode == "disallowed" {
				count = MaxBadConns
			}
			for i := 0; i < count; i++ {
				c, err := net.Dial("tcp", listener.Addr().String())
				if err != nil {
					t.Fatal(err)
				}
				c.SetDeadline(time.Now().Add(time.Second))
				if mode == "disallowed" {
					b, err := io.ReadAll(c)
					if err != nil || len(b) != 0 {
						t.Fatalf("disallowed output = %q, %v", b, err)
					}
				} else {
					if err := WriteFrame(c, Frame{T: "hello", V: 1, Ceremony: "wrong"}); err != nil {
						t.Fatal(err)
					}
					f, err := ReadFrame(c)
					if err != nil || f.T != "abort" || f.Reason != "busy" {
						t.Fatalf("bad client = %#v, %v", f, err)
					}
				}
				c.Close()
			}
			if mode == "success after bad" {
				c, err := net.Dial("tcp", listener.Addr().String())
				if err != nil {
					t.Fatal(err)
				}
				defer c.Close()
				rn, err := Initiate(ctx, c, m)
				if err != nil || rn != n.RN {
					t.Fatalf("Initiate returned the wrong value or error: %v", err)
				}
			}
			select {
			case r := <-done:
				if mode == "success after bad" {
					if r.err != nil || r.value != (ResponderResult{m.NonceM, m.Vault, m.Verifier, m.VerifierSignPub}) {
						t.Fatalf("result = %#v, %v", r.value, r.err)
					}
				} else if !errors.Is(r.err, ErrTooManyBad) {
					t.Fatalf("error = %v", r.err)
				}
			case <-time.After(2 * time.Second):
				t.Fatal("Serve did not finish")
			}
		})
	}
}
