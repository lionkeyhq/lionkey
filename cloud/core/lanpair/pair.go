package lanpair

import (
	"context"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"net"
	"net/netip"
	"sync"
	"time"

	"lionkey.com.tw/core"
)

var (
	// ErrWrongCeremony indicates that a peer requested a different ceremony.
	ErrWrongCeremony = errors.New("lanpair: wrong ceremony")
	// ErrGateClaimed indicates that a transport already claimed the reveal.
	ErrGateClaimed = errors.New("lanpair: reveal gate claimed")
	// ErrMismatch indicates that a peer's commitment or fields do not match.
	ErrMismatch = errors.New("lanpair: mismatch")
	// ErrTooManyBad indicates that too many connections failed.
	ErrTooManyBad = errors.New("lanpair: too many bad connections")
	// ErrTimeout indicates that a read timed out.
	ErrTimeout = errors.New("lanpair: read timeout")
)

// MaxBadConns limits unsuccessful connections per listener.
const MaxBadConns = 5

var readTimeout = 5 * time.Second
var totalTimeout = 15 * time.Second
var abortWriteTimeout = time.Second
var now = time.Now

// AbortError reports an abort reason sent by the peer.
type AbortError struct{ Reason string }

// Error returns the peer's validated abort reason.
func (e *AbortError) Error() string {
	switch e.Reason {
	case "busy", "version", "mismatch", "timeout":
		return "lanpair: peer aborted: " + e.Reason
	default:
		return "lanpair: peer aborted"
	}
}

// RevealGate ensures that at most one transport reveals the secret.
type RevealGate struct {
	mu        sync.Mutex
	transport byte
}

// Claim claims the gate once for a valid transport.
func (g *RevealGate) Claim(t byte) bool {
	if t != core.TransportLAN && t != core.TransportRelay {
		return false
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.transport != 0 {
		return false
	}
	g.transport = t
	return true
}

// Claimed returns the winning transport, if any.
func (g *RevealGate) Claimed() (byte, bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.transport, g.transport != 0
}

// ResponderInput contains the new device's committed enrollment data.
type ResponderInput struct {
	Ceremony, Device, Name, EncPub, SignPub, Commit, RN string
	Gate                                                *RevealGate
}

// ResponderResult contains the existing member's nonce and identity.
type ResponderResult struct{ NonceM, Vault, Verifier, VerifierSignPub string }

// InitiatorInput contains the expected commitment and existing member's data.
type InitiatorInput struct{ Ceremony, Device, Name, EncPub, SignPub, Commit, NonceM, Vault, Verifier, VerifierSignPub string }

func commitFrame(device, name, enc, sign, commit string) Frame {
	return Frame{T: "commit", Device: device, Name: name, EncPub: enc, SignPub: sign, Commit: commit}
}

func opens(enc, sign, rn, commit string) bool {
	e, e1 := core.DecodeBase64(enc)
	s, e2 := core.DecodeBase64(sign)
	r, e3 := core.DecodeBase64(rn)
	want, e4 := hex.DecodeString(commit)
	if e1 != nil || e2 != nil || e3 != nil || e4 != nil {
		return false
	}
	bundle, err := core.PKBundle(e, s)
	if err != nil {
		return false
	}
	got, err := core.EnrollCommit(bundle, r)
	return err == nil && subtle.ConstantTimeCompare(got, want) == 1
}

func validateResponder(in ResponderInput) error {
	if in.Gate == nil {
		return errFrame
	}
	for _, f := range []Frame{{T: "hello", V: 1, Ceremony: in.Ceremony}, commitFrame(in.Device, in.Name, in.EncPub, in.SignPub, in.Commit), {T: "reveal", RN: in.RN}} {
		if _, err := EncodeFrame(f); err != nil {
			return err
		}
	}
	if !opens(in.EncPub, in.SignPub, in.RN, in.Commit) {
		return ErrMismatch
	}
	return nil
}

func validateInitiator(in InitiatorInput) error {
	for _, f := range []Frame{{T: "hello", V: 1, Ceremony: in.Ceremony}, commitFrame(in.Device, in.Name, in.EncPub, in.SignPub, in.Commit), {T: "nonce", NonceM: in.NonceM, Vault: in.Vault, Verifier: in.Verifier, VerifierSignPub: in.VerifierSignPub}} {
		if _, err := EncodeFrame(f); err != nil {
			return err
		}
	}
	return nil
}

func startExchange(ctx context.Context, conn net.Conn) (time.Time, func(), error) {
	if err := ctx.Err(); err != nil {
		return time.Time{}, nil, err
	}
	end := now().Add(totalTimeout)
	if d, ok := ctx.Deadline(); ok && d.Before(end) {
		end = d
	}
	if err := conn.SetDeadline(end); err != nil {
		return time.Time{}, nil, err
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Unix(1, 0)) })
	return end, func() { stop() }, nil
}

func readExchange(ctx context.Context, conn net.Conn, end time.Time) (Frame, error) {
	deadline := now().Add(readTimeout)
	if end.Before(deadline) {
		deadline = end
	}
	if err := conn.SetReadDeadline(deadline); err != nil {
		return Frame{}, err
	}
	f, err := ReadFrame(conn)
	if err != nil {
		if ctx.Err() != nil {
			return Frame{}, ctx.Err()
		}
		var ne net.Error
		if errors.Is(err, context.DeadlineExceeded) || errors.As(err, &ne) && ne.Timeout() {
			return Frame{}, ErrTimeout
		}
	}
	return f, err
}

func abort(ctx context.Context, conn net.Conn, reason string) {
	if ctx.Err() != nil {
		return
	}
	_ = conn.SetWriteDeadline(now().Add(abortWriteTimeout))
	if ctx.Err() != nil {
		return
	}
	_ = WriteFrame(conn, Frame{T: "abort", Reason: reason})
}

func readExpected(ctx context.Context, conn net.Conn, end time.Time, kind string) (Frame, error) {
	f, err := readExchange(ctx, conn, end)
	if err != nil {
		if errors.Is(err, ErrTimeout) {
			abort(ctx, conn, "timeout")
		} else if !errors.Is(err, context.Canceled) && !errors.Is(err, context.DeadlineExceeded) {
			abort(ctx, conn, "mismatch")
		}
		return Frame{}, err
	}
	if f.T == "abort" {
		return Frame{}, &AbortError{Reason: f.Reason}
	}
	if f.T != kind {
		abort(ctx, conn, "mismatch")
		return Frame{}, ErrMismatch
	}
	return f, nil
}

// Respond performs the new device's side of the LAN exchange.
func Respond(ctx context.Context, conn net.Conn, in ResponderInput) (ResponderResult, error) {
	if err := validateResponder(in); err != nil {
		return ResponderResult{}, err
	}
	end, stop, err := startExchange(ctx, conn)
	if err != nil {
		return ResponderResult{}, err
	}
	defer stop()
	f, err := readExchange(ctx, conn, end)
	if err != nil {
		switch {
		case errors.Is(err, ErrVersion):
			abort(ctx, conn, "version")
		case errors.Is(err, ErrTimeout):
			abort(ctx, conn, "timeout")
		case ctx.Err() == nil:
			abort(ctx, conn, "mismatch")
		}
		return ResponderResult{}, err
	}
	if f.T != "hello" {
		abort(ctx, conn, "mismatch")
		return ResponderResult{}, ErrMismatch
	}
	if f.Ceremony != in.Ceremony {
		abort(ctx, conn, "busy")
		return ResponderResult{}, ErrWrongCeremony
	}
	if _, claimed := in.Gate.Claimed(); claimed {
		abort(ctx, conn, "busy")
		return ResponderResult{}, ErrGateClaimed
	}
	if err := WriteFrame(conn, commitFrame(in.Device, in.Name, in.EncPub, in.SignPub, in.Commit)); err != nil {
		return ResponderResult{}, err
	}
	f, err = readExpected(ctx, conn, end, "nonce")
	if err != nil {
		return ResponderResult{}, err
	}
	if !in.Gate.Claim(core.TransportLAN) {
		abort(ctx, conn, "busy")
		return ResponderResult{}, ErrGateClaimed
	}
	if err := WriteFrame(conn, Frame{T: "reveal", RN: in.RN}); err != nil {
		return ResponderResult{}, err
	}
	return ResponderResult{NonceM: f.NonceM, Vault: f.Vault, Verifier: f.Verifier, VerifierSignPub: f.VerifierSignPub}, nil
}

// Initiate performs the existing member's side of the LAN exchange.
func Initiate(ctx context.Context, conn net.Conn, in InitiatorInput) (string, error) {
	if err := validateInitiator(in); err != nil {
		return "", err
	}
	end, stop, err := startExchange(ctx, conn)
	if err != nil {
		return "", err
	}
	defer stop()
	if err := WriteFrame(conn, Frame{T: "hello", V: 1, Ceremony: in.Ceremony}); err != nil {
		return "", err
	}
	f, err := readExpected(ctx, conn, end, "commit")
	if err != nil {
		return "", err
	}
	if f.Device != in.Device || f.Name != in.Name || f.EncPub != in.EncPub || f.SignPub != in.SignPub || f.Commit != in.Commit {
		abort(ctx, conn, "busy")
		return "", ErrMismatch
	}
	if err := WriteFrame(conn, Frame{T: "nonce", NonceM: in.NonceM, Vault: in.Vault, Verifier: in.Verifier, VerifierSignPub: in.VerifierSignPub}); err != nil {
		return "", err
	}
	f, err = readExpected(ctx, conn, end, "reveal")
	if err != nil {
		return "", err
	}
	if !opens(in.EncPub, in.SignPub, f.RN, in.Commit) {
		abort(ctx, conn, "mismatch")
		return "", ErrMismatch
	}
	return f.RN, nil
}

// Serve handles connections sequentially until one succeeds or the listener must stop.
func Serve(ctx context.Context, l net.Listener, in ResponderInput, allow func(netip.Addr) bool) (ResponderResult, error) {
	if err := validateResponder(in); err != nil {
		return ResponderResult{}, err
	}
	for bad := 0; bad < MaxBadConns; bad++ {
		if err := ctx.Err(); err != nil {
			return ResponderResult{}, err
		}
		if _, claimed := in.Gate.Claimed(); claimed {
			return ResponderResult{}, ErrGateClaimed
		}
		type accepted struct {
			conn net.Conn
			err  error
		}
		ch := make(chan accepted)
		done := make(chan struct{})
		go func() {
			c, err := l.Accept()
			select {
			case ch <- accepted{c, err}:
			case <-done:
				if c != nil {
					_ = c.Close()
				}
			}
		}()
		ticker := time.NewTicker(25 * time.Millisecond)
		var a accepted
	wait:
		for {
			select {
			case a = <-ch:
				break wait
			case <-ctx.Done():
				close(done)
				ticker.Stop()
				return ResponderResult{}, ctx.Err()
			case <-ticker.C:
				if _, claimed := in.Gate.Claimed(); claimed {
					close(done)
					ticker.Stop()
					return ResponderResult{}, ErrGateClaimed
				}
			}
		}
		close(done)
		ticker.Stop()
		if a.err != nil {
			return ResponderResult{}, a.err
		}
		if allow != nil {
			addr, err := netip.ParseAddrPort(a.conn.RemoteAddr().String())
			if err != nil || !allow(addr.Addr().Unmap()) {
				_ = a.conn.Close()
				continue
			}
		}
		exchangeCtx, cancel := context.WithCancel(ctx)
		watchDone := make(chan struct{})
		go func() {
			t := time.NewTicker(25 * time.Millisecond)
			defer t.Stop()
			for {
				select {
				case <-watchDone:
					return
				case <-exchangeCtx.Done():
					return
				case <-t.C:
					if transport, claimed := in.Gate.Claimed(); claimed && transport != core.TransportLAN {
						cancel()
						return
					}
				}
			}
		}()
		result, err := Respond(exchangeCtx, a.conn, in)
		close(watchDone)
		cancel()
		_ = a.conn.Close()
		if err == nil {
			return result, nil
		}
		if ctx.Err() != nil {
			return ResponderResult{}, ctx.Err()
		}
		if _, claimed := in.Gate.Claimed(); claimed {
			return ResponderResult{}, ErrGateClaimed
		}
	}
	return ResponderResult{}, ErrTooManyBad
}
