package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// mkIPCDir creates a short-lived temp directory suitable for Unix socket paths.
func mkIPCDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "lk")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	return dir
}

// startIPC starts a server on dir and returns the context's cancel function.
func startIPC(t *testing.T, dir string, h ipcHandler) context.CancelFunc {
	t.Helper()
	l, err := listenAgentSocket(dir, os.Getuid())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go serveIPC(ctx, l, h)
	return cancel
}

// TestIPCRoundTrip checks a full request/reply, the socket and directory modes, and the result shape.
func TestIPCRoundTrip(t *testing.T) {
	dir := mkIPCDir(t)
	startIPC(t, dir, func(ctx context.Context, op string, body json.RawMessage) (any, error) {
		return map[string]any{"op": op, "n": float64(len(body))}, nil
	})
	res, err := askAgent(context.Background(), dir, "ping", map[string]any{"a": 1})
	if err != nil {
		t.Fatal(err)
	}
	if res["op"] != "ping" {
		t.Fatalf("op = %v, want ping", res["op"])
	}
	if res["n"] != float64(7) {
		t.Fatalf("n = %v, want 7", res["n"])
	}
	fi, err := os.Lstat(filepath.Join(dir, ipcSocketName))
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("socket mode = %o, want 600", fi.Mode().Perm())
	}
	if fi.Mode()&os.ModeSocket == 0 {
		t.Fatal("the socket file is not a socket")
	}
	dfi, err := os.Lstat(dir)
	if err != nil {
		t.Fatal(err)
	}
	if dfi.Mode().Perm() != 0o700 {
		t.Fatalf("dir mode = %o, want 700", dfi.Mode().Perm())
	}
}

// TestIPCPeerUIDRefused checks that connections from a different uid (or without credentials) never reach the handler.
func TestIPCPeerUIDRefused(t *testing.T) {
	for name, fake := range map[string]func(net.Conn) (int, error){
		"wrong-uid":  func(net.Conn) (int, error) { return os.Getuid() + 1, nil },
		"cred-error": func(net.Conn) (int, error) { return 0, errors.New("no credentials") },
	} {
		t.Run(name, func(t *testing.T) {
			orig := ipcPeerUID
			t.Cleanup(func() { ipcPeerUID = orig })
			ipcPeerUID = fake
			dir := mkIPCDir(t)
			var calls atomic.Int32
			startIPC(t, dir, func(context.Context, string, json.RawMessage) (any, error) {
				calls.Add(1)
				return nil, nil
			})
			if _, err := askAgent(context.Background(), dir, "ping", nil); err == nil {
				t.Fatal("askAgent unexpectedly succeeded")
			}
			if got := calls.Load(); got != 0 {
				t.Fatalf("handler called %d times, want 0", got)
			}
		})
	}
}

// TestIPCErrors checks that handler errors map to the right client-visible codes and leak nothing.
func TestIPCErrors(t *testing.T) {
	t.Run("ipc-error-code", func(t *testing.T) {
		dir := mkIPCDir(t)
		startIPC(t, dir, func(context.Context, string, json.RawMessage) (any, error) {
			return nil, &ipcError{Code: "busy"}
		})
		_, err := askAgent(context.Background(), dir, "ping", nil)
		if err == nil {
			t.Fatal("expected an error")
		}
		var ie *ipcError
		if !errors.As(err, &ie) {
			t.Fatalf("error %v is not *ipcError", err)
		}
		if ie.Code != "busy" {
			t.Fatalf("code = %q, want busy", ie.Code)
		}
	})
	t.Run("internal-hides-message", func(t *testing.T) {
		dir := mkIPCDir(t)
		startIPC(t, dir, func(context.Context, string, json.RawMessage) (any, error) {
			return nil, errors.New("secret-123")
		})
		_, err := askAgent(context.Background(), dir, "ping", nil)
		if err == nil {
			t.Fatal("expected an error")
		}
		var ie *ipcError
		if !errors.As(err, &ie) || ie.Code != "internal" {
			t.Fatalf("error %v: want *ipcError with code internal", err)
		}
		if strings.Contains(err.Error(), "secret-123") {
			t.Fatal("error message leaks the handler's error text")
		}
	})
}

// rawAsk dials the socket directly, sends line, and returns the decoded reply.
func rawAsk(t *testing.T, path, line string) map[string]any {
	t.Helper()
	c, err := net.Dial("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := c.Write([]byte(line + "\n")); err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReaderSize(c, ipcMaxLine+2)
	reply, err := br.ReadBytes('\n')
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(reply, &m); err != nil {
		t.Fatalf("reply is not JSON: %v", err)
	}
	return m
}

// TestIPCBadRequests checks that malformed requests get the right error code and never reach the handler.
func TestIPCBadRequests(t *testing.T) {
	dir := mkIPCDir(t)
	var calls atomic.Int32
	startIPC(t, dir, func(context.Context, string, json.RawMessage) (any, error) {
		calls.Add(1)
		return nil, nil
	})
	path := filepath.Join(dir, ipcSocketName)
	cases := []struct {
		line string
		code string
	}{
		{`{"op":"ping","x":1}`, "bad_request"},
		{`{"op":""}`, "bad_request"},
		{`{"op":"Bad"}`, "bad_request"},
		{`not json`, "bad_request"},
		{strings.Repeat("a", ipcMaxLine+1), "too_large"},
	}
	for _, tc := range cases {
		m := rawAsk(t, path, tc.line)
		if m["ok"] != false {
			t.Fatalf("line %.20q: ok = %v, want false", tc.line, m["ok"])
		}
		if m["error"] != tc.code {
			t.Fatalf("line %.20q: error = %v, want %q", tc.line, m["error"], tc.code)
		}
	}
	if got := calls.Load(); got != 0 {
		t.Fatalf("handler called %d times, want 0", got)
	}
}

// TestIPCStaleSocketReplaced checks that a leftover socket file is replaced by a fresh listener.
func TestIPCStaleSocketReplaced(t *testing.T) {
	dir := mkIPCDir(t)
	path := filepath.Join(dir, ipcSocketName)
	l, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	l.Close()
	startIPC(t, dir, func(context.Context, string, json.RawMessage) (any, error) {
		return map[string]any{"ok2": true}, nil
	})
	res, err := askAgent(context.Background(), dir, "ping", nil)
	if err != nil {
		t.Fatal(err)
	}
	if res["ok2"] != true {
		t.Fatalf("result = %v, want {ok2:true}", res)
	}
}

// TestIPCRefusesNonSocket checks that a regular file at the socket path is an error and is left untouched.
func TestIPCRefusesNonSocket(t *testing.T) {
	dir := mkIPCDir(t)
	path := filepath.Join(dir, ipcSocketName)
	if err := os.WriteFile(path, []byte("junk"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := listenAgentSocket(dir, os.Getuid()); err == nil {
		t.Fatal("listenAgentSocket unexpectedly succeeded with a regular file at the socket path")
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(b) != "junk" {
		t.Fatalf("file content = %q, want %q", b, "junk")
	}
}

// TestIPCNoAgent checks that askAgent reports errNoAgent when no socket exists.
func TestIPCNoAgent(t *testing.T) {
	_, err := askAgent(context.Background(), t.TempDir(), "ping", nil)
	if !errors.Is(err, errNoAgent) {
		t.Fatalf("err = %v, want errNoAgent", err)
	}
}

// TestIPCServeStopsOnCancel checks that serveIPC returns after ctx cancellation and stops serving.
func TestIPCServeStopsOnCancel(t *testing.T) {
	dir := mkIPCDir(t)
	cancel := startIPC(t, dir, func(context.Context, string, json.RawMessage) (any, error) {
		return map[string]any{"pong": true}, nil
	})
	if _, err := askAgent(context.Background(), dir, "ping", nil); err != nil {
		t.Fatal(err)
	}
	cancel()
	// serveIPC was started by startIPC; give it a moment to return after the cancel above.
	deadline := time.Now().Add(2 * time.Second)
	for {
		if _, err := askAgent(context.Background(), dir, "ping", nil); err != nil {
			if !errors.Is(err, errNoAgent) {
				t.Fatalf("err = %v, want errNoAgent", err)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the agent socket still answers after cancellation")
		}
		time.Sleep(20 * time.Millisecond)
	}
	_ = fmt.Sprint()
}
