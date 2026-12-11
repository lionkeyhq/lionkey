package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"time"
)

// ipcHandler answers one IPC operation; body is the raw JSON of the request's "body" (may be null or absent → nil).
type ipcHandler func(ctx context.Context, op string, body json.RawMessage) (any, error)

// ipcError is an error whose Code is sent to the client as {"ok":false,"error":Code}; any other error is sent as "internal".
type ipcError struct{ Code string }

// Error returns the IPC error code.
func (e *ipcError) Error() string { return e.Code }

const (
	ipcSocketName = "agent.sock"
	ipcMaxLine    = 64 * 1024        // request and reply line limit in bytes (excluding the newline)
	ipcTimeout    = 30 * time.Second // per-connection deadline
)

// ipcOpRe is the set of operation names accepted on the socket.
var ipcOpRe = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)

// ipcPeerUID returns the uid of the process on the other end of c; tests replace it.
var ipcPeerUID = func(c net.Conn) (int, error) {
	uc, ok := c.(*net.UnixConn)
	if !ok {
		return 0, errors.New("peer credentials are not supported on this connection type")
	}
	return socketPeerUID(uc)
}

// errNoAgent is returned (wrapped) by askAgent when the socket does not exist or refuses the connection.
var errNoAgent = errors.New("the lionkey agent is not running")

// uidListener skips connections whose peer uid is not l.uid.
type uidListener struct {
	net.Listener
	uid int
}

// Accept returns the next connection from the same uid, closing and skipping all others.
func (l *uidListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		uid, err := ipcPeerUID(c)
		if err != nil || uid != l.uid {
			c.Close()
			continue
		}
		return c, nil
	}
}

// listenAgentSocket creates and returns the agent's Unix socket listener, restricted to the given uid.
func listenAgentSocket(dir string, uid int) (net.Listener, error) {
	if _, err := os.Lstat(dir); err != nil {
		if !os.IsNotExist(err) {
			return nil, err
		}
		if err := os.Mkdir(dir, 0o700); err != nil {
			return nil, err
		}
	}
	fi, err := os.Lstat(dir)
	if err != nil {
		return nil, err
	}
	if !fi.IsDir() {
		return nil, fmt.Errorf("%s is not a directory", dir)
	}
	if owner, ok := fileOwner(fi); ok && owner != uid {
		return nil, fmt.Errorf("%s is not owned by uid %d", dir, uid)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return nil, err
	}
	path := filepath.Join(dir, ipcSocketName)
	if fi, err := os.Lstat(path); err == nil {
		if fi.Mode()&os.ModeSocket == 0 {
			return nil, fmt.Errorf("%s exists and is not a socket", path)
		}
		if err := os.Remove(path); err != nil {
			return nil, err
		}
	}
	l, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(path, 0o600); err != nil {
		l.Close()
		return nil, err
	}
	return &uidListener{Listener: l, uid: uid}, nil
}

// serveIPC accepts connections until ctx is done or the listener fails, answering each request with h.
func serveIPC(ctx context.Context, l net.Listener, h ipcHandler) {
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go serveIPCConn(ctx, c, h)
		}
	}()
	select {
	case <-ctx.Done():
	case <-done:
	}
	l.Close()
}

// serveIPCConn handles one connection: one JSON request line in, one JSON reply line out.
func serveIPCConn(ctx context.Context, c net.Conn, h ipcHandler) {
	defer c.Close()
	c.SetDeadline(time.Now().Add(ipcTimeout))
	br := bufio.NewReaderSize(c, ipcMaxLine+1)
	line, rerr := br.ReadSlice('\n')
	if rerr == bufio.ErrBufferFull {
		writeIPCReply(c, []byte(`{"ok":false,"error":"too_large"}`))
		return
	}
	if rerr != nil && rerr != io.EOF {
		return
	}
	trimmed := line
	if len(trimmed) > 0 && trimmed[len(trimmed)-1] == '\n' {
		trimmed = trimmed[:len(trimmed)-1]
	}
	if len(trimmed) > ipcMaxLine {
		writeIPCReply(c, []byte(`{"ok":false,"error":"too_large"}`))
		return
	}
	var req struct {
		Op   string          `json:"op"`
		Body json.RawMessage `json:"body"`
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.DisallowUnknownFields()
	if dec.Decode(&req) != nil || dec.More() || req.Op == "" || !ipcOpRe.MatchString(req.Op) {
		writeIPCReply(c, []byte(`{"ok":false,"error":"bad_request"}`))
		return
	}
	result, herr := h(ctx, req.Op, req.Body)
	if herr != nil {
		var ie *ipcError
		code := "internal"
		if errors.As(herr, &ie) {
			code = ie.Code
		}
		reply, _ := json.Marshal(struct {
			OK    bool   `json:"ok"`
			Error string `json:"error"`
		}{false, code})
		writeIPCReply(c, reply)
		return
	}
	encoded, merr := json.Marshal(result)
	if merr != nil {
		writeIPCReply(c, []byte(`{"ok":false,"error":"internal"}`))
		return
	}
	reply := []byte(`{"ok":true,"result":`)
	reply = append(append(reply, encoded...), '}')
	if len(reply) > ipcMaxLine {
		writeIPCReply(c, []byte(`{"ok":false,"error":"internal"}`))
		return
	}
	writeIPCReply(c, reply)
}

// writeIPCReply writes one reply line and terminates it with a newline.
func writeIPCReply(c net.Conn, reply []byte) {
	c.Write(append(append([]byte{}, reply...), '\n'))
}

// askAgent sends one request to the agent and returns the decoded result object.
func askAgent(ctx context.Context, dir, op string, body any) (map[string]any, error) {
	path := filepath.Join(dir, ipcSocketName)
	d := net.Dialer{Timeout: ipcTimeout}
	conn, err := d.DialContext(ctx, "unix", path)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errNoAgent, err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(ipcTimeout))
	req := struct {
		Op   string `json:"op"`
		Body any    `json:"body,omitempty"`
	}{Op: op, Body: body}
	b, err := json.Marshal(req)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errNoAgent, err)
	}
	if _, err := conn.Write(append(b, '\n')); err != nil {
		return nil, fmt.Errorf("%w: %w", errNoAgent, err)
	}
	br := bufio.NewReaderSize(conn, ipcMaxLine+1)
	line, rerr := br.ReadSlice('\n')
	if rerr == bufio.ErrBufferFull {
		return nil, fmt.Errorf("%w: the agent reply is too large", errNoAgent)
	}
	if rerr != nil && rerr != io.EOF {
		return nil, fmt.Errorf("%w: %w", errNoAgent, rerr)
	}
	if rerr == io.EOF && len(line) == 0 {
		return nil, fmt.Errorf("%w", errNoAgent)
	}
	var rep struct {
		OK     bool            `json:"ok"`
		Error  string          `json:"error"`
		Result json.RawMessage `json:"result"`
	}
	if err := json.Unmarshal(line, &rep); err != nil {
		return nil, errors.New("the agent sent an invalid reply")
	}
	if !rep.OK {
		return nil, &ipcError{Code: rep.Error}
	}
	var m map[string]any
	if err := json.Unmarshal(rep.Result, &m); err != nil {
		return nil, errors.New("the agent reply is not a JSON object")
	}
	return m, nil
}
