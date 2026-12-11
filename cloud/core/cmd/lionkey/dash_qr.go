package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"lionkey.com.tw/core/internal/qr"
)

const dashApprovalTTL = 15 * time.Minute

// dashApproval is one approval link the agent created.
type dashApproval struct {
	URL     string
	Expires time.Time
}

// dashApprovalStore remembers approval links the agent created, by random id.
type dashApprovalStore struct {
	mu  sync.Mutex
	now func() time.Time
	m   map[string]dashApproval
}

// newDashApprovalStore returns an empty store using now as its clock.
func newDashApprovalStore(now func() time.Time) *dashApprovalStore {
	return &dashApprovalStore{now: now, m: make(map[string]dashApproval)}
}

// dashValidApprovalURL accepts https links without spaces or control characters, at most 2048 bytes.
func dashValidApprovalURL(u string) bool {
	if !strings.HasPrefix(u, "https://") || len(u) > 2048 {
		return false
	}
	for i := 0; i < len(u); i++ {
		if u[i] <= 0x20 || u[i] == 0x7f {
			return false
		}
	}
	return true
}

// Put stores url and returns a new 16-byte random hex id; expired entries are dropped.
func (s *dashApprovalStore) Put(url string) (string, error) {
	if !dashValidApprovalURL(url) {
		return "", &dashError{Status: http.StatusBadRequest, Code: "invalid"}
	}
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	id := hex.EncodeToString(b)
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	for k, v := range s.m {
		if now.After(v.Expires) {
			delete(s.m, k)
		}
	}
	s.m[id] = dashApproval{URL: url, Expires: now.Add(dashApprovalTTL)}
	return id, nil
}

// Get returns a live entry's url.
func (s *dashApprovalStore) Get(id string) (string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	a, ok := s.m[id]
	if !ok || s.now().After(a.Expires) {
		return "", false
	}
	return a.URL, true
}

// qrSVG renders text as a QR code SVG with a 4-module quiet zone.
func qrSVG(text string) ([]byte, error) {
	c, err := qr.Encode([]byte(text))
	if err != nil {
		return nil, err
	}
	n := c.Size() + 8
	var b strings.Builder
	fmt.Fprintf(&b, "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 %d %d\" shape-rendering=\"crispEdges\">", n, n)
	fmt.Fprintf(&b, "<rect width=\"%d\" height=\"%d\" fill=\"#fff\"/>", n, n)
	b.WriteString("<path fill=\"#000\" d=\"")
	for y := 0; y < c.Size(); y++ {
		for x := 0; x < c.Size(); x++ {
			if c.Module(x, y) {
				fmt.Fprintf(&b, "M%d %dh1v1h-1z", x+4, y+4)
			}
		}
	}
	b.WriteString("\"/></svg>")
	return []byte(b.String()), nil
}

// dashQRIDChars is the id alphabet [A-Za-z0-9_-].
var dashQRIDChars = func() [128]bool {
	var a [128]bool
	for c := byte('a'); c <= 'z'; c++ {
		a[c] = true
	}
	for c := byte('0'); c <= '9'; c++ {
		a[c] = true
	}
	a['-'], a['_'] = true, true
	for c := byte('A'); c <= 'Z'; c++ {
		a[c] = true
	}
	return a
}()

// dashValidQRID reports whether id is 1..128 characters of the id alphabet.
func dashValidQRID(id string) bool {
	if len(id) < 1 || len(id) > 128 {
		return false
	}
	for i := 0; i < len(id); i++ {
		if id[i] >= 128 || !dashQRIDChars[id[i]] {
			return false
		}
	}
	return true
}

// registerDashQR adds GET /api/qr.svg and GET /api/approvals/{id}.
func registerDashQR(s *dashServer, approvals *dashApprovalStore, pairURL func(ctx context.Context, id string) (string, error)) {
	h := func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if len(q) != 2 || len(q["for"]) != 1 || len(q["id"]) != 1 || !dashValidQRID(q.Get("id")) {
			dashAPIErr(w, http.StatusBadRequest, "invalid")
			return
		}
		var u string
		switch q.Get("for") {
		case "approval":
			v, ok := approvals.Get(q.Get("id"))
			if !ok {
				dashAPIErr(w, http.StatusNotFound, "not_found")
				return
			}
			u = v
		case "pair":
			v, err := pairURL(r.Context(), q.Get("id"))
			if err != nil || !strings.HasPrefix(v, "https://") {
				dashAPIErr(w, http.StatusNotFound, "not_found")
				return
			}
			u = v
		default:
			dashAPIErr(w, http.StatusBadRequest, "invalid")
			return
		}
		svg, err := qrSVG(u)
		if err != nil {
			dashAPIErr(w, http.StatusInternalServerError, "qr_failed")
			return
		}
		w.Header().Set("Content-Type", "image/svg+xml")
		w.Write(svg)
	}
	s.mux.Handle("GET /api/qr.svg", http.HandlerFunc(h))
	s.addNoMethod("/api/qr.svg")
	s.Handle("GET", "/api/approvals/{id}", nil, func(ctx context.Context, c dashCall) (any, error) {
		u, ok := approvals.Get(c.Req.PathValue("id"))
		if !ok {
			return nil, &dashError{Status: http.StatusNotFound, Code: "not_found"}
		}
		return map[string]string{"url": u}, nil
	})
}
