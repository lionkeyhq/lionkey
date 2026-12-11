package main

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/hashicorp/mdns"
	"lionkey.com.tw/core/lanpair"
)

// useTestLANInterfaces supplies stable interface indices without touching the host.
func useTestLANInterfaces(t *testing.T) {
	t.Helper()
	old := lanInterfaceByName
	t.Cleanup(func() { lanInterfaceByName = old })
	lanInterfaceByName = func(name string) (*net.Interface, error) {
		indices := map[string]int{"eth0": 1, "en0": 2, "en1": 3, "wifi": 4, "office": 5}
		return &net.Interface{Name: name, Index: indices[name], Flags: net.FlagUp}, nil
	}
}

// fakeAdvert is a test advertisement that counts Close calls.
type fakeAdvert struct{ closes *int }

// Close records the close on the shared counter.
func (f fakeAdvert) Close() error { *f.closes++; return nil }

// recListener wraps a listener and counts Close calls.
type recListener struct {
	net.Listener
	closes *int
}

// Close records the close and closes the wrapped listener.
func (l recListener) Close() error { *l.closes++; return l.Listener.Close() }

// pipeAddr is the address reported by a pipeListener.
type pipeAddr struct{}

// Network reports the pipe pseudo-network.
func (pipeAddr) Network() string { return "pipe" }

// String reports the pipe pseudo-address.
func (pipeAddr) String() string { return "pipe" }

// pipeListener feeds pre-made connections to lanpair.Serve without touching the network.
type pipeListener struct {
	conns chan net.Conn
	done  chan struct{}
}

// newPipeListener creates a listener whose connections are pushed by the test.
func newPipeListener() *pipeListener {
	return &pipeListener{conns: make(chan net.Conn, 1), done: make(chan struct{})}
}

// Accept returns the next pushed connection or fails once the listener is closed.
func (l *pipeListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.conns:
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}

// Close stops Accept from blocking forever.
func (l *pipeListener) Close() error { close(l.done); return nil }

// Addr reports the pipe pseudo-address.
func (l *pipeListener) Addr() net.Addr { return pipeAddr{} }

// lanTestInputs builds a matching responder/initiator input pair accepted by lanpair.
func lanTestInputs(t *testing.T) (lanpair.ResponderInput, lanpair.InitiatorInput) {
	t.Helper()
	ceremony := "ABCDEFGHJKMNPQRSTVWXYZ0123"
	device := "device-1"
	name := "New Mac"
	enc := sha256.Sum256([]byte("enc"))
	sign := sha256.Sum256([]byte("sign"))
	rN := sha256.Sum256([]byte("rN"))
	nonce := sha256.Sum256([]byte("nonce"))
	vsign := sha256.Sum256([]byte("vsign"))
	h := sha256.New()
	h.Write(enc[:])
	h.Write(sign[:])
	h.Write(rN[:])
	h.Write([]byte("lionkey-enroll-v1"))
	commit := hex.EncodeToString(h.Sum(nil))
	b64 := func(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }
	resp := lanpair.ResponderInput{
		Ceremony: ceremony, Device: device, Name: name,
		EncPub: b64(enc[:]), SignPub: b64(sign[:]),
		Commit: commit, RN: b64(rN[:]), Gate: &lanpair.RevealGate{},
	}
	init := lanpair.InitiatorInput{
		Ceremony: ceremony, Device: device, Name: name,
		EncPub: b64(enc[:]), SignPub: b64(sign[:]), Commit: commit,
		NonceM: b64(nonce[:16]), Vault: fmt.Sprintf("%x", sha256.Sum256([]byte("vault"))),
		Verifier: "verifier-1", VerifierSignPub: b64(vsign[:]),
	}
	return resp, init
}

// TestMDNSTag checks the literal derivation, length and ceremony-sensitivity of the TXT tag.
func TestMDNSTag(t *testing.T) {
	cer := "ABCDEFGHJKMNPQRSTVWXYZ0123"
	sum := sha256.Sum256([]byte("lionkey-pair-mdns-v1\n" + cer))
	want := hex.EncodeToString(sum[:])[:16]
	got := lanCeremonyTag(cer)
	if got != want {
		t.Fatalf("lanCeremonyTag = %q, want %q", got, want)
	}
	if len(got) != 16 {
		t.Fatalf("lanCeremonyTag length = %d, want 16", len(got))
	}
	if lanCeremonyTag("ABCDEFGHJKMNPQRSTVWXYZ0124") == got {
		t.Fatal("tag unchanged after a one-character ceremony change")
	}
}

// TestMDNSAdvertNeverCarriesCeremony checks the TXT/instance fields and that invalid parameters never reach lanNewServer.
func TestMDNSAdvertNeverCarriesCeremony(t *testing.T) {
	useTestLANInterfaces(t)
	cer := "ABCDEFGHJKMNPQRSTVWXYZ0123"
	reInst := regexp.MustCompile(`^lionkey-[0-9a-f]{8}`)
	var zones []mdns.Zone
	var closes int
	old, oldIfaces := lanNewServer, lanInterfaces
	t.Cleanup(func() { lanNewServer, lanInterfaces = old, oldIfaces })
	lanInterfaces = func() ([]lanpair.IfaceNet, error) {
		return []lanpair.IfaceNet{{Name: "eth0", Flags: net.FlagUp, Addr: netip.MustParseAddr("192.168.1.5")}}, nil
	}
	lanNewServer = func(config *mdns.Config) (lanAdvert, error) {
		zone := config.Zone
		zones = append(zones, zone)
		return fakeAdvert{closes: &closes}, nil
	}
	adv, err := advertisePairing(context.Background(), cer, 7000)
	if err != nil {
		t.Fatalf("advertisePairing: %v", err)
	}
	adv.Close()
	if len(zones) != 1 {
		t.Fatalf("lanNewServer called %d times, want 1", len(zones))
	}
	svc, ok := zones[0].(*mdns.MDNSService)
	if !ok {
		t.Fatalf("zone is %T, want *mdns.MDNSService", zones[0])
	}
	wantTXT := []string{"v=1", "c=" + lanCeremonyTag(cer)}
	if !slices.Equal(svc.TXT, wantTXT) {
		t.Errorf("TXT = %q, want %q", svc.TXT, wantTXT)
	}
	for _, s := range []string{svc.Instance, svc.HostName} {
		if !reInst.MatchString(s) {
			t.Errorf("%q does not start with lionkey-<8 hex>", s)
		}
		if strings.Contains(s, cer) {
			t.Errorf("%q contains the ceremony id", s)
		}
	}
	if !strings.HasSuffix(svc.HostName, ".local.") {
		t.Errorf("HostName %q lacks the .local. suffix", svc.HostName)
	}
	if svc.Port != 7000 {
		t.Errorf("Port = %d, want 7000", svc.Port)
	}
	if svc.Service != lanService || svc.Domain != lanDomain {
		t.Errorf("service/domain = %q/%q, want %q/%q", svc.Service, svc.Domain, lanService, lanDomain)
	}
	before := len(zones)
	bad := []struct {
		cer  string
		port int
	}{{"", 7000}, {"a b", 7000}, {strings.Repeat("x", 129), 7000}, {cer, 0}, {cer, 65536}}
	for _, tc := range bad {
		if _, err := advertisePairing(context.Background(), tc.cer, tc.port); err == nil {
			t.Errorf("advertisePairing(%q, %d) succeeded, want error", tc.cer, tc.port)
		}
	}
	if len(zones) != before {
		t.Errorf("lanNewServer called %d times for invalid input, want 0", len(zones)-before)
	}
}

// TestMDNSBrowseFilters checks TXT, address, peer-allow and duplicate filtering plus interface plumbing.
func TestMDNSBrowseFilters(t *testing.T) {
	useTestLANInterfaces(t)
	cer := "ABCDEFGHJKMNPQRSTVWXYZ0123"
	tag := lanCeremonyTag(cer)
	ifaces := []lanpair.IfaceNet{{
		Name:   "eth0",
		Flags:  net.FlagUp,
		Prefix: netip.MustParsePrefix("192.168.1.0/24"),
		Addr:   netip.MustParseAddr("192.168.1.5"),
	}}
	var calls []netip.Addr
	var seenIfaces []lanpair.IfaceNet
	oldQ, oldI, oldP := lanQuery, lanInterfaces, lanPeerAllowed
	t.Cleanup(func() { lanQuery, lanInterfaces, lanPeerAllowed = oldQ, oldI, oldP })
	lanInterfaces = func() ([]lanpair.IfaceNet, error) { return ifaces, nil }
	lanPeerAllowed = func(a netip.Addr, ifs []lanpair.IfaceNet) bool {
		calls = append(calls, a)
		seenIfaces = ifs
		return a == netip.MustParseAddr("192.168.1.20") ||
			a == netip.MustParseAddr("fe80::1").WithZone("en0")
	}
	mk := func(fields []string, ip string, port int) *mdns.ServiceEntry {
		return &mdns.ServiceEntry{InfoFields: fields, AddrV4: net.ParseIP(ip), Port: port}
	}
	okFields := []string{"v=1", "c=" + tag}
	lanQuery = func(ctx context.Context, p *mdns.QueryParam) error {
		for _, e := range []*mdns.ServiceEntry{
			mk([]string{"v=1", "c=0000000000000000"}, "10.9.9.9", 7000), // wrong c
			mk([]string{"v=1"}, "10.9.9.9", 7000),                       // missing c
			mk([]string{"v=2", "c=" + tag}, "10.9.9.9", 7000),           // wrong v
			mk([]string{"c=" + tag}, "192.168.1.20", 7009),              // missing v (allowed address: only the TXT check can drop it)
			mk(okFields, "192.168.1.20", 7000),                          // correct
			mk(okFields, "192.168.1.20", 7000),                          // duplicate
			mk(okFields, "10.0.0.5", 7002),                              // peer not allowed
			{InfoFields: okFields, Port: 7001, AddrV6IPAddr: &net.IPAddr{IP: net.ParseIP("fe80::1"), Zone: "en0"}},
		} {
			p.Entries <- e
		}
		return nil
	}
	got, err := browsePairing(context.Background(), cer, time.Second)
	if err != nil {
		t.Fatalf("browsePairing: %v", err)
	}
	want := []netip.AddrPort{
		netip.MustParseAddrPort("192.168.1.20:7000"),
		netip.MustParseAddrPort("[fe80::1%en0]:7001"),
	}
	if !slices.Equal(got, want) {
		t.Errorf("results = %v, want %v", got, want)
	}
	wantCalls := []netip.Addr{
		netip.MustParseAddr("192.168.1.20"),
		netip.MustParseAddr("10.0.0.5"),
		netip.MustParseAddr("fe80::1").WithZone("en0"),
	}
	if !slices.Equal(calls, wantCalls) {
		t.Errorf("PeerAllowed calls = %v, want %v", calls, wantCalls)
	}
	if !slices.Equal(seenIfaces, ifaces) {
		t.Errorf("PeerAllowed saw ifaces %v, want %v", seenIfaces, ifaces)
	}
}

// TestMDNSBrowseWait checks the query timeout and context deadline and that browse returns with no results and no error.
func TestMDNSBrowseWait(t *testing.T) {
	useTestLANInterfaces(t)
	wait := 300 * time.Millisecond
	oldQ, oldI, oldP := lanQuery, lanInterfaces, lanPeerAllowed
	t.Cleanup(func() { lanQuery, lanInterfaces, lanPeerAllowed = oldQ, oldI, oldP })
	lanInterfaces = func() ([]lanpair.IfaceNet, error) {
		return []lanpair.IfaceNet{{Name: "eth0", Flags: net.FlagUp, Addr: netip.MustParseAddr("192.168.1.5")}}, nil
	}
	lanPeerAllowed = func(netip.Addr, []lanpair.IfaceNet) bool { return false }
	lanQuery = func(ctx context.Context, p *mdns.QueryParam) error {
		if p.Timeout != wait {
			t.Errorf("params.Timeout = %v, want %v", p.Timeout, wait)
		}
		dl, ok := ctx.Deadline()
		if !ok {
			t.Error("query context has no deadline")
			return nil
		}
		if dl.After(time.Now().Add(wait + 100*time.Millisecond)) {
			t.Errorf("query context deadline %v is later than wait", dl)
		}
		<-ctx.Done()
		return nil
	}
	type res struct {
		addrs []netip.AddrPort
		err   error
	}
	done := make(chan res, 1)
	go func() {
		a, err := browsePairing(context.Background(), "ABCDEFGHJKMNPQRSTVWXYZ0123", wait)
		done <- res{addrs: a, err: err}
	}()
	select {
	case r := <-done:
		if r.err != nil {
			t.Errorf("browsePairing error: %v", r.err)
		}
		if len(r.addrs) != 0 {
			t.Errorf("results = %v, want none", r.addrs)
		}
	case <-time.After(wait + time.Second):
		t.Fatal("browsePairing did not return within wait+1s")
	}
}

// TestMDNSDialFallsThrough checks that dialLANPairing tries addresses in order and reports errLANNotFound when there are none.
func TestMDNSDialFallsThrough(t *testing.T) {
	useTestLANInterfaces(t)
	respIn, initIn := lanTestInputs(t)
	tag := lanCeremonyTag(initIn.Ceremony)
	oldQ, oldI, oldP, oldD := lanQuery, lanInterfaces, lanPeerAllowed, lanDial
	t.Cleanup(func() { lanQuery, lanInterfaces, lanPeerAllowed, lanDial = oldQ, oldI, oldP, oldD })
	ifaces := []lanpair.IfaceNet{{
		Name:   "eth0",
		Flags:  net.FlagUp,
		Prefix: netip.MustParsePrefix("10.1.1.0/24"),
		Addr:   netip.MustParseAddr("10.1.1.9"),
	}}
	lanInterfaces = func() ([]lanpair.IfaceNet, error) { return ifaces, nil }
	lanPeerAllowed = func(netip.Addr, []lanpair.IfaceNet) bool { return true }
	entry := func(ip string, port int) *mdns.ServiceEntry {
		return &mdns.ServiceEntry{InfoFields: []string{"v=1", "c=" + tag}, AddrV4: net.ParseIP(ip), Port: port}
	}
	pl := newPipeListener()
	c2, s2 := net.Pipe()
	pl.conns <- s2
	go func() {
		_, _ = lanpair.Serve(context.Background(), pl, respIn, nil) // net.Pipe has no IP address to filter
	}()
	var dialCount int
	lanDial = func(ctx context.Context, ap netip.AddrPort) (net.Conn, error) {
		dialCount++
		if dialCount == 1 {
			return nil, errors.New("first address unreachable")
		}
		return c2, nil
	}
	lanQuery = func(ctx context.Context, p *mdns.QueryParam) error {
		p.Entries <- entry("10.1.1.1", 9000)
		p.Entries <- entry("10.1.1.2", 9000)
		return nil
	}
	rN, err := dialLANPairing(context.Background(), initIn, time.Second)
	if err != nil {
		t.Fatalf("dialLANPairing: %v", err)
	}
	if rN != respIn.RN {
		t.Error("rN is not the responder RN")
	}
	if dialCount != 2 {
		t.Errorf("dial count = %d, want 2 (first failure must fall through)", dialCount)
	}
	lanQuery = func(ctx context.Context, p *mdns.QueryParam) error { return nil }
	if _, err := dialLANPairing(context.Background(), initIn, 50*time.Millisecond); !errors.Is(err, errLANNotFound) {
		t.Errorf("no entries: err = %v, want errLANNotFound", err)
	}
}

// TestMDNSServeLANPairing checks the end-to-end responder over 127.0.0.1 TCP plus advert/listener teardown.
func TestMDNSServeLANPairing(t *testing.T) {
	useTestLANInterfaces(t)
	respIn, initIn := lanTestInputs(t)
	var advertCloses, listenCloses int
	var zone mdns.Zone
	oldS, oldNew, oldI, oldP := lanListen, lanNewServer, lanInterfaces, lanPeerAllowed
	t.Cleanup(func() { lanListen, lanNewServer, lanInterfaces, lanPeerAllowed = oldS, oldNew, oldI, oldP })
	lanNewServer = func(config *mdns.Config) (lanAdvert, error) {
		zone = config.Zone
		return fakeAdvert{closes: &advertCloses}, nil
	}
	lanInterfaces = func() ([]lanpair.IfaceNet, error) {
		return []lanpair.IfaceNet{{
			Name:   "lo0",
			Flags:  net.FlagUp | net.FlagLoopback,
			Prefix: netip.MustParsePrefix("127.0.0.0/8"),
			Addr:   netip.MustParseAddr("127.0.0.1"),
		}, {
			Name:   "en0",
			Flags:  net.FlagUp | net.FlagMulticast,
			Prefix: netip.MustParsePrefix("192.168.1.0/24"),
			Addr:   netip.MustParseAddr("192.168.1.20"),
		}}, nil
	}
	lanPeerAllowed = func(a netip.Addr, _ []lanpair.IfaceNet) bool {
		return a == netip.MustParseAddr("127.0.0.1")
	}
	listenReady := make(chan net.Listener, 1)
	lanListen = func(addr string) (net.Listener, error) {
		if addr != "192.168.1.20:0" {
			return nil, fmt.Errorf("listen address = %q", addr)
		}
		rl, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			return nil, err
		}
		wrapped := recListener{Listener: rl, closes: &listenCloses}
		listenReady <- wrapped
		return wrapped, nil
	}
	resCh := make(chan lanpair.ResponderResult, 1)
	errCh := make(chan error, 1)
	go func() {
		r, err := serveLANPairing(context.Background(), respIn)
		if err != nil {
			errCh <- err
		} else {
			resCh <- r
		}
	}()
	var l net.Listener
	select {
	case l = <-listenReady:
	case <-time.After(2 * time.Second):
		t.Fatal("listener was not created")
	case err := <-errCh:
		t.Fatalf("serveLANPairing: %v", err)
	}
	port := l.Addr().(*net.TCPAddr).Port
	conn, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	rN, err := lanpair.Initiate(context.Background(), conn, initIn)
	conn.Close()
	if err != nil {
		select {
		case e := <-errCh:
			t.Fatalf("Initiate: %v (responder: %v)", err, e)
		case <-time.After(time.Second):
		}
		t.Fatalf("Initiate: %v", err)
	}
	if rN != respIn.RN {
		t.Error("initiator rN is not the responder RN")
	}
	select {
	case r := <-resCh:
		if r.NonceM != initIn.NonceM {
			t.Errorf("NonceM = %q, want the initiator nonce", r.NonceM)
		}
		if r.Vault != initIn.Vault {
			t.Errorf("Vault = %q, want the initiator vault", r.Vault)
		}
		if r.Verifier != initIn.Verifier {
			t.Errorf("Verifier = %q, want %q", r.Verifier, initIn.Verifier)
		}
		if r.VerifierSignPub != initIn.VerifierSignPub {
			t.Errorf("VerifierSignPub = %q, want the initiator key", r.VerifierSignPub)
		}
	case err := <-errCh:
		t.Fatalf("serveLANPairing: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("serveLANPairing did not return")
	}
	if advertCloses != 1 {
		t.Errorf("advert Close calls = %d, want 1", advertCloses)
	}
	if listenCloses < 1 {
		t.Error("listener was not closed")
	}
	svc, ok := zone.(*mdns.MDNSService)
	if !ok {
		t.Fatalf("advertised zone is %T, want *mdns.MDNSService", zone)
	}
	if len(svc.IPs) != 1 || svc.IPs[0].String() != "192.168.1.20" || svc.Port != port {
		t.Errorf("advertised IPs = %v, port = %d; want 192.168.1.20:%d", svc.IPs, svc.Port, port)
	}
	wantTXT := []string{"v=1", "c=" + lanCeremonyTag(respIn.Ceremony)}
	if !slices.Equal(svc.TXT, wantTXT) {
		t.Errorf("TXT = %q, want %q", svc.TXT, wantTXT)
	}
	for _, f := range svc.TXT {
		if strings.Contains(f, respIn.Ceremony) {
			t.Errorf("TXT field %q leaks the ceremony id", f)
		}
	}
}

// TestMDNSAdvertIPs checks that only the interfaces' own, eligible addresses are advertised (reviewer-added).
func TestMDNSAdvertIPs(t *testing.T) {
	useTestLANInterfaces(t)
	oldServer, oldIfaces := lanNewServer, lanInterfaces
	t.Cleanup(func() { lanNewServer, lanInterfaces = oldServer, oldIfaces })
	lanInterfaces = func() ([]lanpair.IfaceNet, error) {
		return []lanpair.IfaceNet{
			{Name: "en0", Flags: net.FlagUp | net.FlagMulticast, Prefix: netip.MustParsePrefix("192.168.1.0/24"), Addr: netip.MustParseAddr("192.168.1.20")},
			{Name: "en0", Flags: net.FlagUp | net.FlagMulticast, Prefix: netip.MustParsePrefix("fe80::/64"), Addr: netip.MustParseAddr("fe80::20%en0")},
			{Name: "lo0", Flags: net.FlagUp | net.FlagLoopback, Prefix: netip.MustParsePrefix("127.0.0.0/8"), Addr: netip.MustParseAddr("127.0.0.1")},
			{Name: "utun3", Flags: net.FlagUp | net.FlagPointToPoint, Prefix: netip.MustParsePrefix("100.64.0.0/10"), Addr: netip.MustParseAddr("100.64.0.9")},
			{Name: "en1", Flags: net.FlagMulticast, Prefix: netip.MustParsePrefix("10.0.0.0/8"), Addr: netip.MustParseAddr("10.0.0.5")},
		}, nil
	}
	var svc *mdns.MDNSService
	lanNewServer = func(config *mdns.Config) (lanAdvert, error) {
		zone := config.Zone
		svc = zone.(*mdns.MDNSService)
		return fakeAdvert{closes: new(int)}, nil
	}
	if _, err := advertisePairing(context.Background(), "cer", 7000); err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, ip := range svc.IPs {
		got = append(got, ip.String())
	}
	if want := []string{"192.168.1.20"}; !slices.Equal(got, want) {
		t.Fatalf("IPs = %v, want %v", got, want)
	}
}

// TestMDNSAdvertNoAddress refuses to advertise without an eligible LAN address (reviewer-added).
func TestMDNSAdvertNoAddress(t *testing.T) {
	useTestLANInterfaces(t)
	oldServer, oldIfaces := lanNewServer, lanInterfaces
	t.Cleanup(func() { lanNewServer, lanInterfaces = oldServer, oldIfaces })
	called := false
	lanNewServer = func(*mdns.Config) (lanAdvert, error) { called = true; return fakeAdvert{closes: new(int)}, nil }
	lanInterfaces = func() ([]lanpair.IfaceNet, error) {
		return []lanpair.IfaceNet{{Name: "lo0", Flags: net.FlagUp | net.FlagLoopback, Prefix: netip.MustParsePrefix("127.0.0.0/8"), Addr: netip.MustParseAddr("127.0.0.1")}}, nil
	}
	if _, err := advertisePairing(context.Background(), "cer", 7000); !errors.Is(err, errLANNoAddress) || called {
		t.Fatalf("err = %v, called = %v", err, called)
	}
	if _, err := browsePairing(context.Background(), "cer", time.Second); !errors.Is(err, errLANNoAddress) {
		t.Fatalf("browse error = %v, want errLANNoAddress", err)
	}
}

// TestMDNSServeRefusesDisallowedPeer: a connection whose address PeerAllowed rejects never gets the exchange (reviewer-added).
func TestMDNSServeRefusesDisallowedPeer(t *testing.T) {
	useTestLANInterfaces(t)
	respIn, initIn := lanTestInputs(t)
	oldS, oldNew, oldI, oldP := lanListen, lanNewServer, lanInterfaces, lanPeerAllowed
	t.Cleanup(func() { lanListen, lanNewServer, lanInterfaces, lanPeerAllowed = oldS, oldNew, oldI, oldP })
	lanNewServer = func(*mdns.Config) (lanAdvert, error) { return fakeAdvert{closes: new(int)}, nil }
	lanInterfaces = func() ([]lanpair.IfaceNet, error) {
		return []lanpair.IfaceNet{{Name: "en0", Flags: net.FlagUp | net.FlagMulticast, Prefix: netip.MustParsePrefix("192.168.1.0/24"), Addr: netip.MustParseAddr("192.168.1.20")}}, nil
	}
	lanPeerAllowed = func(netip.Addr, []lanpair.IfaceNet) bool { return false }
	ready := make(chan net.Listener, 1)
	lanListen = func(string) (net.Listener, error) {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err == nil {
			ready <- l
		}
		return l, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { _, err := serveLANPairing(ctx, respIn); done <- err }()
	l := <-ready
	conn, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := lanpair.Initiate(context.Background(), conn, initIn); err == nil {
		t.Fatal("a disallowed peer completed the exchange")
	}
	conn.Close()
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("serveLANPairing err = %v, want context.Canceled", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("serveLANPairing did not stop")
	}
}

func TestMDNSInterfaceSelection(t *testing.T) {
	useTestLANInterfaces(t)
	makeIface := func(name, addr string, flags net.Flags) lanpair.IfaceNet {
		return lanpair.IfaceNet{Name: name, Flags: flags, Addr: netip.MustParseAddr(addr)}
	}
	cases := []struct {
		name  string
		input []lanpair.IfaceNet
		want  []string
	}{
		{"VPN and virtual adapters", []lanpair.IfaceNet{
			makeIface("vpn", "100.64.2.1", net.FlagUp), makeIface("vEthernet (WSL)", "172.20.1.1", net.FlagUp),
			makeIface("Cloudflare WARP", "10.2.0.1", net.FlagUp), makeIface("tailscale0", "10.0.0.1", net.FlagUp),
			makeIface("docker0", "172.17.0.1", net.FlagUp), makeIface("utun0", "10.0.0.1", net.FlagUp),
			makeIface("ZeroTier", "10.0.0.1", net.FlagUp), makeIface("vmnet1", "10.0.0.1", net.FlagUp),
			makeIface("vboxnet0", "10.0.0.1", net.FlagUp), makeIface("eth0", "192.168.1.5", net.FlagUp),
		}, []string{"eth0"}},
		{"preference and index", []lanpair.IfaceNet{
			makeIface("office", "172.16.1.1", net.FlagUp), makeIface("wifi", "192.168.2.1", net.FlagUp),
			makeIface("en1", "10.0.0.1", net.FlagUp), makeIface("en0", "192.168.1.1", net.FlagUp),
			makeIface("eth0", "192.168.1.2", net.FlagUp), makeIface("eth0", "10.1.1.1", net.FlagUp),
		}, []string{"eth0", "en0", "wifi", "en1", "office"}},
		{"down and loopback", []lanpair.IfaceNet{makeIface("eth0", "10.0.0.1", 0), makeIface("en0", "10.0.0.2", net.FlagUp|net.FlagLoopback)}, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var got []string
			for _, iface := range lanEligibleInterfaces(tc.input) {
				got = append(got, iface.iface.Name)
			}
			if !slices.Equal(got, tc.want) {
				t.Fatalf("interfaces = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestMDNSBindingsAndConcurrentBrowse(t *testing.T) {
	useTestLANInterfaces(t)
	oldI, oldS, oldQ, oldP := lanInterfaces, lanNewServer, lanQuery, lanPeerAllowed
	t.Cleanup(func() { lanInterfaces, lanNewServer, lanQuery, lanPeerAllowed = oldI, oldS, oldQ, oldP })
	lanInterfaces = func() ([]lanpair.IfaceNet, error) {
		return []lanpair.IfaceNet{
			{Name: "en0", Flags: net.FlagUp, Addr: netip.MustParseAddr("192.168.1.5")},
			{Name: "en1", Flags: net.FlagUp, Addr: netip.MustParseAddr("10.0.0.5")},
		}, nil
	}
	var configs []*mdns.Config
	closes := 0
	lanNewServer = func(c *mdns.Config) (lanAdvert, error) {
		configs = append(configs, c)
		return fakeAdvert{closes: &closes}, nil
	}
	adv, err := advertisePairing(context.Background(), "cer", 7000)
	if err != nil {
		t.Fatal(err)
	}
	adv.Close()
	if closes != 1 || len(configs) != 1 {
		t.Fatalf("servers = %d, closes = %d", len(configs), closes)
	}
	for i, want := range []struct{ name, ip string }{{"en0", "192.168.1.5"}} {
		c := configs[i]
		if c.Iface == nil || c.Iface.Name != want.name {
			t.Fatalf("server interface = %v, want %s", c.Iface, want.name)
		}
		svc := c.Zone.(*mdns.MDNSService)
		if len(svc.IPs) != 1 || svc.IPs[0].String() != want.ip {
			t.Fatalf("server IPs = %v, want %s", svc.IPs, want.ip)
		}
	}
	started := make(chan string, 2)
	release := make(chan struct{})
	lanPeerAllowed = func(netip.Addr, []lanpair.IfaceNet) bool { return true }
	lanQuery = func(ctx context.Context, p *mdns.QueryParam) error {
		if p.Interface == nil {
			started <- ""
		} else {
			started <- p.Interface.Name
		}
		select {
		case <-release:
		case <-ctx.Done():
			return ctx.Err()
		}
		p.Entries <- &mdns.ServiceEntry{InfoFields: []string{"v=1", "c=" + lanCeremonyTag("cer")}, AddrV4: net.ParseIP("192.168.1.10"), Port: 7000}
		return nil
	}
	done := make(chan error, 1)
	go func() {
		got, err := browsePairing(context.Background(), "cer", time.Second)
		if err == nil && len(got) != 1 {
			err = fmt.Errorf("merged results = %v", got)
		}
		done <- err
	}()
	names := []string{}
	for i := 0; i < 2; i++ {
		select {
		case n := <-started:
			names = append(names, n)
		case <-time.After(500 * time.Millisecond):
			close(release)
			t.Fatal("queries did not start concurrently")
		}
	}
	close(release)
	slices.Sort(names)
	if !slices.Equal(names, []string{"en0", "en1"}) {
		t.Errorf("query interfaces = %v", names)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestMDNSInterfaceEligibility(t *testing.T) {
	useTestLANInterfaces(t)
	for _, tc := range []struct {
		name, addr string
		want       bool
	}{
		{"vEthernet (WSL)", "172.20.0.1", false}, {"eth0", "100.64.0.1", false},
		{"CloudflareWARP", "10.2.0.1", false}, {"en0", "192.168.1.1", true},
		{"eth0", "10.0.0.1", true}, {"Wi-Fi", "172.16.0.1", true},
		{"Ethernet", "192.168.1.1", true}, {"乙太網路", "192.168.1.1", true},
		{"myDocker", "10.0.0.1", false}, {"BR-test", "10.0.0.1", false},
		{"VETH0", "10.0.0.1", false}, {"myUTUN", "10.0.0.1", false},
		{"myTailscale", "10.0.0.1", false}, {"myWSL", "10.0.0.1", false},
		{"myZeroTier", "10.0.0.1", false}, {"myVMnet", "10.0.0.1", false},
		{"myVBoxnet", "10.0.0.1", false}, {"myIPsec", "10.0.0.1", false},
		{"PPP0", "10.0.0.1", false}, {"TUN0", "10.0.0.1", false},
		{"TAP0", "10.0.0.1", false}, {"WG0", "10.0.0.1", false},
		{"office-tun", "10.0.0.1", true}, {"office-wg", "10.0.0.1", true},
		{"office-veth", "10.0.0.1", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			iface := lanpair.IfaceNet{Name: tc.name, Flags: net.FlagUp, Addr: netip.MustParseAddr(tc.addr)}
			if got := len(lanEligibleInterfaces([]lanpair.IfaceNet{iface})) != 0; got != tc.want {
				t.Fatalf("eligible = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestListenBoundToSelectedInterface(t *testing.T) {
	useTestLANInterfaces(t)
	oldI, oldL := lanInterfaces, lanListen
	t.Cleanup(func() { lanInterfaces, lanListen = oldI, oldL })
	lanInterfaces = func() ([]lanpair.IfaceNet, error) {
		return []lanpair.IfaceNet{
			{Name: "en1", Flags: net.FlagUp, Addr: netip.MustParseAddr("10.0.0.5")},
			{Name: "en0", Flags: net.FlagUp, Addr: netip.MustParseAddr("192.168.1.5")},
		}, nil
	}
	var got string
	stop := errors.New("stop before networking")
	lanListen = func(addr string) (net.Listener, error) { got = addr; return nil, stop }
	_, err := serveLANPairing(context.Background(), lanpair.ResponderInput{})
	if !errors.Is(err, stop) || got != "192.168.1.5:0" {
		t.Fatalf("listen address = %q, error = %v", got, err)
	}
	lanListen = oldL
	listener, err := lanListen("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	if addr, ok := listener.Addr().(*net.TCPAddr); !ok || !addr.IP.Equal(net.ParseIP("127.0.0.1")) {
		t.Fatalf("actual listen address = %v, want 127.0.0.1", listener.Addr())
	}
}

func TestNoListenOnVPNInterface(t *testing.T) {
	useTestLANInterfaces(t)
	oldI, oldL := lanInterfaces, lanListen
	t.Cleanup(func() { lanInterfaces, lanListen = oldI, oldL })
	lanInterfaces = func() ([]lanpair.IfaceNet, error) {
		return []lanpair.IfaceNet{{Name: "utun0", Flags: net.FlagUp, Addr: netip.MustParseAddr("10.0.0.5")}}, nil
	}
	called := false
	lanListen = func(string) (net.Listener, error) { called = true; return nil, errors.New("unexpected listen") }
	_, err := serveLANPairing(context.Background(), lanpair.ResponderInput{})
	if !errors.Is(err, errLANNoAddress) || called {
		t.Fatalf("error = %v, listen called = %v", err, called)
	}
}

func TestNoPrivateNetworkHint(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatalf("glob *.go: %v", err)
	}
	forbidden := []string{"私人網路", "Private network", "Set-NetConnectionProfile"}
	scanned := 0
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		data, err := os.ReadFile(name)
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		scanned++
		text := string(data)
		for _, needle := range forbidden {
			if strings.Contains(text, needle) {
				t.Errorf("%s contains forbidden private-network hint %q", name, needle)
			}
		}
	}
	if scanned == 0 {
		t.Fatal("expected at least one non-test .go file to scan")
	}
}
