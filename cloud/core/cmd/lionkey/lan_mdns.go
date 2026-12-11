// Command lionkey's LAN pairing: a second computer (N) listens on TCP and
// advertises itself over multicast DNS; the existing computer (M) browses,
// filters the addresses, dials, and runs the pairing exchange.
//
// Amendment 1: the mDNS TXT record never carries the plain ceremony id,
// because mDNS is multicast to the whole LAN — only a truncated SHA-256 tag
// is published. The plain id appears solely in the later unicast hello
// frame of the exchange, which is sent only after N has committed and whose
// worst abuse is denial of service. The macOS Local Network permission
// prompt behaviour is still being measured on a real Mac (S1 spike), so
// every network operation here sits behind a package-level variable that
// tests can swap out.
package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/netip"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/hashicorp/mdns"
	"lionkey.com.tw/core/lanpair"
)

const (
	lanService     = "_lionkey-pair._tcp"
	lanDomain      = "local."
	lanDialTimeout = 2 * time.Second
	lanBrowseWait  = 5 * time.Second
)

// mdnsDiscard is the silent logger always handed to the mdns library.
var mdnsDiscard = log.New(io.Discard, "", 0)

// lanIDPattern matches valid ceremony and device ids.
var lanIDPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{1,128}$`)

// lanCeremonyTag returns the TXT value for a ceremony: the first 16 lowercase hex characters of SHA-256("lionkey-pair-mdns-v1\n" + ceremony).
func lanCeremonyTag(ceremony string) string {
	sum := sha256.Sum256([]byte("lionkey-pair-mdns-v1\n" + ceremony))
	return hex.EncodeToString(sum[:])[:16]
}

// lanAdvert stops an advertisement.
type lanAdvert interface{ Close() error }

// mdnsAdvert adapts *mdns.Server's Shutdown to lanAdvert.
type mdnsAdvert struct{ srv *mdns.Server }

// Close shuts down the underlying mDNS server.
func (a mdnsAdvert) Close() error { return a.srv.Shutdown() }

// Injection points: tests replace these so no test ever touches real multicast.
var (
	lanNewServer = func(config *mdns.Config) (lanAdvert, error) {
		srv, err := mdns.NewServer(config)
		if err != nil {
			return nil, err
		}
		return mdnsAdvert{srv: srv}, nil
	}
	lanQuery           = mdns.QueryContext
	lanInterfaces      = netInterfacesAsIfaceNets
	lanInterfaceByName = net.InterfaceByName
	lanPeerAllowed     = lanpair.PeerAllowed
	lanDial            = func(ctx context.Context, addr netip.AddrPort) (net.Conn, error) {
		return (&net.Dialer{Timeout: lanDialTimeout}).DialContext(ctx, "tcp", addr.String())
	}
	lanListen           = func(addr string) (net.Listener, error) { return net.Listen("tcp", addr) }
	lanRand   io.Reader = rand.Reader
)

// netInterfacesAsIfaceNets returns every address of every interface as an IfaceNet, skipping interfaces whose Addrs fails.
func netInterfacesAsIfaceNets() ([]lanpair.IfaceNet, error) {
	ifis, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	var out []lanpair.IfaceNet
	for _, ifi := range ifis {
		addrs, err := ifi.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			ipn, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			addr, ok := lanIPAddr(ipn.IP)
			if !ok {
				continue
			}
			if addr.Is6() && addr.IsLinkLocalUnicast() && ifi.Name != "" {
				addr = addr.WithZone(ifi.Name)
			}
			ones, _ := ipn.Mask.Size()
			out = append(out, lanpair.IfaceNet{
				Name:   ifi.Name,
				Flags:  ifi.Flags,
				Prefix: netip.PrefixFrom(addr, ones).Masked(),
				Addr:   addr,
			})
		}
	}
	return out, nil
}

// localIfaces returns every local address as an IfaceNet; it is implemented by netInterfacesAsIfaceNets.
func localIfaces() ([]lanpair.IfaceNet, error) { return netInterfacesAsIfaceNets() }

// lanIPAddr converts a net.IP to a netip.Addr, reporting false when the IP is invalid.
func lanIPAddr(ip net.IP) (netip.Addr, bool) {
	if v4 := ip.To4(); v4 != nil {
		var b [4]byte
		copy(b[:], v4)
		return netip.AddrFrom4(b), true
	}
	if v6 := ip.To16(); v6 != nil {
		var b [16]byte
		copy(b[:], v6)
		return netip.AddrFrom16(b), true
	}
	return netip.Addr{}, false
}

// lanInterface is one eligible interface and its preferred IPv4 address.
type lanInterface struct {
	iface *net.Interface
	addr  netip.Addr
	rank  int
}

func lanEligibleInterfaces(ifaces []lanpair.IfaceNet) []lanInterface {
	byName := make(map[string]lanInterface)
	for _, ifn := range ifaces {
		if !lanpair.EligibleInterface(ifn) {
			continue
		}
		addr := ifn.Addr.Unmap()
		b := addr.As4()
		rank := 2
		if b[0] == 192 && b[1] == 168 {
			rank = 0
		} else if b[0] == 10 {
			rank = 1
		}
		if existing, ok := byName[ifn.Name]; ok {
			if rank < existing.rank || rank == existing.rank && addr.Less(existing.addr) {
				existing.addr, existing.rank = addr, rank
				byName[ifn.Name] = existing
			}
			continue
		}
		iface, err := lanInterfaceByName(ifn.Name)
		if err != nil || iface == nil {
			continue
		}
		byName[ifn.Name] = lanInterface{iface: iface, addr: addr, rank: rank}
	}
	out := make([]lanInterface, 0, len(byName))
	for _, iface := range byName {
		out = append(out, iface)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].rank != out[j].rank {
			return out[i].rank < out[j].rank
		}
		if out[i].iface.Index != out[j].iface.Index {
			return out[i].iface.Index < out[j].iface.Index
		}
		return out[i].iface.Name < out[j].iface.Name
	})
	return out
}

// advertisePairing advertises instance "lionkey-<8 random hex>" of lanService on lanDomain with the TXT tag of the ceremony, never the ceremony itself.
func advertisePairing(ctx context.Context, ceremony string, port int) (lanAdvert, error) {
	ifaces, err := lanInterfaces()
	if err != nil {
		return nil, err
	}
	selected := lanEligibleInterfaces(ifaces)
	if len(selected) == 0 {
		return nil, errLANNoAddress
	}
	return advertisePairingOnInterface(ctx, ceremony, port, selected[0])
}

func advertisePairingOnInterface(ctx context.Context, ceremony string, port int, selected lanInterface) (lanAdvert, error) {
	if !lanIDPattern.MatchString(ceremony) || port < 1 || port > 65535 {
		return nil, errors.New("invalid pairing advertisement parameters")
	}
	var rnd [4]byte
	if _, err := io.ReadFull(lanRand, rnd[:]); err != nil {
		return nil, errors.New("cannot generate advertisement instance name")
	}
	instance := "lionkey-" + hex.EncodeToString(rnd[:])
	b := selected.addr.As4()
	svc, err := mdns.NewMDNSService(instance, lanService, lanDomain, instance+".local.", port, []net.IP{net.IP(b[:])},
		[]string{"v=1", "c=" + lanCeremonyTag(ceremony)})
	if err != nil {
		return nil, err
	}
	return lanNewServer(&mdns.Config{Zone: svc, Iface: selected.iface, Logger: mdnsDiscard})
}

// lanEntryMatches reports whether the TXT fields carry exactly the required version and ceremony tag.
func lanEntryMatches(fields []string, tag string) bool {
	var vOK, cOK bool
	for _, f := range fields {
		switch {
		case f == "v=1":
			vOK = true
		case f == "c="+tag:
			cOK = true
		case strings.HasPrefix(f, "v=") || strings.HasPrefix(f, "c="):
			return false
		}
	}
	return vOK && cOK
}

// lanEntryAddrPort converts an entry's first usable address and port to a netip.AddrPort, keeping any IPv6 zone.
func lanEntryAddrPort(e *mdns.ServiceEntry) (netip.AddrPort, bool) {
	var addr netip.Addr
	var ok bool
	if e.AddrV6IPAddr != nil {
		if addr, ok = lanIPAddr(e.AddrV6IPAddr.IP); ok && e.AddrV6IPAddr.Zone != "" {
			addr = addr.WithZone(e.AddrV6IPAddr.Zone)
		}
	}
	if !ok {
		addr, ok = lanIPAddr(e.AddrV4)
	}
	if !ok {
		addr, ok = lanIPAddr(e.AddrV6)
	}
	if !ok {
		addr, ok = lanIPAddr(e.Addr)
	}
	if !ok || e.Port < 1 || e.Port > 65535 {
		return netip.AddrPort{}, false
	}
	return netip.AddrPortFrom(addr, uint16(e.Port)), true
}

// browsePairing queries lanService for at most wait and returns allowed, de-duplicated peer addresses in arrival order; a query error after at least one result still returns the results.
func browsePairing(ctx context.Context, ceremony string, wait time.Duration) ([]netip.AddrPort, error) {
	tag := lanCeremonyTag(ceremony)
	ifaces, err := lanInterfaces()
	if err != nil {
		return nil, err
	}
	selected := lanEligibleInterfaces(ifaces)
	if len(selected) == 0 {
		return nil, errLANNoAddress
	}
	qctx := ctx
	if dl, ok := ctx.Deadline(); !ok || time.Until(dl) > wait {
		var cancel context.CancelFunc
		qctx, cancel = context.WithTimeout(ctx, wait)
		defer cancel()
	}
	entries := make(chan *mdns.ServiceEntry, 32)
	var mu sync.Mutex
	var out []netip.AddrPort
	seen := make(map[netip.AddrPort]bool)
	process := func(e *mdns.ServiceEntry) {
		if !lanEntryMatches(e.InfoFields, tag) {
			return
		}
		ap, ok := lanEntryAddrPort(e)
		if !ok {
			return
		}
		mu.Lock()
		defer mu.Unlock()
		if seen[ap] || !lanPeerAllowed(ap.Addr(), ifaces) {
			return
		}
		seen[ap] = true
		out = append(out, ap)
	}
	stop := make(chan struct{})
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		for {
			select {
			case e, ok := <-entries:
				if !ok {
					return
				}
				process(e)
			case <-stop:
				for {
					select {
					case e, ok := <-entries:
						if !ok {
							return
						}
						process(e)
					default:
						return
					}
				}
			}
		}
	}()
	var queries sync.WaitGroup
	errs := make([]error, len(selected))
	for i, selectedIface := range selected {
		queries.Add(1)
		go func(i int, iface *net.Interface) {
			defer queries.Done()
			errs[i] = lanQuery(qctx, &mdns.QueryParam{
				Service: lanService, Domain: lanDomain, Timeout: wait,
				Entries: entries, Logger: mdnsDiscard, Interface: iface,
			})
		}(i, selectedIface.iface)
	}
	queries.Wait()
	var qerr error
	for _, err := range errs {
		if err != nil {
			qerr = err
			break
		}
	}
	close(stop)
	<-stopped
	mu.Lock()
	res := out
	mu.Unlock()
	if qerr != nil && len(res) == 0 {
		return nil, qerr
	}
	return res, nil
}

// serveLANPairing is N's LAN side: listen, advertise the tag, and run the responder until one exchange succeeds; the caller runs it only after N has posted its commit.
func serveLANPairing(ctx context.Context, in lanpair.ResponderInput) (lanpair.ResponderResult, error) {
	ifaces, err := lanInterfaces()
	if err != nil {
		return lanpair.ResponderResult{}, err
	}
	selected := lanEligibleInterfaces(ifaces)
	if len(selected) == 0 {
		return lanpair.ResponderResult{}, errLANNoAddress
	}
	l, err := lanListen(net.JoinHostPort(selected[0].addr.String(), "0"))
	if err != nil {
		return lanpair.ResponderResult{}, err
	}
	defer l.Close()
	port := 0
	if ta, ok := l.Addr().(*net.TCPAddr); ok {
		port = ta.Port
	}
	adv, err := advertisePairingOnInterface(ctx, in.Ceremony, port, selected[0])
	if err != nil {
		return lanpair.ResponderResult{}, err
	}
	defer adv.Close()
	allow := func(remote netip.Addr) bool {
		ifaces, err := lanInterfaces()
		if err != nil {
			return false
		}
		return lanPeerAllowed(remote, ifaces)
	}
	return lanpair.Serve(ctx, l, in, allow)
}

// dialLANPairing is M's LAN side: browse, then dial each allowed address in order until one exchange succeeds.
func dialLANPairing(ctx context.Context, in lanpair.InitiatorInput, wait time.Duration) (string, error) {
	addrs, err := browsePairing(ctx, in.Ceremony, wait)
	if err != nil {
		return "", fmt.Errorf("lan pairing: %w", err)
	}
	if len(addrs) == 0 {
		return "", errLANNotFound
	}
	var lastErr error
	for _, ap := range addrs {
		conn, err := lanDial(ctx, ap)
		if err != nil {
			lastErr = err
			continue
		}
		rN, err := lanpair.Initiate(ctx, conn, in)
		conn.Close()
		if err == nil {
			return rN, nil
		}
		lastErr = err
	}
	return "", fmt.Errorf("lan pairing: %w", lastErr)
}

// errLANNotFound reports that no lionkey computer was found on this network.
var errLANNotFound = errors.New("no lionkey computer found on this network")

// errLANNoAddress reports that this computer has no LAN address to advertise.
var errLANNoAddress = errors.New("this computer has no local network address to advertise")
