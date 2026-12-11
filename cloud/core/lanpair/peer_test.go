package lanpair

import (
	"net"
	"net/netip"
	"testing"
)

func TestPeerAllowed(t *testing.T) {
	iface := func(name, prefix, addr string, flags net.Flags) IfaceNet {
		return IfaceNet{Name: name, Prefix: netip.MustParsePrefix(prefix), Addr: netip.MustParseAddr(addr), Flags: flags}
	}
	ifs := []IfaceNet{
		iface("en0", "192.168.1.10/24", "192.168.1.10", net.FlagUp|net.FlagBroadcast),
		iface("en0", "fe80::1/64", "fe80::1%en0", net.FlagUp|net.FlagBroadcast),
		iface("utun3", "10.8.0.2/24", "10.8.0.2", net.FlagUp),
		iface("ppp0", "10.9.0.2/24", "10.9.0.2", net.FlagUp|net.FlagPointToPoint),
		iface("lo0", "127.0.0.1/8", "127.0.0.1", net.FlagUp|net.FlagLoopback),
		iface("en5", "172.16.0.2/24", "172.16.0.2", 0),
		iface("bridge0", "169.254.10.1/16", "169.254.10.1", net.FlagUp),
	}
	for _, tc := range []struct {
		addr string
		want bool
	}{
		{"192.168.1.20", true}, {"192.168.2.20", false}, {"192.168.1.10", false},
		{"127.0.0.1", false}, {"10.8.0.3", false}, {"10.9.0.3", false}, {"172.16.0.3", false},
		{"fe80::2", false}, {"fe80::2%en0", false}, {"fe80::2%utun3", false},
		{"8.8.8.8", false}, {"::ffff:192.168.1.20", true}, {"169.254.10.7", false},
		{"224.0.0.251", false}, {"0.0.0.0", false}, {"", false}, {"2001:db8::1%en0", false},
	} {
		t.Run(tc.addr, func(t *testing.T) {
			var addr netip.Addr
			if tc.addr != "" {
				addr = netip.MustParseAddr(tc.addr)
			}
			if got := PeerAllowed(addr, ifs); got != tc.want {
				t.Fatalf("PeerAllowed(%v) = %v, want %v", addr, got, tc.want)
			}
		})
	}
	// netip cannot represent an IPv4 zone; WithZone deliberately leaves it unchanged.
}

func TestPeerAllowedRejectsWSLPeer(t *testing.T) {
	iface := IfaceNet{Name: "vEthernet (WSL)", Flags: net.FlagUp, Prefix: netip.MustParsePrefix("172.20.0.0/16"), Addr: netip.MustParseAddr("172.20.0.1")}
	if PeerAllowed(netip.MustParseAddr("172.20.0.2"), []IfaceNet{iface}) {
		t.Fatal("accepted WSL peer")
	}
}

func TestPeerAllowedRejectsCGNAT(t *testing.T) {
	for _, tc := range []struct{ local, peer, prefix string }{
		{"100.64.0.1", "100.64.0.2", "100.64.0.0/10"},
		{"10.0.0.1", "100.127.255.254", "0.0.0.0/0"},
	} {
		iface := IfaceNet{Name: "eth0", Flags: net.FlagUp, Prefix: netip.MustParsePrefix(tc.prefix), Addr: netip.MustParseAddr(tc.local)}
		if PeerAllowed(netip.MustParseAddr(tc.peer), []IfaceNet{iface}) {
			t.Fatalf("accepted CGNAT peer %s", tc.peer)
		}
	}
}

func TestPeerAllowedRejectsWARPPeer(t *testing.T) {
	iface := IfaceNet{Name: "CloudflareWARP", Flags: net.FlagUp, Prefix: netip.MustParsePrefix("10.2.0.0/24"), Addr: netip.MustParseAddr("10.2.0.1")}
	if PeerAllowed(netip.MustParseAddr("10.2.0.2"), []IfaceNet{iface}) {
		t.Fatal("accepted WARP peer")
	}
}

func TestPeerAllowedInterfaceNames(t *testing.T) {
	for _, tc := range []struct {
		name string
		want bool
	}{
		{"en0", true}, {"eth0", true}, {"Wi-Fi", true}, {"Ethernet", true}, {"乙太網路", true},
		{"vEthernet (WSL)", false}, {"myDocker", false}, {"BR-test", false}, {"VETH0", false},
		{"myUTUN", false}, {"myTailscale", false}, {"CloudflareWARP", false}, {"myWSL", false},
		{"myZeroTier", false}, {"myVMnet", false}, {"myVBoxnet", false}, {"myIPsec", false},
		{"PPP0", false}, {"TUN0", false}, {"TAP0", false}, {"WG0", false},
		{"office-tun", true}, {"office-wg", true}, {"office-veth", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			iface := IfaceNet{Name: tc.name, Flags: net.FlagUp, Prefix: netip.MustParsePrefix("192.168.1.0/24"), Addr: netip.MustParseAddr("192.168.1.1")}
			if got := PeerAllowed(netip.MustParseAddr("192.168.1.2"), []IfaceNet{iface}); got != tc.want {
				t.Fatalf("PeerAllowed on %s = %v, want %v", tc.name, got, tc.want)
			}
		})
	}
}

func TestPeerAllowedRejectsPointToPoint(t *testing.T) {
	// A VPN whose adapter name we do not know is still point-to-point; a real Wi-Fi or Ethernet never is.
	iface := IfaceNet{Name: "en5", Flags: net.FlagUp | net.FlagPointToPoint, Prefix: netip.MustParsePrefix("192.168.1.0/24"), Addr: netip.MustParseAddr("192.168.1.1")}
	if PeerAllowed(netip.MustParseAddr("192.168.1.2"), []IfaceNet{iface}) {
		t.Fatal("point-to-point interface accepted")
	}
}
