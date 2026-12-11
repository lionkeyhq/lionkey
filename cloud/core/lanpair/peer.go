package lanpair

import (
	"net"
	"net/netip"
	"strings"
)

// IfaceNet describes one address and prefix on a network interface.
type IfaceNet struct {
	Name   string
	Flags  net.Flags
	Prefix netip.Prefix
	Addr   netip.Addr
}

// EligibleInterface reports whether an interface address is suitable for LAN pairing.
func EligibleInterface(iface IfaceNet) bool {
	if iface.Flags&net.FlagUp == 0 || iface.Flags&(net.FlagLoopback|net.FlagPointToPoint) != 0 {
		return false
	}
	name := strings.ToLower(iface.Name)
	for _, part := range []string{"vethernet", "docker", "utun", "tailscale", "warp", "cloudflarewarp", "wsl", "zerotier", "vmnet", "vboxnet", "ipsec"} {
		if strings.Contains(name, part) {
			return false
		}
	}
	for _, prefix := range []string{"tun", "tap", "wg", "ppp", "veth", "br-"} {
		if strings.HasPrefix(name, prefix) {
			return false
		}
	}
	return privateLANIPv4(iface.Addr)
}

func privateLANIPv4(addr netip.Addr) bool {
	addr = addr.Unmap()
	return addr.Is4() && !netip.MustParsePrefix("100.64.0.0/10").Contains(addr) && addr.IsPrivate()
}

// PeerAllowed reports whether remote is a nonlocal peer on an eligible LAN.
func PeerAllowed(remote netip.Addr, ifaces []IfaceNet) bool {
	remote = remote.Unmap()
	if !privateLANIPv4(remote) {
		return false
	}
	for _, iface := range ifaces {
		if iface.Addr.Unmap().WithZone("") == remote {
			return false
		}
	}
	for _, iface := range ifaces {
		if EligibleInterface(iface) && iface.Prefix.Masked().Contains(remote) {
			return true
		}
	}
	return false
}
