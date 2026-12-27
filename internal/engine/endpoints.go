package engine

import (
	"net"
	"net/netip"
	"slices"

	"github.com/fujiezee/knotwire/internal/proto"
)

// LocalPrefixes lists the IPv4 networks this device is attached to. Point-to-point
// interfaces are skipped: they belong to VPNs, including this one.
func LocalPrefixes() []netip.Prefix {
	var out []netip.Prefix
	ifs, _ := net.Interfaces()
	for _, i := range ifs {
		if i.Flags&net.FlagUp == 0 || i.Flags&(net.FlagLoopback|net.FlagPointToPoint) != 0 {
			continue
		}
		addrs, _ := i.Addrs()
		for _, a := range addrs {
			p, err := netip.ParsePrefix(a.String())
			if err == nil && p.Addr().Is4() && !p.Addr().IsLinkLocalUnicast() {
				out = append(out, p)
			}
		}
	}
	return out
}

// Endpoints returns the addresses other devices can try to reach this one on.
func Endpoints(port uint16) []netip.AddrPort {
	var out []netip.AddrPort
	for _, p := range LocalPrefixes() {
		if len(out) < proto.MaxEndpoints {
			out = append(out, netip.AddrPortFrom(p.Addr(), port))
		}
	}
	return out
}

// order drops unusable endpoints and puts those on a shared local network first.
func order(in []netip.AddrPort, network netip.Prefix, local []netip.Prefix) []netip.AddrPort {
	var near, far []netip.AddrPort
	for _, ep := range in {
		a := ep.Addr()
		if !ep.IsValid() || ep.Port() == 0 || a.IsUnspecified() || a.IsMulticast() || network.Contains(a) {
			continue
		}
		if slices.ContainsFunc(local, func(p netip.Prefix) bool { return p.Contains(a) }) {
			near = append(near, ep)
		} else {
			far = append(far, ep)
		}
	}
	return append(near, far...)
}
