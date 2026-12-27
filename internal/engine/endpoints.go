package engine

import (
	"net"
	"net/netip"

	"github.com/fujiezee/knotwire/internal/proto"
)

// LocalPrefixes lists the networks this device is attached to. Point-to-point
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
			if err == nil && !p.Addr().IsLinkLocalUnicast() {
				out = append(out, p)
			}
		}
	}
	return out
}

// usable drops endpoints that can never belong to a peer.
func usable(in []netip.AddrPort, network netip.Prefix) []netip.AddrPort {
	out := make([]netip.AddrPort, 0, len(in))
	for _, ep := range in {
		a := ep.Addr().Unmap()
		if !ep.IsValid() || ep.Port() == 0 || a.IsUnspecified() || a.IsLoopback() || a.IsMulticast() || a.IsLinkLocalUnicast() ||
			a == netip.AddrFrom4([4]byte{255, 255, 255, 255}) || network.Contains(a) || len(out) == proto.MaxEndpoints {
			continue
		}
		out = append(out, netip.AddrPortFrom(a, ep.Port()))
	}
	return out
}
