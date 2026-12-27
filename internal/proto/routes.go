package proto

import (
	"fmt"
	"net/netip"
)

// MaxRoutes limits how many networks one device may offer.
const MaxRoutes = 16

// ValidateRoute accepts private IPv4 ranges outside the Knotwire network, so a route can
// never capture internet traffic.
func ValidateRoute(p, network netip.Prefix) error {
	if !p.IsValid() || !p.Addr().Is4() || !p.Addr().IsPrivate() || p != p.Masked() || p.Bits() < 8 ||
		p.Addr().As4()[0] == 172 && p.Bits() < 12 || p.Addr().As4()[0] == 192 && p.Bits() < 16 {
		return fmt.Errorf("%s is not a private IPv4 network such as 192.168.5.0/24", p)
	}
	if p.Overlaps(network) {
		return fmt.Errorf("%s overlaps with the Knotwire network %s", p, network)
	}
	return nil
}
