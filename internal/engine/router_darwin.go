package engine

import "net/netip"

// TunName lets macOS choose the interface number.
const TunName = "utun"

// Configure assigns the address and routes the network into the tunnel. macOS removes both
// when the interface closes.
func Configure(name string, addr netip.Addr, network netip.Prefix) error {
	a := addr.String()
	return runAll(
		[]string{"/sbin/ifconfig", name, "inet", a, a, "netmask", "255.255.255.255", "up"},
		[]string{"/sbin/route", "-q", "-n", "add", "-inet", "-net", network.String(), "-interface", name},
	)
}
