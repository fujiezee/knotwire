package engine

import "net/netip"

const TunName = "knotwire0"

// Configure assigns the address, which also creates the route. Linux removes both when the
// interface closes.
func Configure(name string, addr netip.Addr, network netip.Prefix) error {
	return runAll(
		[]string{"ip", "address", "add", netip.PrefixFrom(addr, network.Bits()).String(), "dev", name},
		[]string{"ip", "link", "set", "dev", name, "up"},
	)
}

// Route adds or removes the route to a network behind a peer.
func Route(name string, p netip.Prefix, add bool) error {
	verb := "del"
	if add {
		verb = "add"
	}
	return runAll([]string{"ip", "route", verb, p.String(), "dev", name})
}
