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
