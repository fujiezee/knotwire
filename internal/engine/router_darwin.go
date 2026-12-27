package engine

import (
	"fmt"
	"net/netip"
	"os/exec"
	"strings"
)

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

// Route adds or removes the route to a network behind a peer.
func Route(name string, p netip.Prefix, add bool) error {
	verb := "delete"
	if add {
		verb = "add"
	}
	out, err := exec.Command("/sbin/route", "-n", verb, "-inet", "-net", p.String(), "-interface", name).CombinedOutput()
	// route reports some failures only as text.
	if text := string(out); err != nil || strings.Contains(text, "File exists") || strings.Contains(text, "not in table") {
		return fmt.Errorf("route %s: %s", verb, strings.TrimSpace(text))
	}
	return nil
}
