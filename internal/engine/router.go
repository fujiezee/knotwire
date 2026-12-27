package engine

import (
	"fmt"
	"net"
	"net/netip"
	"os/exec"
	"strings"
)

// CheckConflict fails if another interface already uses part of the network.
func CheckConflict(network netip.Prefix) error {
	ifs, err := net.Interfaces()
	if err != nil {
		return err
	}
	for _, i := range ifs {
		addrs, _ := i.Addrs()
		for _, a := range addrs {
			if p, err := netip.ParsePrefix(a.String()); err == nil && p.Masked().Overlaps(network) {
				return fmt.Errorf("network %s overlaps with %s on %s", network, p, i.Name)
			}
		}
	}
	return nil
}

func runAll(cmds ...[]string) error {
	for _, c := range cmds {
		if out, err := exec.Command(c[0], c[1:]...).CombinedOutput(); err != nil {
			return fmt.Errorf("%s: %w: %s", strings.Join(c, " "), err, strings.TrimSpace(string(out)))
		}
	}
	return nil
}
