package engine

import (
	"cmp"
	"fmt"
	"log"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/fujiezee/knotwire/internal/proto"
	"github.com/fujiezee/knotwire/internal/transport"
)

// Settings are this device's own choices. The server cannot change them.
type Settings struct {
	// Offers are the networks this device is willing to forward to.
	Offers []netip.Prefix
	// AcceptRoutes sends traffic for networks behind peers into the tunnel.
	AcceptRoutes bool
	// NoNames keeps device names out of the system.
	NoNames bool
}

const routeRetry = time.Minute

// forwarded are the networks that this device offers and the owner approved.
func (e *Engine) forwarded(approved []netip.Prefix, s Settings) (out []netip.Prefix) {
	for _, p := range approved {
		if slices.Contains(s.Offers, p) && proto.ValidateRoute(p, e.network) == nil {
			out = append(out, p)
		}
	}
	return out
}

// accepted picks the networks to reach through peers. The result does not depend on the order
// of the server's list.
func (e *Engine) accepted(want map[transport.Key]proto.Peer, s Settings) map[netip.Prefix]transport.Key {
	out := map[netip.Prefix]transport.Key{}
	if !s.AcceptRoutes {
		return out
	}
	local := e.opts.local()
	var server netip.Addr
	if e.opts.ServerAddr != nil {
		server = e.opts.ServerAddr()
	}
	keys := slices.SortedFunc(maps.Keys(want), func(a, b transport.Key) int { return cmp.Compare(string(a[:]), string(b[:])) })
	for _, k := range keys {
		for _, p := range want[k].Routes[:min(len(want[k].Routes), proto.MaxRoutes)] {
			overlaps := func(q netip.Prefix) bool { return q.Overlaps(p) }
			switch {
			case proto.ValidateRoute(p, e.network) != nil:
			case slices.ContainsFunc(local, overlaps), slices.ContainsFunc(s.Offers, overlaps):
				// This device is on that network, or forwards to it, so it needs no detour.
			case p.Contains(server):
				// The tunnel would carry the connection that keeps the tunnel alive.
			case slices.ContainsFunc(slices.Collect(maps.Keys(out)), overlaps):
			default:
				out[p] = k
			}
		}
	}
	return out
}

func allowedIPs(address netip.Addr, key transport.Key, routes map[netip.Prefix]transport.Key) string {
	var b strings.Builder
	fmt.Fprintf(&b, "replace_allowed_ips=true\nallowed_ip=%s/32\n", address)
	for _, p := range sorted(routes) {
		if routes[p] == key {
			fmt.Fprintf(&b, "allowed_ip=%s\n", p)
		}
	}
	return b.String()
}

func sorted(m map[netip.Prefix]transport.Key) []netip.Prefix {
	return slices.SortedFunc(maps.Keys(m), func(a, b netip.Prefix) int { return cmp.Compare(a.String(), b.String()) })
}

// dropRoutes removes system routes that are no longer wanted.
func (e *Engine) dropRoutes(want map[netip.Prefix]transport.Key) {
	for p, ok := range e.system {
		if _, keep := want[p]; keep {
			continue
		}
		if ok {
			if err := e.opts.Route(p, false); err != nil {
				log.Printf("removing the route to %s: %v", p, err)
			}
			log.Printf("%s is no longer reached through the network", p)
		}
		delete(e.system, p)
	}
}

// addRoutes adds missing system routes, and retries failed ones from time to time.
func (e *Engine) addRoutes(want map[netip.Prefix]transport.Key) {
	if e.opts.Route == nil {
		return
	}
	retry := time.Since(e.lastRetry) > routeRetry
	if retry {
		e.lastRetry = time.Now()
	}
	for _, p := range sorted(want) {
		ok, tried := e.system[p]
		if ok || tried && !retry {
			continue
		}
		err := e.opts.Route(p, true)
		e.system[p] = err == nil
		if err == nil {
			log.Printf("%s is reached through %s", p, e.peers[want[p]].name)
		} else if !tried {
			log.Printf("cannot route %s: %v", p, err)
		}
	}
}
