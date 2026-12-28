package engine

import (
	"errors"
	"net/netip"
	"slices"
	"testing"

	"github.com/fujiezee/knotwire/internal/proto"
	"github.com/fujiezee/knotwire/internal/transport"
)

func prefixes(s ...string) (out []netip.Prefix) {
	for _, p := range s {
		out = append(out, netip.MustParsePrefix(p))
	}
	return out
}

func TestAcceptedRoutes(t *testing.T) {
	e := &Engine{network: netip.MustParsePrefix("10.77.0.0/16"), opts: Options{
		Local:      func() []netip.Prefix { return prefixes("192.168.1.7/24") },
		ServerAddr: func() netip.Addr { return netip.MustParseAddr("192.168.9.9") },
	}}
	want := map[transport.Key]proto.Peer{
		{1}: {Routes: prefixes("192.168.5.0/24", "192.168.1.0/24", "192.168.0.0/16", "192.168.9.0/24", "10.0.0.0/8",
			"10.77.3.0/24", "8.8.8.0/24", "0.0.0.0/0", "100.64.0.0/10", "127.0.0.0/8", "172.16.0.0/11", "192.168.8.0/24")},
		{2}: {Routes: append(prefixes("192.168.5.128/25", "172.16.70.0/24"), netip.Prefix{}, netip.MustParsePrefix("fd00::/8"))},
	}
	s := Settings{AcceptRoutes: true, Offers: prefixes("192.168.8.0/24")}
	for range 5 {
		if got := sorted(e.accepted(want, s)); !slices.Equal(got, prefixes("172.16.70.0/24", "192.168.5.0/24")) {
			t.Fatal(got)
		}
	}
	if got := e.accepted(want, Settings{}); len(got) != 0 {
		t.Fatalf("accepted without consent: %v", got)
	}
}

func TestForwardedNeedsOffer(t *testing.T) {
	e := &Engine{network: netip.MustParsePrefix("10.77.0.0/16")}
	got := e.forwarded(prefixes("192.168.5.0/24", "192.168.6.0/24", "8.8.8.0/24"), Settings{Offers: prefixes("192.168.5.0/24", "8.8.8.0/24")})
	if !slices.Equal(got, prefixes("192.168.5.0/24")) {
		t.Fatal(got)
	}
}

func TestSystemRoutes(t *testing.T) {
	var log []string
	fail := true
	p := netip.MustParsePrefix("192.168.5.0/24")
	e := &Engine{system: map[netip.Prefix]bool{}, peers: map[transport.Key]*peer{{1}: {name: "gw"}}, opts: Options{
		Route: func(p netip.Prefix, add bool) error {
			if fail {
				return errors.New("exists")
			}
			log = append(log, map[bool]string{true: "add ", false: "del "}[add]+p.String())
			return nil
		},
	}}
	want := map[netip.Prefix]transport.Key{p: {1}}
	e.addRoutes(want)
	fail = false
	e.addRoutes(want) // too early to retry
	e.lastRetry = e.lastRetry.Add(-2 * routeRetry)
	e.addRoutes(want)
	e.addRoutes(want)
	e.dropRoutes(want)
	e.dropRoutes(nil)
	e.dropRoutes(nil)
	if !slices.Equal(log, []string{"add 192.168.5.0/24", "del 192.168.5.0/24"}) {
		t.Fatal(log)
	}
}

func TestFilterForwards(t *testing.T) {
	lan := netip.MustParseAddr("192.168.5.10")
	out := netip.MustParseAddr("192.168.6.10")
	r := newRig(t, proto.Access{})
	pass := func(b []byte) bool {
		p, ok := parse(b)
		return ok && r.forwards(p)
	}
	check := func(want bool, what string, b []byte) {
		t.Helper()
		if pass(b) != want {
			t.Errorf("%s: forwarded = %v", what, !want)
		}
	}
	check(false, "no routes", tcp(peerA, 1, lan, 22, syn))
	r.set(proto.Access{}, prefixes("192.168.5.0/24"))
	check(true, "unrestricted", tcp(peerA, 1, lan, 22, syn))
	check(false, "other network", tcp(peerA, 1, out, 22, syn))
	echo := func(src, dst netip.Addr) []byte { return ip(protoICMP, src, dst, []byte{8, 0, 0, 0, 0, 0, 0, 0}) }
	check(true, "ping", echo(peerA, lan))
	check(false, "ping to another network", echo(peerA, out))
	check(false, "ping answer", ip(protoICMP, peerA, lan, make([]byte, 8)))

	only := proto.RouteLimit{Network: netip.MustParsePrefix("192.168.5.0/24"), From: []netip.Addr{peerA}}
	r.set(proto.Access{}, prefixes("192.168.5.0/24"), only)
	later := tcp(peerB, 1, lan, 22, ack)
	later[7] = 20 // a later fragment
	check(true, "chosen device", tcp(peerA, 1, lan, 22, syn))
	check(true, "ping from the chosen device", echo(peerA, lan))
	check(false, "device that was not chosen", tcp(peerB, 1, lan, 22, syn))
	check(false, "its ping", echo(peerB, lan))
	check(false, "its fragment", later)
	only.From = nil
	r.set(proto.Access{}, prefixes("192.168.5.0/24"), only)
	check(false, "nobody chosen", tcp(peerA, 1, lan, 22, syn))

	r.set(grant(peerA, "all"), prefixes("192.168.5.0/24"))
	check(false, "a rule for the gateway only", tcp(peerA, 1, lan, 22, syn))
	a := grant(peerA, "tcp/22")
	a.Grants[0].To = netip.MustParsePrefix("192.168.5.10/32")
	r.set(a, prefixes("192.168.5.0/24"))
	check(true, "permitted", tcp(peerA, 1, lan, 22, syn))
	check(true, "ping with a rule", echo(peerA, lan))
	check(false, "ping without a rule", echo(peerA, lan.Next()))
	check(false, "ping from another device", echo(peerB, lan))
	check(false, "other port", tcp(peerA, 1, lan, 23, syn))
	check(false, "other address", tcp(peerA, 1, lan.Next(), 22, syn))
	check(false, "other device", tcp(peerB, 1, lan, 22, syn))
	r.expect(false, "a rule for the network used on the gateway", tcp(peerA, 1, me, 22, syn))
	r.expect(false, "ping to the gateway", ping(peerA, 8))
}
