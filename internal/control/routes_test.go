package control

import (
	"net/netip"
	"testing"

	"github.com/fujiezee/knotwire/internal/proto"
)

func TestRouteApproval(t *testing.T) {
	s := newStore(t, "10.77.0.0/16")
	lan, half := netip.MustParsePrefix("192.168.5.0/24"), netip.MustParsePrefix("192.168.5.0/25")
	a, _ := join(t, s, "a", 1)
	b, _ := join(t, s, "b", 2)
	c, _ := join(t, s, "c", 3)
	public := netip.MustParsePrefix("8.8.8.0/24")
	offer := func(token string, p ...netip.Prefix) proto.SyncResponse {
		t.Helper()
		r, err := s.Sync(token, proto.SyncRequest{Filters: true, Offers: p})
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	offer(a.Token, lan, public)
	offer(b.Token, half)
	if s.SetRoute("a", public, true) == nil {
		t.Error("approved a public network")
	}
	if err := s.SetRoute("a", lan, true); err != nil {
		t.Fatal(err)
	}
	if s.SetRoute("b", half, true) == nil {
		t.Error("approved overlapping networks")
	}
	seen := func() int { return len(offer(c.Token).Peers[0].Routes) }
	if seen() != 1 || len(offer(a.Token, lan).Routes) != 1 {
		t.Error("the route is missing")
	}
	offer(a.Token)
	if seen() != 0 {
		t.Error("a withdrawn offer is still announced")
	}
	offer(a.Token, lan)

	// A rule for part of the network shows the gateway, and grants only that part.
	s.Restrict(true)
	if len(offer(c.Token).Peers) != 0 {
		t.Error("peers without a rule")
	}
	if err := s.Allow(Rule{From: "c", To: "192.168.0.0/16"}); err != nil {
		t.Fatal(err)
	}
	if err := s.Allow(Rule{From: "c", To: "192.168.5.9/32"}); err != nil {
		t.Fatal(err)
	}
	if p := offer(c.Token).Peers; len(p) != 1 || p[0].Name != "a" {
		t.Errorf("c sees %v", p)
	}
	g := offer(a.Token, lan).Access.Grants
	if len(g) != 2 || g[0].To != lan || g[1].To.String() != "192.168.5.9/32" {
		t.Errorf("grants %v", g)
	}
	if s.Allow(Rule{From: "c", To: "8.8.8.8/32"}) == nil {
		t.Error("a rule for a public address")
	}
}
