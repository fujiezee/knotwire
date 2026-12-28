package control

import (
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/fujiezee/knotwire/internal/proto"
)

func TestRouteForChosenDevices(t *testing.T) {
	s := newStore(t, "10.77.0.0/16")
	lan := netip.MustParsePrefix("192.168.5.0/24")
	gw, _ := join(t, s, "gw", 1)
	b, _ := join(t, s, "b", 2)
	c, _ := join(t, s, "c", 3)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	sync := func(token string, tools bool, offers ...netip.Prefix) proto.SyncResponse {
		t.Helper()
		r, err := s.Sync(token, proto.SyncRequest{Filters: true, Offers: offers, RouteTools: tools})
		must(err)
		return r
	}
	sees := func(token string) bool {
		t.Helper()
		return slices.ContainsFunc(sync(token, false).Peers, func(p proto.Peer) bool { return len(p.Routes) > 0 })
	}
	expect := func(what string, wantB, wantC bool) {
		t.Helper()
		if gotB, gotC := sees(b.Token), sees(c.Token); gotB != wantB || gotC != wantC {
			t.Errorf("%s: b %v, c %v", what, gotB, gotC)
		}
	}
	sync(gw.Token, true, lan)
	if s.SetRoute("gw", lan, true, "b", "nobody") == nil || s.SetRoute("gw", lan, true, "") == nil || s.SetRoute("gw", lan, true, "gw") == nil {
		t.Error("accepted a wrong device")
	}
	expect("after refused approvals", false, false)
	must(s.SetRoute("gw", lan, true, "b"))
	expect("for b", true, false)
	r := sync(gw.Token, true, lan)
	if len(r.Limits) != 1 || r.Limits[0].Network != lan || !slices.Equal(r.Limits[0].From, []netip.Addr{b.Address}) {
		t.Errorf("limits %+v", r.Limits)
	}

	// An older gateway would let everyone through.
	if r := sync(gw.Token, false, lan); len(r.Routes) != 0 {
		t.Error("an older gateway may forward a limited network")
	}
	expect("older gateway", false, false)
	if r, _ := s.Routes(); !r[0].Outdated {
		t.Error("the owner is not told")
	}
	sync(gw.Token, true, lan)

	// Rules cannot open what the list closes.
	must(s.Allow(Rule{From: "*", To: "192.168.5.0/24"}))
	must(s.Restrict(true))
	if g := sync(gw.Token, true, lan).Access.Grants; len(g) != 1 || g[0].From != b.Address {
		t.Errorf("grants %+v", g)
	}
	must(s.Restrict(false))

	must(s.Remove("b"))
	expectGone := sync(gw.Token, true, lan)
	if len(expectGone.Limits) != 1 || len(expectGone.Limits[0].From) != 0 || sees(c.Token) {
		t.Errorf("removing the device opened the network: %+v", expectGone.Limits)
	}
	b, _ = join(t, s, "b", 4)
	expect("a new device with the same name", false, false)

	must(s.SetRoute("gw", lan, true, "c"))
	expect("replaced list", false, true)
	must(s.SetRoute("gw", lan, false))
	must(s.SetRoute("gw", lan, true))
	expect("open to all", true, true)
	if r := sync(gw.Token, true, lan); len(r.Limits) != 0 {
		t.Errorf("limits %+v", r.Limits)
	}
}

func TestCheck(t *testing.T) {
	s := newStore(t, "10.77.0.0/16")
	clock := time.Now()
	s.now = func() time.Time { return clock }
	lan := netip.MustParsePrefix("192.168.5.0/24")
	ssh := netip.MustParseAddrPort("192.168.5.10:22")
	gw, _ := join(t, s, "gw", 1)
	b, _ := join(t, s, "b", 2)
	online := func(offers ...netip.Prefix) {
		t.Helper()
		for token, o := range map[string][]netip.Prefix{gw.Token: offers, b.Token: nil} {
			if _, err := s.Sync(token, proto.SyncRequest{Filters: true, RouteTools: true, Offers: o}); err != nil {
				t.Fatal(err)
			}
		}
	}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	// want is part of the last step; "" means that all is well.
	expect := func(to netip.AddrPort, want string) {
		t.Helper()
		steps, err := s.Check("b", to)
		must(err)
		last := steps[len(steps)-1]
		if last.OK != (want == "") || !strings.Contains(last.Detail, want) {
			t.Errorf("want %q, got %+v", want, steps)
		}
		// The device itself must not learn about networks that are closed to it.
		s.view(func(st *state) error {
			d, _ := st.device(b.Token)
			c := st.check(d, to, clock, false)
			if c.ok != last.OK {
				t.Errorf("the device is told %+v", c.steps)
			}
			if text := c.steps[len(c.steps)-1].Detail; c.gateway == nil && !st.Network.Contains(to.Addr()) && (strings.Contains(text, "gw") || strings.Contains(text, "/24")) {
				t.Errorf("the device learns %q", text)
			}
			return nil
		})
	}
	online()
	expect(ssh, "no other device offers")
	online(lan)
	expect(ssh, "not approved")
	must(s.SetRoute("gw", lan, true, "b"))
	expect(ssh, "")
	online()
	expect(ssh, "does not offer it any more")
	online(lan)

	must(s.Restrict(true))
	expect(ssh, "no rule")
	expect(netip.AddrPortFrom(gw.Address, 22), "no rule")
	ports, _ := proto.ParsePorts("udp/22,tcp/80")
	must(s.Allow(Rule{From: "b", To: "192.168.5.0/24", Ports: ports}))
	expect(ssh, "no rule")
	expect(netip.AddrPortFrom(ssh.Addr(), 80), "")
	must(s.Restrict(false))

	expect(netip.AddrPortFrom(gw.Address, 22), "")
	expect(netip.MustParseAddrPort("10.77.9.9:22"), "no device")
	expect(netip.AddrPortFrom(b.Address, 22), "is b")

	clock = clock.Add(time.Hour)
	expect(ssh, "offline since")
	online(lan)
	must(s.Renew("gw", time.Minute, false))
	clock = clock.Add(time.Minute)
	expect(ssh, "its access has expired")
	must(s.Renew("gw", 0, false))
	online(lan)

	c, _ := join(t, s, "c", 3)
	must(s.SetRoute("gw", lan, true, "c"))
	expect(ssh, "open to c, but not to b")
	_ = c
	must(s.Remove("c"))
	expect(ssh, "open to no device")
	if _, err := s.Check("nobody", ssh); err == nil {
		t.Error("checked an unknown device")
	}
}

func TestProbes(t *testing.T) {
	p := &probes{waiting: map[string]*waiting{}}
	to := netip.MustParseAddrPort("192.168.5.10:22")
	w := p.start("gw", to)
	if len(p.exchange("other", []proto.ProbeResult{{ID: w.probe.ID}})) != 0 || len(w.result) != 0 {
		t.Error("another device answered")
	}
	if got := p.exchange("gw", nil); len(got) != 1 || got[0].To != to {
		t.Errorf("the gateway is asked %v", got)
	}
	result := proto.ProbeResult{ID: w.probe.ID, Millis: 3}
	if got := p.exchange("gw", []proto.ProbeResult{result, result}); len(got) != 0 || (<-w.result).Millis != 3 {
		t.Error("the result is lost")
	}
	for range proto.MaxProbes {
		w = p.start("gw", to)
	}
	if p.start("gw", to) != nil {
		t.Error("no limit")
	}
	p.stop(w)
	if p.start("gw", to) == nil {
		t.Error("a finished check still counts")
	}
}
