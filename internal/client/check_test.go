package client

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"syscall"
	"testing"

	"github.com/fujiezee/knotwire/internal/control"
	"github.com/fujiezee/knotwire/internal/engine"
	"github.com/fujiezee/knotwire/internal/proto"
)

func TestCheckCommand(t *testing.T) {
	t.Parallel()
	lan := netip.MustParsePrefix("192.168.250.0/24")
	web, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer web.Close()
	n := newTestNet(t)
	n.dial = func(ctx context.Context, network string, to netip.AddrPort) (net.Conn, error) {
		if to.String() != "192.168.250.10:80" {
			return nil, syscall.ECONNREFUSED
		}
		return (&net.Dialer{}).DialContext(ctx, network, web.Addr().String())
	}
	atGw, atLaptop := &choice{}, &choice{}
	atGw.settings.Store(&engine.Settings{Offers: []netip.Prefix{lan}})
	atLaptop.settings.Store(&engine.Settings{AcceptRoutes: true})
	n.choices = map[string]*choice{"gw": atGw, "laptop": atLaptop}
	gw, _, _, _ := n.device(t, "gw", true)
	laptop, stack, trLaptop, _ := n.device(t, "laptop", true)
	wait(t, "the tunnel", func() bool { return trLaptop.Path(key(t, gw)) != "" })
	atGw.settle(t)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	api, err := laptop.API()
	must(err)
	laptop.AcceptRoutes = true
	source := laptop.Address
	around := Around{
		Dial: func(ctx context.Context, to netip.AddrPort) (net.Conn, error) {
			return stack.DialContextTCPAddrPort(ctx, to)
		},
		Local:  func() []netip.Prefix { return nil },
		Source: func(netip.Addr) (netip.Addr, error) { return source, nil },
	}
	// name is the step that must fail; "" means that the connection works.
	expect := func(target, name, detail string) {
		t.Helper()
		var steps []proto.CheckStep
		err := Check(t.Context(), api, laptop, target, around, func(c proto.CheckStep) { steps = append(steps, c) })
		if len(steps) == 0 {
			t.Fatalf("%s: %v", target, err)
		}
		last := steps[len(steps)-1]
		if name == "" && (err != nil || last.Name != "connection") || name != "" && (!errors.Is(err, ErrCheck) || last.OK || last.Name != name) || !strings.Contains(last.Detail, detail) {
			t.Errorf("%s: want %q %q, got %v %+v", target, name, detail, err, steps)
		}
	}
	const target = "192.168.250.10:80"
	expect(target, "network", "check laptop "+target)
	must(n.store.SetRoute("gw", lan, true, "laptop"))
	atGw.settle(t)
	atLaptop.settle(t)
	expect(target, "", "")
	expect("192.168.250.10:81", "gw", "refused")

	laptop.AcceptRoutes = false
	expect(target, "this device", "accept-routes on")
	laptop.AcceptRoutes = true
	source = netip.MustParseAddr("192.168.1.9")
	expect(target, "this device", "192.168.1.9")
	source = laptop.Address
	around.Local = func() []netip.Prefix { return []netip.Prefix{netip.MustParsePrefix("192.168.250.7/24")} }
	expect(target, "this device", "itself")
	around.Local = func() []netip.Prefix { return nil }

	expect("gw:80", "connection", "refused")
	must(n.store.Restrict(true))
	must(n.store.Allow(control.Rule{From: "laptop", To: "gw", Ports: []proto.Ports{{Protocol: "tcp", First: 22, Last: 22}}}))
	expect("gw.knotwire.internal:80", "access rules", "tcp/80")
	expect(target, "access rules", "tcp/80")

	for _, bad := range []string{"gw", "gw:0", "nobody:80", "[::1]:80"} {
		if err := Check(t.Context(), api, laptop, bad, around, func(proto.CheckStep) {}); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}
