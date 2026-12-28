package client

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fujiezee/knotwire/internal/control"
	"github.com/fujiezee/knotwire/internal/engine"
	"github.com/fujiezee/knotwire/internal/proto"
)

// A machine that knows nothing about Knotwire is reached through a gateway.
func TestSubnetRoute(t *testing.T) {
	t.Parallel()
	lan := netip.MustParsePrefix("192.168.250.0/24")
	machine := netip.MustParseAddr("192.168.250.10")
	// A few packets. More takes too long with -race; test/nat.sh covers large transfers.
	page := strings.Repeat("behind the gateway ", 300)

	web, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer web.Close()
	go http.Serve(web, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, page) }))
	echo, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echo.Close()
	go func() {
		b := make([]byte, 2000)
		for {
			n, from, err := echo.ReadFrom(b)
			if err != nil {
				return
			}
			echo.WriteTo(b[:n], from)
		}
	}()

	n := newTestNet(t)
	var dialed atomic.Int32
	n.dial = func(ctx context.Context, network string, to netip.AddrPort) (net.Conn, error) {
		dialed.Add(1)
		real := map[string]string{"tcp 192.168.250.10:80": web.Addr().String(), "udp 192.168.250.10:7": echo.LocalAddr().String()}
		return (&net.Dialer{}).DialContext(ctx, network, real[network+" "+to.String()])
	}
	atGw, atLaptop := &choice{}, &choice{}
	atGw.settings.Store(&engine.Settings{})
	atLaptop.settings.Store(&engine.Settings{})
	n.choices = map[string]*choice{"gw": atGw, "laptop": atLaptop}
	gw, _, _, _ := n.device(t, "gw", true)
	_, stack, trLaptop, _ := n.device(t, "laptop", true)
	wait(t, "the tunnel", func() bool { return trLaptop.Path(key(t, gw)) != "" })

	try := func(a netip.Addr, timeout time.Duration) bool {
		got, err := get(stack, a, timeout)
		return err == nil && got == page
	}
	reach := func(a netip.Addr) bool { return try(a, 5*time.Second) }
	// With -race on a busy machine, one page can take longer than 5 seconds.
	arrives := func() bool { return try(machine, 20*time.Second) }
	closed := func(stage string) {
		t.Helper()
		atGw.settle(t)
		atLaptop.settle(t)
		if reach(machine) || dialed.Load() != 0 {
			t.Fatalf("reachable %s", stage)
		}
	}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	// Each of the three sides has to agree.
	atLaptop.set(t, engine.Settings{AcceptRoutes: true})
	closed("without an offer")
	if err := n.store.SetRoute("gw", lan, true); err == nil {
		t.Fatal("approved a network that is not offered")
	}
	atGw.set(t, engine.Settings{Offers: []netip.Prefix{lan}})
	closed("without approval")
	atLaptop.set(t, engine.Settings{})
	must(n.store.SetRoute("gw", lan, true))
	closed("without accepting")
	atLaptop.set(t, engine.Settings{AcceptRoutes: true})
	wait(t, "the machine", arrives)

	udp := func() bool {
		c, err := stack.DialUDPAddrPort(netip.AddrPort{}, netip.AddrPortFrom(machine, 7))
		if err != nil {
			return false
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(5 * time.Second))
		c.Write([]byte("hello"))
		b := make([]byte, 100)
		n, err := c.Read(b)
		return err == nil && string(b[:n]) == "hello"
	}
	if !udp() {
		t.Fatal("no UDP answer")
	}
	if _, err := get(stack, netip.MustParseAddr("192.168.250.11"), 8*time.Second); err == nil || !strings.Contains(err.Error(), "refused") {
		t.Fatalf("a refused connection was reported as %v", err)
	}
	if reach(gw.Address) {
		t.Fatal("the gateway itself answered")
	}

	// Rules hold per address and port.
	must(n.store.Restrict(true))
	wait(t, "the restriction", func() bool { return !reach(machine) })
	web80, _ := proto.ParsePorts("tcp/80")
	rule := control.Rule{From: "laptop", To: "192.168.250.10/32", Ports: web80}
	must(n.store.Allow(rule))
	wait(t, "the permitted port", arrives)
	if udp() {
		t.Fatal("UDP works without a rule")
	}
	open := http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{DialContext: stack.DialContext}}
	useOpen := func() bool {
		r, err := open.Get("http://" + machine.String())
		if err != nil {
			return false
		}
		defer r.Body.Close()
		_, err = io.Copy(io.Discard, r.Body)
		return err == nil
	}
	wait(t, "a connection to keep open", useOpen)
	must(n.store.Disallow(0, rule))
	wait(t, "the open connection to end", func() bool { return !useOpen() })

	must(n.store.Restrict(false))
	wait(t, "the machine again", arrives)
	must(n.store.SetRoute("gw", lan, false))
	wait(t, "the route to end", func() bool { return !reach(machine) })
}
