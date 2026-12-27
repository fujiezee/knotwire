package client

import (
	"io"
	"net/http"
	"net/netip"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/tun/netstack"

	"github.com/fujiezee/knotwire/internal/control"
	"github.com/fujiezee/knotwire/internal/proto"
)

// The rules hold in a real tunnel, over the relay and over a direct path.
func TestAccessRules(t *testing.T) {
	for name, relayOnly := range map[string]bool{"relay": true, "direct": false} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			n := newTestNet(t)
			a, stackA, _, _ := n.device(t, "a", relayOnly)
			b, stackB, _, _ := n.device(t, "b", relayOnly)
			web := func(s *netstack.Net, addr netip.Addr, port uint16) {
				l, err := s.ListenTCPAddrPort(netip.AddrPortFrom(addr, port))
				if err != nil {
					t.Fatal(err)
				}
				go http.Serve(l, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "ok") }))
			}
			web(stackA, a.Address, 80)
			web(stackB, b.Address, 80)
			// One client keeps its connection open, the other opens a new one each time.
			open := http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{DialContext: stackB.DialContext}}
			useOpen := func() bool {
				r, err := open.Get("http://" + a.Address.String())
				if err != nil {
					return false
				}
				defer r.Body.Close()
				_, err = io.Copy(io.Discard, r.Body)
				return err == nil
			}
			reach := func(s *netstack.Net, to netip.Addr) bool { _, err := get(s, to, 5*time.Second); return err == nil }

			wait(t, "the tunnel", useOpen)
			web80, _ := proto.ParsePorts("tcp/80")
			rule := control.Rule{From: "b", To: "a", Ports: web80}
			if err := n.store.Allow(rule); err != nil {
				t.Fatal(err)
			}
			if err := n.store.Restrict(true); err != nil {
				t.Fatal(err)
			}
			wait(t, "the restriction", func() bool { return !reach(stackA, b.Address) })
			wait(t, "the permitted direction", func() bool { return reach(stackB, a.Address) && useOpen() })
			if reach(stackA, b.Address) {
				t.Fatal("the rule works in both directions")
			}
			if err := n.store.Disallow(0, rule); err != nil {
				t.Fatal(err)
			}
			wait(t, "the open connection to end", func() bool { return !useOpen() })
			if reach(stackB, a.Address) {
				t.Fatal("reachable without a rule")
			}
			if err := n.store.Restrict(false); err != nil {
				t.Fatal(err)
			}
			wait(t, "access again", func() bool { return reach(stackA, b.Address) && reach(stackB, a.Address) })
		})
	}
}
