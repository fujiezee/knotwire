package client

import (
	"context"
	"crypto/ecdh"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/tun/netstack"

	"github.com/fujiezee/knotwire/internal/control"
	"github.com/fujiezee/knotwire/internal/engine"
	"github.com/fujiezee/knotwire/internal/forward"
	"github.com/fujiezee/knotwire/internal/proto"
	"github.com/fujiezee/knotwire/internal/stun"
	"github.com/fujiezee/knotwire/internal/transport"
)

type testNet struct {
	dir   string
	store *control.Store
	addr  string
	fp    [32]byte

	dial    forward.Dial
	choices map[string]*choice
}

// choice holds the settings of one device, and counts how often it read them.
type choice struct {
	settings atomic.Pointer[engine.Settings]
	reads    atomic.Int64
}

// set changes a device's settings and waits until they are in effect.
func (c *choice) set(t *testing.T, s engine.Settings) {
	t.Helper()
	c.settings.Store(&s)
	c.settle(t)
}

// settle waits until the device has completed a full round with the server.
func (c *choice) settle(t *testing.T) {
	t.Helper()
	from := c.reads.Load()
	wait(t, "the device to sync", func() bool { return c.reads.Load() >= from+3 })
}

func newTestNet(t *testing.T) *testNet {
	t.Helper()
	dir := t.TempDir()
	s, err := control.Init(dir, netip.MustParsePrefix("10.77.0.0/16"))
	if err != nil {
		t.Fatal(err)
	}
	cert, fp, err := control.Certificate(dir)
	if err != nil {
		t.Fatal(err)
	}
	l, u := listen(t)
	go stun.Serve(u)
	t.Cleanup(func() { u.Close() })
	srv := control.NewHTTPServer(dir, cert)
	go srv.ServeTLS(l, "", "")
	t.Cleanup(func() { srv.Close(); control.Stop(srv.Handler) })
	return &testNet{dir: dir, store: s, addr: l.Addr().String(), fp: fp}
}

// listen opens the same port for TCP and UDP. A port that is free for one may be in use for the other.
func listen(t *testing.T) (net.Listener, *net.UDPConn) {
	t.Helper()
	var last error
	for range 20 {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		u, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(l.Addr().(*net.TCPAddr).AddrPort()))
		if err == nil {
			return l, u
		}
		l.Close()
		last = err
	}
	t.Fatal(last)
	return nil, nil
}

func (n *testNet) key(t *testing.T) string {
	t.Helper()
	secret, err := n.store.AddJoinKey(time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	k, err := proto.EncodeJoinKey(secret, n.fp)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// device joins and runs a tunnel on a userspace network stack, so no root is needed.
func (n *testNet) device(t *testing.T, name string, relayOnly bool) (*State, *netstack.Net, *transport.Transport, <-chan error) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "device.json")
	if _, err := Join(t.Context(), path, n.addr, name, n.key(t)); err != nil {
		t.Fatal(err)
	}
	s, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	tn, stack, err := netstack.CreateNetTUN([]netip.Addr{s.Address}, nil, engine.MTU)
	if err != nil {
		t.Fatal(err)
	}
	api, err := s.API()
	if err != nil {
		t.Fatal(err)
	}
	e, err := engine.New(tn, s.PrivateKey, 0, s.Network, s.Address, engine.Options{
		Transport:  transport.Config{Server: api.Host(), DialRelay: api.DialRelay, RelayOnly: relayOnly},
		ServerAddr: api.Addr,
		Dial:       n.dial,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- Run(ctx, api, e, 50*time.Millisecond, func() engine.Settings {
			if c := n.choices[name]; c != nil {
				c.reads.Add(1)
				return *c.settings.Load()
			}
			return engine.Settings{}
		})
	}()
	t.Cleanup(func() { cancel(); e.Close() })
	return s, stack, e.Transport(), done
}

func get(stack *netstack.Net, addr netip.Addr, timeout time.Duration) (string, error) {
	c := http.Client{Timeout: timeout, Transport: &http.Transport{DialContext: stack.DialContext, DisableKeepAlives: true}}
	r, err := c.Get("http://" + netip.AddrPortFrom(addr, 80).String())
	if err != nil {
		return "", err
	}
	defer r.Body.Close()
	b, err := io.ReadAll(r.Body)
	return string(b), err
}

func TestTunnelAndRemoval(t *testing.T) {
	t.Parallel()
	n := newTestNet(t)
	a, stackA, trA, _ := n.device(t, "a", false)
	b, stackB, trB, doneB := n.device(t, "b", false)
	if a.Address == b.Address {
		t.Fatal("both devices got the same address")
	}
	// Larger than the MTU, so it also covers packets being split.
	page := strings.Repeat("knotwire ", 20000)
	l, err := stackA.ListenTCPAddrPort(netip.AddrPortFrom(a.Address, 80))
	if err != nil {
		t.Fatal(err)
	}
	go http.Serve(l, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, page) }))

	if got, err := get(stackB, a.Address, 20*time.Second); err != nil || got != page {
		t.Fatalf("through the tunnel: %d bytes, %v", len(got), err)
	}

	wait(t, "a direct path", func() bool { return isDirect(trB.Path(key(t, a))) && isDirect(trA.Path(key(t, b))) })
	wait(t, "a public address", func() bool { return len(trA.Public()) == 1 })

	if err := n.store.Remove("b"); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-doneB:
		if !errors.Is(err, ErrRejected) {
			t.Fatalf("removed device stopped with %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("removed device kept running")
	}
	time.Sleep(300 * time.Millisecond) // a syncs several times
	if _, err := get(stackB, a.Address, 2*time.Second); err == nil {
		t.Fatal("removed device can still reach the network")
	}
}

func TestJoinRefusesWrongServer(t *testing.T) {
	real, fake := newTestNet(t), newTestNet(t)
	_, err := Join(t.Context(), filepath.Join(t.TempDir(), "d.json"), fake.addr, "x", real.key(t))
	if err == nil || !strings.Contains(err.Error(), "certificate") {
		t.Fatalf("got %v", err)
	}
}

// One TCP connection must survive every change of path.
func TestSwitchBetweenRelayAndDirect(t *testing.T) {
	t.Parallel()
	n := newTestNet(t)
	a, stackA, trA, _ := n.device(t, "a", true)
	b, stackB, trB, _ := n.device(t, "b", true)
	l, err := stackA.ListenTCPAddrPort(netip.AddrPortFrom(a.Address, 7))
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		if c, err := l.Accept(); err == nil {
			io.Copy(c, c)
		}
	}()
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	c, err := stackB.DialContextTCPAddrPort(ctx, netip.AddrPortFrom(a.Address, 7))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	echo := func(stage string) {
		t.Helper()
		want := []byte(strings.Repeat(stage+" ", 5000))
		c.SetDeadline(time.Now().Add(15 * time.Second))
		go c.Write(want)
		got := make([]byte, len(want))
		if _, err := io.ReadFull(c, got); err != nil || string(got) != string(want) {
			t.Fatalf("%s: %v", stage, err)
		}
	}
	paths := func() (string, string) { return trA.Path(key(t, b)), trB.Path(key(t, a)) }

	echo("relay")
	if x, y := paths(); x != "relay" || y != "relay" {
		t.Fatalf("paths %q %q", x, y)
	}
	trA.SetRelayOnly(false)
	trB.SetRelayOnly(false)
	wait(t, "a direct path", func() bool { x, y := paths(); return isDirect(x) && isDirect(y) })
	echo("direct")
	// Only one side loses direct paths; the other must notice by itself.
	trA.SetRelayOnly(true)
	wait(t, "the relay again", func() bool { x, y := paths(); return x == "relay" && y == "relay" })
	echo("relay again")
}

func isDirect(p string) bool { return p != "" && p != "relay" }

func key(t *testing.T, s *State) transport.Key {
	t.Helper()
	b, _ := base64.StdEncoding.DecodeString(s.PrivateKey)
	k, err := ecdh.X25519().NewPrivateKey(b)
	if err != nil {
		t.Fatal(err)
	}
	return transport.Key(k.PublicKey().Bytes())
}

func wait(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(time.Minute); !ok(); time.Sleep(20 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("timeout waiting for " + what)
		}
	}
}
