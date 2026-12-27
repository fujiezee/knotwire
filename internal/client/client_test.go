package client

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/tun/netstack"

	"github.com/fujiezee/knotwire/internal/control"
	"github.com/fujiezee/knotwire/internal/engine"
	"github.com/fujiezee/knotwire/internal/proto"
)

type testNet struct {
	store *control.Store
	addr  string
	fp    [32]byte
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
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := control.NewHTTPServer(s, cert)
	go srv.ServeTLS(l, "", "")
	t.Cleanup(func() { srv.Close() })
	return &testNet{s, l.Addr().String(), fp}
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
func (n *testNet) device(t *testing.T, name string) (*State, *netstack.Net, <-chan error) {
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
	e, err := engine.New(tn, s.PrivateKey, 0, s.Network, s.Address)
	if err != nil {
		t.Fatal(err)
	}
	api, err := s.API()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- Run(ctx, api, e, 50*time.Millisecond, func() []netip.AddrPort {
			return []netip.AddrPort{netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), e.Port())}
		})
	}()
	t.Cleanup(func() { cancel(); e.Close() })
	return s, stack, done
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
	n := newTestNet(t)
	a, stackA, _ := n.device(t, "a")
	b, stackB, doneB := n.device(t, "b")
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
