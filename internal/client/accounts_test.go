package client

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"github.com/fujiezee/knotwire/internal/control"
	"github.com/fujiezee/knotwire/internal/proto"
	"github.com/fujiezee/knotwire/internal/relay"
)

// A device that knows another account's public key still cannot reach it through the relay.
func TestRelayBetweenAccounts(t *testing.T) {
	t.Parallel()
	n := newTestNet(t)
	other, err := control.AddAccount(n.dir, "studio", netip.MustParsePrefix("10.77.0.0/16"))
	if err != nil {
		t.Fatal(err)
	}
	got := make(chan string, 100)
	connect := func(s *control.Store, name string) (*relay.Client, relay.Key) {
		t.Helper()
		secret, err := s.AddJoinKey(time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		k, err := proto.EncodeJoinKey(secret, n.fp)
		if err != nil {
			t.Fatal(err)
		}
		st, err := Join(t.Context(), t.TempDir()+"/device.json", n.addr, name, k)
		if err != nil {
			t.Fatal(err)
		}
		api, err := st.API()
		if err != nil {
			t.Fatal(err)
		}
		c := relay.NewClient(api.DialRelay, func(_ relay.Key, data []byte) { got <- name + " " + string(data) })
		ctx, cancel := context.WithCancel(context.Background())
		t.Cleanup(cancel)
		go c.Run(ctx)
		wait(t, "the relay", c.Connected)
		return c, relay.Key(key(t, st))
	}
	a, _ := connect(n.store, "a")
	_, neighbour := connect(n.store, "b")
	_, stranger := connect(other, "c")
	for range 20 {
		a.Send(stranger, []byte("hello"))
	}
	a.Send(neighbour, []byte("hello"))
	if m := <-got; m != "b hello" {
		t.Fatalf("got %q", m)
	}
	select {
	case m := <-got:
		t.Fatalf("got %q", m)
	case <-time.After(500 * time.Millisecond):
	}
}
