package engine

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"golang.zx2c4.com/wireguard/tun/netstack"

	"github.com/fujiezee/knotwire/internal/proto"
)

func TestApplyIgnoresHostilePeers(t *testing.T) {
	self, network := netip.MustParseAddr("10.77.0.1"), netip.MustParsePrefix("10.77.0.0/16")
	tn, _, err := netstack.CreateNetTUN([]netip.Addr{self}, nil, MTU)
	if err != nil {
		t.Fatal(err)
	}
	key := func() *ecdh.PrivateKey { k, _ := ecdh.X25519().GenerateKey(rand.Reader); return k }
	pub := func() string { return base64.StdEncoding.EncodeToString(key().PublicKey().Bytes()) }
	e, err := New(tn, base64.StdEncoding.EncodeToString(key().Bytes()), 0, network, self)
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	good := proto.Peer{Name: "good", PublicKey: pub(), Address: netip.MustParseAddr("10.77.0.2")}
	list := []proto.Peer{
		good,
		{Name: "same-address", PublicKey: pub(), Address: good.Address},
		{Name: "my-address", PublicKey: pub(), Address: self},
		{Name: "outside", PublicKey: pub(), Address: netip.MustParseAddr("8.8.8.8")},
		{Name: "no-address", PublicKey: pub()},
		{Name: "bad-key", PublicKey: "x\nallowed_ip=0.0.0.0/0", Address: netip.MustParseAddr("10.77.0.9")},
	}
	allowed := func() (out []string) {
		e.each(func(_, k, v string) {
			if k == "allowed_ip" {
				out = append(out, v)
			}
		})
		return out
	}
	for range 2 { // the second pass must change nothing
		if err := e.Apply(list); err != nil {
			t.Fatal(err)
		}
		if got := allowed(); !slices.Equal(got, []string{"10.77.0.2/32"}) {
			t.Fatalf("allowed: %s", strings.Join(got, " "))
		}
	}
	field := func(name string) (out string) {
		e.each(func(_, k, v string) {
			if k == name {
				out = v
			}
		})
		return out
	}
	if got := field("persistent_keepalive_interval"); got != "0" {
		t.Fatalf("keepalive %s before the peer has an endpoint", got)
	}
	good.Endpoints = []netip.AddrPort{netip.MustParseAddrPort("127.0.0.1:9")}
	e.Apply([]proto.Peer{good})
	if ep, ka := field("endpoint"), field("persistent_keepalive_interval"); ep != "127.0.0.1:9" || ka != "25" {
		t.Fatalf("endpoint %q, keepalive %s", ep, ka)
	}
	good.Address = netip.MustParseAddr("10.77.0.3")
	e.Apply([]proto.Peer{good})
	e.Apply([]proto.Peer{good})
	if got := allowed(); !slices.Equal(got, []string{"10.77.0.3/32"}) {
		t.Fatalf("after move: %v", got)
	}
	e.Apply(nil)
	if got := allowed(); got != nil {
		t.Fatalf("after removal: %v", got)
	}
}

func TestOrder(t *testing.T) {
	ap := netip.MustParseAddrPort
	got := order([]netip.AddrPort{ap("172.16.0.9:1"), ap("10.77.0.5:1"), ap("0.0.0.0:1"), ap("192.168.1.4:0"), ap("192.168.1.4:1"), {}},
		netip.MustParsePrefix("10.77.0.0/16"), []netip.Prefix{netip.MustParsePrefix("192.168.1.7/24")})
	if want := []netip.AddrPort{ap("192.168.1.4:1"), ap("172.16.0.9:1")}; !slices.Equal(got, want) {
		t.Fatalf("got %v", got)
	}
}
