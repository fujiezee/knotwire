package stun

import (
	"net/netip"
	"testing"
)

func TestRoundTrip(t *testing.T) {
	for _, a := range []string{"203.0.113.9:54321", "[2001:db8::7]:443", "[::ffff:192.0.2.1]:1"} {
		_, id := Request()
		want := netip.MustParseAddrPort(a)
		want = netip.AddrPortFrom(want.Addr().Unmap(), want.Port())
		gotID, got, ok := ParseResponse(response(id, netip.MustParseAddrPort(a)))
		if !ok || gotID != id || got != want {
			t.Errorf("%s: got %v %v", a, got, ok)
		}
	}
}

func FuzzParse(f *testing.F) {
	req, id := Request()
	f.Add(req)
	f.Add(response(id, netip.MustParseAddrPort("203.0.113.9:1")))
	f.Fuzz(func(t *testing.T, b []byte) {
		ParseResponse(b)
		parse(b, bindingReq)
	})
}

func TestIsNotWireGuard(t *testing.T) {
	b := make([]byte, 148)
	for kind := byte(1); kind <= 4; kind++ {
		copy(b, []byte{kind, 0, 0, 0, 0x21, 0x12, 0xA4, 0x42}) // a sender index equal to the cookie
		if Is(b) {
			t.Errorf("WireGuard type %d taken for STUN", kind)
		}
	}
}
