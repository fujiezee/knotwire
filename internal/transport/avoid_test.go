package transport

import (
	"crypto/ecdh"
	"crypto/rand"
	"net/netip"
	"testing"
	"time"
)

func TestAvoid(t *testing.T) {
	key, _ := ecdh.X25519().GenerateKey(rand.Reader)
	other, _ := ecdh.X25519().GenerateKey(rand.Reader)
	tr := New(key, Config{})
	defer tr.Stop()
	k := Key(other.PublicKey().Bytes())
	inside, outside := netip.MustParseAddrPort("192.168.5.3:1"), netip.MustParseAddrPort("203.0.113.1:1")
	list := map[Key][]netip.AddrPort{k: {inside, outside}}
	tr.SetPeers(list)
	p := tr.peers[k]
	p.best = p.paths[0]
	p.best.lastPong = time.Now()
	if tr.Path(k) != inside.String() {
		t.Fatal(tr.Path(k))
	}
	tr.SetAvoid([]netip.Prefix{netip.MustParsePrefix("192.168.5.0/24")})
	tr.SetPeers(list)
	if tr.Path(k) != "" || len(p.paths) != 1 || p.paths[0].addr != outside || tr.addPath(p, inside, true) != nil {
		t.Fatalf("still uses %v", inside)
	}
}
