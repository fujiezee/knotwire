package engine

import (
	"encoding/binary"
	"net/netip"
	"os"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/tun"

	"github.com/fujiezee/knotwire/internal/proto"
)

var (
	me    = netip.MustParseAddr("10.77.0.1")
	peerA = netip.MustParseAddr("10.77.0.2")
	peerB = netip.MustParseAddr("10.77.0.3")
)

type fakeTun struct {
	tun.Device
	out chan []byte
	got int
}

func (f *fakeTun) BatchSize() int { return 1 }
func (f *fakeTun) Close() error   { close(f.out); return nil }

func (f *fakeTun) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	b, ok := <-f.out
	if !ok {
		return 0, os.ErrClosed
	}
	sizes[0] = copy(bufs[0][offset:], b)
	return 1, nil
}
func (f *fakeTun) Write(bufs [][]byte, _ int) (int, error) { f.got += len(bufs); return len(bufs), nil }

type rig struct {
	*filter
	t     *testing.T
	dev   *fakeTun
	clock time.Time
}

func newRig(t *testing.T, a proto.Access) *rig {
	r := &rig{t: t, dev: &fakeTun{out: make(chan []byte, 1)}, clock: time.Unix(1e9, 0)}
	r.filter = newFilter(r.dev, me, nil)
	t.Cleanup(func() { r.filter.Close() })
	r.filter.now = func() time.Time { return r.clock }
	r.set(a, nil)
	return r
}

func (r *rig) send(b []byte) {
	r.t.Helper()
	r.dev.out <- b
	if _, err := r.Read([][]byte{make([]byte, 2000)}, []int{0}, 16); err != nil {
		r.t.Fatal(err)
	}
}

func (r *rig) receives(b []byte) bool {
	r.dev.got = 0
	buf := append(make([]byte, 16), b...)
	if n, err := r.Write([][]byte{buf}, 16); n != 1 || err != nil {
		r.t.Fatal(n, err)
	}
	return r.dev.got == 1
}

func (r *rig) expect(want bool, what string, b []byte) {
	r.t.Helper()
	if r.receives(b) != want {
		r.t.Errorf("%s: delivered = %v", what, !want)
	}
}

func ip(protocol byte, src, dst netip.Addr, body []byte) []byte {
	b := make([]byte, 20, 20+len(body))
	b[0], b[9] = 0x45, protocol
	binary.BigEndian.PutUint16(b[2:], uint16(20+len(body)))
	copy(b[12:], src.AsSlice())
	copy(b[16:], dst.AsSlice())
	return append(b, body...)
}

func tcp(src netip.Addr, sp uint16, dst netip.Addr, dp uint16, flags byte) []byte {
	b := make([]byte, 20)
	binary.BigEndian.PutUint16(b, sp)
	binary.BigEndian.PutUint16(b[2:], dp)
	b[13] = flags
	return ip(protoTCP, src, dst, b)
}

func udp(src netip.Addr, sp uint16, dst netip.Addr, dp uint16) []byte {
	b := make([]byte, 8)
	binary.BigEndian.PutUint16(b, sp)
	binary.BigEndian.PutUint16(b[2:], dp)
	return ip(protoUDP, src, dst, b)
}

func ping(src netip.Addr, kind byte) []byte {
	return ip(protoICMP, src, me, []byte{kind, 0, 0, 0, 0, 0, 0, 0})
}

func grant(from netip.Addr, ports string) proto.Access {
	p, err := proto.ParsePorts(ports)
	if err != nil {
		panic(err)
	}
	return proto.Access{Restricted: true, Grants: []proto.Grant{{From: from, Ports: p}}}
}

func TestFilterPorts(t *testing.T) {
	r := newRig(t, grant(peerA, "tcp/22,udp/5000-5010"))
	r.expect(true, "granted TCP", tcp(peerA, 4000, me, 22, syn))
	r.expect(true, "granted UDP", udp(peerA, 4000, me, 5010))
	r.expect(true, "ping", ping(peerA, 8))
	r.expect(false, "other TCP port", tcp(peerA, 4000, me, 80, syn))
	r.expect(false, "UDP on the TCP port", udp(peerA, 4000, me, 22))
	r.expect(false, "port after the range", udp(peerA, 4000, me, 5011))
	r.expect(false, "other device", tcp(peerB, 4000, me, 22, syn))
	r.expect(false, "ping from other device", ping(peerB, 8))
	r.expect(false, "ACK without a connection", tcp(peerA, 4000, me, 80, ack))
	r.expect(false, "SYN+ACK without a connection", tcp(peerA, 4000, me, 80, syn|ack))
	r.expect(false, "other protocol", ip(47, peerA, me, make([]byte, 8)))

	r = newRig(t, grant(peerA, "all"))
	r.expect(true, "any port", tcp(peerA, 1, me, 80, syn))
	r.expect(true, "any protocol", ip(47, peerA, me, make([]byte, 8)))
	r.expect(false, "other device", ip(47, peerB, me, make([]byte, 8)))
}

func TestFilterDefaults(t *testing.T) {
	r := newRig(t, proto.Access{})
	r.expect(true, "unrestricted", tcp(peerA, 1, me, 80, syn))
	elsewhere := netip.MustParseAddr("192.168.1.1")
	r.expect(false, "unrestricted, for a network behind this device", tcp(peerA, 1, elsewhere, 80, syn))
	r = newRig(t, proto.Access{Restricted: true})
	r.expect(false, "restricted without rules", tcp(peerA, 1, me, 80, syn))
	r = newRig(t, grant(peerA, "all"))
	r.expect(false, "granted, for a network behind this device", tcp(peerA, 1, elsewhere, 80, syn))
}

func TestFilterAnswers(t *testing.T) {
	r := newRig(t, proto.Access{Restricted: true})
	r.send(tcp(me, 5000, peerA, 443, syn))
	r.expect(true, "answer", tcp(peerA, 443, me, 5000, syn|ack))
	r.expect(true, "data", tcp(peerA, 443, me, 5000, ack))
	r.expect(false, "new connection over the same ports", tcp(peerA, 443, me, 5000, syn))
	r.expect(false, "other remote port", tcp(peerA, 444, me, 5000, ack))
	r.expect(false, "other device", tcp(peerB, 443, me, 5000, ack))
	r.clock = r.clock.Add(tcpIdle / 2)
	r.expect(true, "quiet connection", tcp(peerA, 443, me, 5000, ack))
	r.clock = r.clock.Add(tcpIdle / 2)
	r.expect(true, "kept open by use", tcp(peerA, 443, me, 5000, ack|fin))
	r.expect(true, "last packets", tcp(peerA, 443, me, 5000, ack))
	r.clock = r.clock.Add(tcpClosing + time.Second)
	r.expect(false, "after closing", tcp(peerA, 443, me, 5000, ack))

	r.expect(false, "UDP before a request", udp(peerA, 53, me, 6000))
	r.send(udp(me, 6000, peerA, 53))
	r.expect(true, "UDP answer", udp(peerA, 53, me, 6000))
	r.clock = r.clock.Add(udpIdle + time.Second)
	r.expect(false, "late UDP answer", udp(peerA, 53, me, 6000))
	r.expect(true, "ping answer", ping(peerA, 0))
}

// Answering a peer must not leave it a way in after its rule is removed.
func TestFilterRevoked(t *testing.T) {
	r := newRig(t, grant(peerA, "all"))
	r.expect(true, "TCP", tcp(peerA, 4000, me, 22, syn))
	r.send(tcp(me, 22, peerA, 4000, syn|ack))
	r.send(tcp(me, 22, peerA, 4000, ack))
	r.expect(true, "UDP", udp(peerA, 4000, me, 53))
	r.send(udp(me, 53, peerA, 4000))
	r.set(proto.Access{Restricted: true}, nil)
	r.expect(false, "TCP after removal", tcp(peerA, 4000, me, 22, ack))
	r.send(tcp(me, 22, peerA, 4000, ack)) // a retransmission
	r.expect(false, "TCP after a retransmission", tcp(peerA, 4000, me, 22, ack))
	r.expect(false, "UDP after removal", udp(peerA, 4000, me, 53))
}

func TestFilterMalformed(t *testing.T) {
	r := newRig(t, proto.Access{})
	good := tcp(peerA, 1, me, 22, syn)
	change := func(f func(b []byte) []byte) []byte { return f(append([]byte(nil), good...)) }
	r.expect(false, "empty", nil)
	r.expect(false, "short header", good[:19])
	r.expect(false, "cut off", good[:39])
	r.expect(false, "IPv6", change(func(b []byte) []byte { b[0] = 0x60; return b }))
	r.expect(false, "with IP options", change(func(b []byte) []byte { b[0] = 0x46; return b }))
	r.expect(false, "length below the header", change(func(b []byte) []byte { b[3] = 10; return b }))
	r.expect(false, "TCP header split up", change(func(b []byte) []byte { b[3] = 28; return b[:28] }))
	r.expect(false, "fragment over the ports", change(func(b []byte) []byte { b[7] = 1; return b }))
	r.expect(true, "later fragment", change(func(b []byte) []byte { b[7] = 10; return b }))
	r.expect(true, "padding", append(good, 0, 0, 0))
}

func TestFilterLimitsMemory(t *testing.T) {
	r := newRig(t, proto.Access{})
	for i := range maxFlows + 100 {
		r.sent(packet{dst: peerA, protocol: protoUDP, srcPort: uint16(i), dstPort: uint16(i >> 16)})
	}
	if len(r.flows) > maxFlows {
		t.Fatal(len(r.flows))
	}
}

func FuzzParse(f *testing.F) {
	f.Add(tcp(peerA, 1, me, 22, syn))
	f.Add(ping(peerA, 8))
	f.Fuzz(func(t *testing.T, b []byte) { parse(b) })
}
