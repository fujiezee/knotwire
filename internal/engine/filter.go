package engine

import (
	"encoding/binary"
	"net/netip"
	"sync"
	"time"

	"golang.zx2c4.com/wireguard/tun"

	"github.com/fujiezee/knotwire/internal/proto"
)

const (
	protoICMP = 1
	protoTCP  = 6
	protoUDP  = 17

	tcpIdle    = 12 * time.Hour
	tcpClosing = 2 * time.Minute
	udpIdle    = 3 * time.Minute
	sweepEvery = time.Minute
	maxFlows   = 1 << 16
)

// flow is a connection this device opened.
type flow struct {
	protocol   uint8
	remote     netip.Addr
	localPort  uint16
	remotePort uint16
}

type packet struct {
	src, dst         netip.Addr
	protocol         uint8
	srcPort, dstPort uint16
	flags            uint8 // TCP
	icmp             uint8 // ICMP type
	fragment         bool  // a later fragment, which has no ports
}

// filter decides which packets from peers reach this device. WireGuard has already checked
// that the source address belongs to the sender.
type filter struct {
	tun.Device
	self netip.Addr

	mu        sync.Mutex
	access    proto.Access
	grants    map[netip.Addr][]proto.Grant
	flows     map[flow]time.Time // when each expires
	nextSweep time.Time
	now       func() time.Time
}

func newFilter(t tun.Device, self netip.Addr) *filter {
	return &filter{Device: t, self: self, flows: map[flow]time.Time{}, now: time.Now}
}

func (f *filter) set(a proto.Access) {
	grants := map[netip.Addr][]proto.Grant{}
	for _, g := range a.Grants {
		grants[g.From] = append(grants[g.From], g)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.access, f.grants = a, grants
}

// Read passes on packets from this device and remembers the connections it opens.
func (f *filter) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	n, err := f.Device.Read(bufs, sizes, offset)
	f.mu.Lock()
	defer f.mu.Unlock()
	for i := range n {
		if p, ok := parse(bufs[i][offset : offset+sizes[i]]); ok {
			f.sent(p)
		}
	}
	return n, err
}

// Write delivers the permitted packets from peers and drops the rest.
func (f *filter) Write(bufs [][]byte, offset int) (int, error) {
	n := len(bufs)
	keep := bufs[:0]
	f.mu.Lock()
	for _, b := range bufs {
		if p, ok := parse(b[offset:]); ok && f.accepts(p) {
			keep = append(keep, b)
		}
	}
	f.mu.Unlock()
	if len(keep) == 0 {
		return n, nil
	}
	_, err := f.Device.Write(keep, offset)
	return n, err
}

// parse reads an IPv4 packet. Anything malformed or unusual is refused.
func parse(b []byte) (p packet, ok bool) {
	const header = 20
	if len(b) < header || b[0] != 0x45 { // IPv4 without options
		return p, false
	}
	total := int(binary.BigEndian.Uint16(b[2:]))
	if total < header || total > len(b) {
		return p, false
	}
	p.src, p.dst = netip.AddrFrom4([4]byte(b[12:16])), netip.AddrFrom4([4]byte(b[16:20]))
	p.protocol = b[9]
	body := b[header:total]
	if at := int(binary.BigEndian.Uint16(b[6:])&0x1fff) * 8; at > 0 {
		p.fragment = true
		// An early fragment could overwrite the ports of the first one.
		return p, at >= 80
	}
	switch p.protocol {
	case protoTCP:
		if len(body) < 20 {
			return p, false
		}
		p.flags = body[13]
	case protoUDP, protoICMP:
		if len(body) < 8 {
			return p, false
		}
		p.icmp = body[0]
	default:
		return p, true
	}
	if p.protocol != protoICMP {
		p.srcPort, p.dstPort = binary.BigEndian.Uint16(body), binary.BigEndian.Uint16(body[2:])
	}
	return p, true
}

const (
	fin = 1 << 0
	syn = 1 << 1
	rst = 1 << 2
	ack = 1 << 4
)

func (f *filter) sent(p packet) {
	if p.fragment || p.protocol != protoTCP && p.protocol != protoUDP {
		return
	}
	k := flow{p.protocol, p.dst, p.srcPort, p.dstPort}
	if f.refresh(k, p.flags) {
		return
	}
	// Answers to a peer's connection must not count as opening one. Otherwise that peer
	// could keep the connection after its permission ends.
	if p.protocol == protoTCP && p.flags&(syn|ack) != syn ||
		p.protocol == protoUDP && f.granted(packet{src: p.dst, protocol: p.protocol, dstPort: p.srcPort}) {
		return
	}
	now := f.now()
	if now.After(f.nextSweep) || len(f.flows) >= maxFlows {
		f.nextSweep = now.Add(sweepEvery)
		for k, end := range f.flows {
			if now.After(end) {
				delete(f.flows, k)
			}
		}
		for k := range f.flows {
			if len(f.flows) < maxFlows {
				break
			}
			delete(f.flows, k)
		}
	}
	f.flows[k] = now.Add(idle(p.protocol))
}

func idle(protocol uint8) time.Duration {
	if protocol == protoTCP {
		return tcpIdle
	}
	return udpIdle
}

// refresh reports whether the flow is open, and keeps it open.
func (f *filter) refresh(k flow, flags uint8) bool {
	end, ok := f.flows[k]
	now := f.now()
	if !ok || now.After(end) {
		return false
	}
	keep := idle(k.protocol)
	if k.protocol == protoTCP {
		switch {
		case flags&(fin|rst) != 0:
			f.flows[k] = now.Add(tcpClosing)
			return true
		case flags&(syn|ack) != syn && end.Sub(now) <= tcpClosing:
			return true // closing; only a new SYN opens it again
		}
	}
	f.flows[k] = now.Add(keep)
	return true
}

func (f *filter) accepts(p packet) bool {
	// Never act as a router: the packet could reach networks behind this device.
	if p.dst != f.self {
		return false
	}
	if !f.access.Restricted || p.fragment || f.granted(p) {
		return true
	}
	switch p.protocol {
	case protoTCP:
		// A lone SYN opens a connection, so it is never an answer.
		return p.flags&(syn|ack) != syn && f.refresh(flow{p.protocol, p.src, p.dstPort, p.srcPort}, p.flags)
	case protoUDP:
		return f.refresh(flow{p.protocol, p.src, p.dstPort, p.srcPort}, 0)
	case protoICMP:
		switch p.icmp {
		case 0, 3, 11: // ping answers and errors
			return true
		case 8: // ping works between devices that have any rule
			return len(f.grants[p.src]) > 0
		}
	}
	return false
}

func (f *filter) granted(p packet) bool {
	name := map[uint8]string{protoTCP: "tcp", protoUDP: "udp"}[p.protocol]
	for _, g := range f.grants[p.src] {
		if len(g.Ports) == 0 {
			return true
		}
		for _, r := range g.Ports {
			if r.Protocol == name && r.First <= p.dstPort && p.dstPort <= r.Last {
				return true
			}
		}
	}
	return false
}
