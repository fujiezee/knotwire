package engine

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"os"
	"slices"
	"sync"
	"time"

	"golang.zx2c4.com/wireguard/tun"

	"github.com/fujiezee/knotwire/internal/forward"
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

// filter decides which packets from peers reach this device or a network behind it.
// WireGuard has already checked that the source address belongs to the sender.
type filter struct {
	tun.Device
	self netip.Addr
	dial forward.Dial

	fromDevice chan *batch // filled by readDevice
	fromFwd    chan *batch // filled by readForwarder
	free       chan *batch // emptied batches going back to readDevice
	freeFwd    chan *batch
	closed     chan struct{}
	closeOnce  sync.Once

	mu        sync.Mutex
	access    proto.Access
	grants    map[netip.Addr][]proto.Grant
	routes    []netip.Prefix                // networks this device forwards to
	limits    map[netip.Prefix][]netip.Addr // the only devices that may use a route
	fwd       *forward.Forwarder            // started with the first route
	flows     map[flow]time.Time            // when each expires
	nextSweep time.Time
	now       func() time.Time
}

// batch holds packets on their way to WireGuard.
type batch struct {
	bufs  [][]byte
	sizes []int
	n     int
	err   error
}

// headroom is space that a device may need in front of a packet.
const headroom = 16

func newBatch(n int) *batch {
	b := &batch{bufs: make([][]byte, n), sizes: make([]int, n)}
	for i := range b.bufs {
		b.bufs[i] = make([]byte, headroom+maxPacket)
	}
	return b
}

// maxPacket is well above the MTU, which limits what a device can send.
const maxPacket = 4096

func newFilter(t tun.Device, self netip.Addr, dial forward.Dial) *filter {
	f := &filter{
		Device: t, self: self, dial: dial, flows: map[flow]time.Time{}, now: time.Now,
		fromDevice: make(chan *batch), fromFwd: make(chan *batch),
		free: make(chan *batch, 2), freeFwd: make(chan *batch, 2), closed: make(chan struct{}),
	}
	for range 2 {
		f.free <- newBatch(t.BatchSize())
		f.freeFwd <- newBatch(1)
	}
	go f.readDevice()
	return f
}

func (f *filter) Close() error {
	err := f.Device.Close()
	f.closeOnce.Do(func() {
		close(f.closed)
		f.mu.Lock()
		defer f.mu.Unlock()
		if f.fwd != nil {
			f.fwd.Close()
		}
	})
	return err
}

func (f *filter) set(a proto.Access, routes []netip.Prefix, limits ...proto.RouteLimit) error {
	grants := map[netip.Addr][]proto.Grant{}
	for _, g := range a.Grants {
		grants[g.From] = append(grants[g.From], g)
	}
	only := map[netip.Prefix][]netip.Addr{}
	for _, l := range limits {
		only[l.Network] = l.From
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.access, f.grants, f.routes, f.limits = a, grants, nil, only
	if len(routes) > 0 && f.fwd == nil {
		select {
		case <-f.closed:
			return nil
		default:
		}
		fwd, err := forward.New(MTU, f.dial)
		if err != nil {
			return err
		}
		f.fwd = fwd
		go f.readForwarder(fwd)
	}
	f.routes = routes
	return nil
}

func (f *filter) readDevice() {
	for {
		var b *batch
		select {
		case b = <-f.free:
		case <-f.closed:
			return
		}
		b.n, b.err = f.Device.Read(b.bufs, b.sizes, headroom)
		stop := b.err != nil && !errors.Is(b.err, tun.ErrTooManySegments)
		select {
		case f.fromDevice <- b:
		case <-f.closed:
			return
		}
		if stop {
			return
		}
	}
}

func (f *filter) readForwarder(fwd *forward.Forwarder) {
	for {
		var b *batch
		select {
		case b = <-f.freeFwd:
		case <-f.closed:
			return
		}
		if b.sizes[0] = fwd.Out(b.bufs[0][headroom:]); b.sizes[0] == 0 {
			return
		}
		b.n = 1
		select {
		case f.fromFwd <- b:
		case <-f.closed:
			return
		}
	}
}

// Read returns packets from this device, and from the networks behind it. It remembers the
// connections that this device opens.
func (f *filter) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	var b *batch
	select {
	case b = <-f.fromDevice:
		defer func() { f.free <- b }()
		f.mu.Lock()
		for i := range b.n {
			if p, ok := parse(b.bufs[i][headroom : headroom+b.sizes[i]]); ok {
				f.sent(p)
			}
		}
		f.mu.Unlock()
	case b = <-f.fromFwd:
		defer func() { f.freeFwd <- b }()
	case <-f.closed:
		return 0, os.ErrClosed
	}
	for i := range b.n {
		sizes[i] = copy(bufs[i][offset:], b.bufs[i][headroom:headroom+b.sizes[i]])
	}
	return b.n, b.err
}

// Write delivers the permitted packets from peers and drops the rest.
func (f *filter) Write(bufs [][]byte, offset int) (int, error) {
	n := len(bufs)
	keep := bufs[:0]
	var onward [][]byte
	f.mu.Lock()
	for _, b := range bufs {
		p, ok := parse(b[offset:])
		switch {
		case !ok:
		case p.dst != f.self:
			if f.forwards(p) {
				onward = append(onward, b[offset:])
			}
		case f.accepts(p):
			keep = append(keep, b)
		}
	}
	fwd := f.fwd
	f.mu.Unlock()
	for _, b := range onward {
		fwd.In(b)
	}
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
		p.protocol == protoUDP && f.granted(packet{src: p.dst, dst: f.self, protocol: p.protocol, dstPort: p.srcPort}) {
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

// forwards decides about packets for other addresses. Only connections from peers go through,
// never answers: a network behind this device cannot open connections to peers.
func (f *filter) forwards(p packet) bool {
	if !slices.ContainsFunc(f.routes, func(r netip.Prefix) bool {
		from, limited := f.limits[r]
		return r.Contains(p.dst) && (!limited || slices.Contains(from, p.src))
	}) {
		return false
	}
	switch p.protocol {
	case protoTCP, protoUDP:
		return !f.access.Restricted || p.fragment || f.granted(p)
	case protoICMP: // ping works for addresses that have any rule
		return !p.fragment && p.icmp == 8 && (!f.access.Restricted ||
			slices.ContainsFunc(f.grants[p.src], func(g proto.Grant) bool { return g.To.IsValid() && g.To.Contains(p.dst) }))
	}
	return false
}

// forwardsTo reports whether a is on a network this device forwards to.
func (f *filter) forwardsTo(a netip.Addr) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.ContainsFunc(f.routes, func(r netip.Prefix) bool { return r.Contains(a) })
}

func (f *filter) accepts(p packet) bool {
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
			return slices.ContainsFunc(f.grants[p.src], func(g proto.Grant) bool { return !g.To.IsValid() })
		}
	}
	return false
}

func (f *filter) granted(p packet) bool {
	name := map[uint8]string{protoTCP: "tcp", protoUDP: "udp"}[p.protocol]
	for _, g := range f.grants[p.src] {
		if g.To.IsValid() != (p.dst != f.self) || g.To.IsValid() && !g.To.Contains(p.dst) {
			continue
		}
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
