// Package transport carries WireGuard packets over the best path to each peer: directly over
// UDP when a path has been proven to work, and through the relay otherwise.
package transport

import (
	"bufio"
	"context"
	"crypto/ecdh"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"

	"golang.zx2c4.com/wireguard/conn"

	"github.com/fujiezee/knotwire/internal/relay"
	"github.com/fujiezee/knotwire/internal/stun"
)

type Key = relay.Key

const (
	tick = time.Second
	// The path in use is checked this often, and given up after this much silence.
	checkEvery = 5 * time.Second
	pathDead   = 12 * time.Second
	// Without a direct path, addresses are tried quickly at first, then slowly.
	searchFast  = 2 * time.Second
	searchSlow  = 15 * time.Second
	searchBurst = 30 * time.Second
	// With a direct path, other addresses are tried now and then in case one is faster.
	improveEvery = 60 * time.Second
	stunEvery    = 20 * time.Second

	maxPaths    = 32
	learnedLife = 2 * time.Minute
	pingLife    = 10 * time.Second
)

// Config describes the server side of the transport.
type Config struct {
	// Server is the host and port that answers STUN. Empty disables it.
	Server string
	// DialRelay opens a relay connection. Nil disables the relay.
	DialRelay func(context.Context) (net.Conn, *bufio.Reader, error)
	// RelayOnly turns direct paths off.
	RelayOnly bool
}

type path struct {
	addr     netip.AddrPort
	ep       conn.Endpoint
	rtt      time.Duration
	lastPong time.Time
	learned  bool      // found from an incoming probe, not from the server's list
	seen     time.Time // when a learned path last carried a probe
}

func (p *path) alive(now time.Time) bool { return p != nil && now.Sub(p.lastPong) < pathDead }

type ping struct {
	id   tx
	to   netip.AddrPort
	sent time.Time
}

type peer struct {
	probeKey []byte
	paths    []*path
	best     *path
	pings    []ping

	searchFrom time.Time // start of the current burst
	lastSearch time.Time
	lastCheck  time.Time

	initiated time.Time // when this device last sent a handshake that is not answered yet
	held      []byte    // the peer's handshake, while it waits
}

// Transport implements conn.Bind.
type Transport struct {
	udp     conn.Bind
	cfg     Config
	private *ecdh.PrivateKey
	self    Key
	relay   *relay.Client
	relayed chan relayPacket
	ctx     context.Context
	stop    context.CancelFunc

	mu        sync.RWMutex
	peers     map[Key]*peer
	closed    chan struct{}
	public    map[bool]netip.AddrPort // by "is IPv6"
	stunID    map[stun.TxID]bool
	relayOnly bool
	avoid     []netip.Prefix
}

type relayPacket struct {
	from Key
	data []byte
}

func New(private *ecdh.PrivateKey, cfg Config) *Transport {
	t := &Transport{
		udp: conn.NewDefaultBind(), cfg: cfg, private: private, self: Key(private.PublicKey().Bytes()),
		relayed: make(chan relayPacket, 256), peers: map[Key]*peer{},
		public: map[bool]netip.AddrPort{}, relayOnly: cfg.RelayOnly,
	}
	t.ctx, t.stop = context.WithCancel(context.Background())
	if cfg.DialRelay != nil {
		t.relay = relay.NewClient(cfg.DialRelay, t.fromRelay)
	}
	return t
}

// Start begins looking for paths. Call it once the sockets are open.
func (t *Transport) Start() {
	if t.relay != nil {
		go t.relay.Run(t.ctx)
	}
	if t.cfg.Server != "" && !t.cfg.RelayOnly {
		go t.discover()
	}
	go func() {
		tk := time.NewTicker(tick)
		defer tk.Stop()
		for {
			t.maintain(time.Now())
			select {
			case <-t.ctx.Done():
				return
			case <-tk.C:
			}
		}
	}()
}

// Stop ends the background work. The sockets close with the WireGuard device.
func (t *Transport) Stop() { t.stop() }

// SetRelayOnly turns direct paths off or back on.
func (t *Transport) SetRelayOnly(on bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.relayOnly = on
	for _, p := range t.peers {
		p.best, p.searchFrom, p.lastSearch = nil, time.Now(), time.Time{}
	}
}

// SetPeers replaces the peers and the addresses the server knows for them.
func (t *Transport) SetPeers(addrs map[Key][]netip.AddrPort) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	for k := range t.peers {
		if _, ok := addrs[k]; !ok {
			delete(t.peers, k)
		}
	}
	var errs error
	for k, list := range addrs {
		p := t.peers[k]
		if p == nil {
			pk, err := probeKey(t.private, k)
			if err != nil {
				errs = errors.Join(errs, err)
				continue
			}
			p = &peer{probeKey: pk}
			t.peers[k] = p
		}
		// Keep paths that are listed, learned from the peer, or in use.
		listed := map[netip.AddrPort]bool{}
		for _, a := range list {
			listed[a] = true
		}
		kept := p.paths[:0]
		for _, q := range p.paths {
			if listed[q.addr] || q.learned || q == p.best {
				kept = append(kept, q)
				delete(listed, q.addr)
			}
		}
		clear(p.paths[len(kept):])
		p.paths = kept
		for _, a := range list {
			if listed[a] && t.addPath(p, a, false) != nil {
				delete(listed, a)
				p.searchFrom = time.Now()
				p.lastSearch = time.Time{}
			}
		}
	}
	return errs
}

// SetAvoid names networks that are reached through the tunnel. Using an address in one of them
// as a path would send the tunnel's packets into the tunnel itself.
func (t *Transport) SetAvoid(networks []netip.Prefix) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.avoid = networks
	for _, p := range t.peers {
		p.paths = slices.DeleteFunc(p.paths, func(q *path) bool { return t.avoids(q.addr) })
		if p.best != nil && t.avoids(p.best.addr) {
			p.best, p.searchFrom, p.lastSearch = nil, time.Now(), time.Time{}
		}
	}
}

func (t *Transport) avoids(a netip.AddrPort) bool {
	return slices.ContainsFunc(t.avoid, func(p netip.Prefix) bool { return p.Contains(a.Addr()) })
}

func (t *Transport) addPath(p *peer, a netip.AddrPort, learned bool) *path {
	if t.avoids(a) {
		return nil
	}
	for _, q := range p.paths {
		if q.addr == a {
			return q
		}
	}
	if len(p.paths) >= maxPaths {
		// Replace the learned path that has been silent the longest.
		old := -1
		for i, q := range p.paths {
			if q.learned && q != p.best && (old < 0 || q.seen.Before(p.paths[old].seen)) {
				old = i
			}
		}
		if old < 0 {
			return nil
		}
		p.paths = append(p.paths[:old], p.paths[old+1:]...)
	}
	ep, err := t.udp.ParseEndpoint(a.String())
	if err != nil {
		return nil
	}
	q := &path{addr: a, ep: ep, learned: learned}
	p.paths = append(p.paths, q)
	return q
}

type outgoing struct {
	data []byte
	ep   conn.Endpoint
}

// maintain sends the probes that are due.
func (t *Transport) maintain(now time.Time) {
	var out []outgoing
	t.mu.Lock()
	if !t.relayOnly {
		for _, p := range t.peers {
			for len(p.pings) > 0 && now.Sub(p.pings[0].sent) > pingLife {
				p.pings = p.pings[1:]
			}
			if p.best != nil && !p.best.alive(now) {
				p.best = nil
				p.searchFrom = now
				p.lastSearch = time.Time{}
			}
			every := searchSlow
			if p.best != nil {
				every = improveEvery
			} else if now.Sub(p.searchFrom) < searchBurst {
				every = searchFast
			}
			if now.Sub(p.lastSearch) >= every {
				p.lastSearch, p.lastCheck = now, now
				p.paths = slices.DeleteFunc(p.paths, func(q *path) bool {
					return q.learned && q != p.best && now.Sub(q.seen) > learnedLife
				})
				for _, q := range p.paths {
					out = append(out, t.ping(p, q, now))
				}
			} else if p.best != nil && now.Sub(p.lastCheck) >= checkEvery {
				p.lastCheck = now
				out = append(out, t.ping(p, p.best, now))
			}
		}
	}
	t.mu.Unlock()
	t.sendAll(out)
}

func (t *Transport) ping(p *peer, q *path, now time.Time) outgoing {
	id := newTx()
	if len(p.pings) >= 4*maxPaths {
		p.pings = p.pings[1:]
	}
	p.pings = append(p.pings, ping{id, q.addr, now})
	return outgoing{sealProbe(p.probeKey, kindPing, t.self, id), q.ep}
}

// sendAll ignores errors: an address without a route is simply one that does not work.
func (t *Transport) sendAll(out []outgoing) {
	for _, o := range out {
		t.udp.Send([][]byte{o.data}, o.ep)
	}
}

func (t *Transport) handleProbe(b []byte, ep conn.Endpoint) {
	from, err := netip.ParseAddrPort(ep.DstToString())
	if err != nil {
		return
	}
	from = netip.AddrPortFrom(from.Addr().Unmap(), from.Port())
	now := time.Now()
	var out []outgoing
	t.mu.Lock()
	defer func() { t.mu.Unlock(); t.sendAll(out) }()
	if t.relayOnly {
		return
	}
	kind, key, id, err := openProbe(b, func(k Key) []byte {
		if p := t.peers[k]; p != nil {
			return p.probeKey
		}
		return nil
	})
	if err != nil {
		return
	}
	p := t.peers[key]
	if kind == kindPing {
		q := t.addPath(p, from, true)
		if q == nil {
			return
		}
		q.seen = now
		out = append(out, outgoing{sealProbe(p.probeKey, kindPong, t.self, id), q.ep})
		// The peer is reachable from here right now, so answer with a probe of our own.
		if !q.alive(now) && !p.pending(from, now) {
			out = append(out, t.ping(p, q, now))
		}
		return
	}
	for i, g := range p.pings {
		// A pong counts only for the address that was asked.
		if g.id != id || g.to != from {
			continue
		}
		p.pings = append(p.pings[:i], p.pings[i+1:]...)
		for _, q := range p.paths {
			if q.addr != from {
				continue
			}
			q.lastPong, q.seen, q.rtt = now, now, now.Sub(g.sent)
			// Switch only for a clear gain, so two similar paths do not alternate.
			if !p.best.alive(now) || q.rtt < p.best.rtt*2/3 {
				p.best = q
			}
		}
		return
	}
}

func (p *peer) pending(to netip.AddrPort, now time.Time) bool {
	for _, g := range p.pings {
		if g.to == to && now.Sub(g.sent) < tick {
			return true
		}
	}
	return false
}

// Path describes how packets currently reach a peer: an address, "relay", or "".
func (t *Transport) Path(k Key) string {
	t.mu.RLock()
	defer t.mu.RUnlock()
	if p := t.peers[k]; p != nil && !t.relayOnly && p.best.alive(time.Now()) {
		return p.best.addr.String()
	}
	if t.relay != nil && t.relay.Connected() {
		return "relay"
	}
	return ""
}

// discover asks the server for this device's public addresses. The regular requests also keep
// the router's mapping open.
func (t *Transport) discover() {
	tk := time.NewTicker(stunEvery)
	defer tk.Stop()
	for {
		t.askPublic()
		select {
		case <-t.ctx.Done():
			return
		case <-tk.C:
		}
	}
}

func (t *Transport) askPublic() {
	host, port, err := net.SplitHostPort(t.cfg.Server)
	if err != nil {
		return
	}
	ctx, cancel := context.WithTimeout(t.ctx, 5*time.Second)
	defer cancel()
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return
	}
	t.mu.Lock()
	t.stunID = map[stun.TxID]bool{}
	t.mu.Unlock()
	asked := map[bool]bool{}
	for _, ip := range ips {
		ip = ip.Unmap()
		if asked[ip.Is6()] {
			continue
		}
		ep, err := t.udp.ParseEndpoint(net.JoinHostPort(ip.String(), port))
		if err != nil {
			continue
		}
		asked[ip.Is6()] = true
		req, id := stun.Request()
		t.mu.Lock()
		t.stunID[id] = true
		t.mu.Unlock()
		t.udp.Send([][]byte{req}, ep)
	}
}

func (t *Transport) handleSTUN(b []byte) {
	id, a, ok := stun.ParseResponse(b)
	t.mu.Lock()
	defer t.mu.Unlock()
	if ok && t.stunID[id] {
		delete(t.stunID, id)
		t.public[a.Addr().Is6()] = a
	}
}

// Public returns the addresses under which the server sees this device.
func (t *Transport) Public() []netip.AddrPort {
	t.mu.RLock()
	defer t.mu.RUnlock()
	var out []netip.AddrPort
	for _, a := range t.public {
		out = append(out, a)
	}
	return out
}

func (t *Transport) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	fns, actual, err := t.udp.Open(port)
	if err != nil {
		return nil, 0, err
	}
	closed := make(chan struct{})
	t.mu.Lock()
	t.closed = closed
	t.mu.Unlock()
	for i, f := range fns {
		fns[i] = t.filter(f)
	}
	return append(fns, func(bufs [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
		select {
		case <-closed:
			return 0, net.ErrClosed
		case p := <-t.relayed:
			sizes[0] = copy(bufs[0], p.data)
			eps[0] = &endpoint{key: p.from}
			return 1, nil
		}
	}), actual, nil
}

// filter takes STUN and probe packets out of the stream; WireGuard skips empty packets.
func (t *Transport) filter(f conn.ReceiveFunc) conn.ReceiveFunc {
	return func(bufs [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
		n, err := f(bufs, sizes, eps)
		for i := range n {
			b := bufs[i][:sizes[i]]
			switch {
			case isProbe(b):
				t.handleProbe(b, eps[i])
				sizes[i] = 0
			case stun.Is(b):
				t.handleSTUN(b)
				sizes[i] = 0
			}
		}
		return n, err
	}
}

func (t *Transport) Close() error {
	t.mu.Lock()
	if t.closed != nil {
		close(t.closed)
		t.closed = nil
	}
	t.mu.Unlock()
	return t.udp.Close()
}

func (t *Transport) SetMark(m uint32) error { return t.udp.SetMark(m) }
func (t *Transport) BatchSize() int         { return t.udp.BatchSize() }

func (t *Transport) Send(bufs [][]byte, to conn.Endpoint) error {
	e, ok := to.(*endpoint)
	if !ok {
		return t.udp.Send(bufs, to) // a reply to the address a packet came from
	}
	for _, b := range bufs {
		if isInitiation(b) {
			t.started(e.key)
		}
	}
	t.mu.RLock()
	var direct conn.Endpoint
	if p := t.peers[e.key]; p != nil && !t.relayOnly && p.best.alive(time.Now()) {
		direct = p.best.ep
	}
	t.mu.RUnlock()
	if direct != nil {
		err := t.udp.Send(bufs, direct)
		if gso := (conn.ErrUDPGSODisabled{}); err == nil || errors.As(err, &gso) {
			return err
		}
	}
	if t.relay != nil {
		for _, b := range bufs {
			t.relay.Send(e.key, b)
		}
	}
	return nil
}

// ParseEndpoint accepts a peer's public key in hex: the transport picks the address itself.
func (t *Transport) ParseEndpoint(s string) (conn.Endpoint, error) {
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != len(Key{}) {
		return nil, errors.New("endpoint must be a public key")
	}
	return &endpoint{key: Key(b)}, nil
}

// endpoint names a peer rather than an address.
type endpoint struct{ key Key }

func (e *endpoint) ClearSrc()           {}
func (e *endpoint) SrcToString() string { return "" }
func (e *endpoint) SrcIP() netip.Addr   { return netip.Addr{} }
func (e *endpoint) DstToString() string { return "peer " + hex.EncodeToString(e.key[:4]) }
func (e *endpoint) DstToBytes() []byte  { return e.key[:] }

// DstIP is a stand-in address, so WireGuard's rate limit counts each relayed peer separately.
func (e *endpoint) DstIP() netip.Addr {
	h := sha256.Sum256(e.key[:])
	h[0] = 0xfd
	return netip.AddrFrom16([16]byte(h[:16]))
}
