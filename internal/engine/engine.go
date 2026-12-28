// Package engine runs the WireGuard tunnel and decides which peers it accepts.
package engine

import (
	"bufio"
	"crypto/ecdh"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"maps"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"

	"github.com/fujiezee/knotwire/internal/forward"
	"github.com/fujiezee/knotwire/internal/proto"
	"github.com/fujiezee/knotwire/internal/transport"
)

const (
	// MTU leaves room for WireGuard's overhead on common networks.
	MTU = 1280

	keepalive = 25
	// A live session renews its handshake well within this time.
	handshakeFresh = 3 * time.Minute
)

type peer struct {
	name    string
	address netip.Addr
	state   string
}

// Options connect the engine to its surroundings.
type Options struct {
	Transport transport.Config
	// Route adds or removes a system route into the tunnel. Nil leaves the system alone.
	Route func(p netip.Prefix, add bool) error
	// Names makes the peers' names known to the system. Nil leaves the system alone.
	Names func(map[string]netip.Addr) error
	// ServerAddr is the address the coordination server was last reached at.
	ServerAddr func() netip.Addr
	// Dial opens forwarded connections. Nil uses the system.
	Dial forward.Dial
	// Local lists the networks this device is on. Nil uses LocalPrefixes.
	Local func() []netip.Prefix
}

func (o Options) local() []netip.Prefix {
	if o.Local != nil {
		return o.Local()
	}
	return LocalPrefixes()
}

type Engine struct {
	opts   Options
	routes map[netip.Prefix]transport.Key // networks behind peers
	system map[netip.Prefix]bool          // wanted system routes, and whether they were added

	lastRetry time.Time
	nameError string

	dev     *device.Device
	net     *transport.Transport
	filter  *filter
	network netip.Prefix
	self    netip.Addr
	port    uint16
	peers   map[transport.Key]*peer
}

// New starts a tunnel on t. Port 0 picks a free one. The engine owns t from here on.
func New(t tun.Device, privateKey string, port uint16, network netip.Prefix, self netip.Addr, opts Options) (*Engine, error) {
	raw, err := base64.StdEncoding.DecodeString(privateKey)
	if err != nil {
		t.Close()
		return nil, errors.New("invalid private key")
	}
	key, err := ecdh.X25519().NewPrivateKey(raw)
	if err != nil {
		t.Close()
		return nil, errors.New("invalid private key")
	}
	tr := transport.New(key, opts.Transport)
	f := newFilter(t, self, opts.Dial)
	e := &Engine{
		opts: opts, system: map[netip.Prefix]bool{},
		filter: f, dev: device.NewDevice(f, tr, device.NewLogger(device.LogLevelError, "wireguard: ")),
		net: tr, network: network, self: self, peers: map[transport.Key]*peer{},
	}
	// The transport chooses paths, so WireGuard must not replace a peer's endpoint itself.
	e.dev.DisableSomeRoamingForBrokenMobileSemantics()
	if err := e.dev.IpcSet(fmt.Sprintf("private_key=%x\nlisten_port=%d\n", raw, port)); err != nil {
		e.Close()
		return nil, err
	}
	if err := e.dev.Up(); err != nil {
		e.Close()
		return nil, err
	}
	err = e.each(func(_, k, v string) {
		if k == "listen_port" {
			p, _ := strconv.ParseUint(v, 10, 16)
			e.port = uint16(p)
		}
	})
	if err != nil || e.port == 0 {
		e.Close()
		return nil, errors.Join(errors.New("cannot open the WireGuard port"), err)
	}
	tr.Start()
	return e, nil
}

func (e *Engine) Close() {
	e.net.Stop()
	e.dev.Close()
}

func (e *Engine) Port() uint16                    { return e.port }
func (e *Engine) Transport() *transport.Transport { return e.net }

// Wait is closed when the tunnel stops by itself, for example if its interface disappears.
func (e *Engine) Wait() <-chan struct{} { return e.dev.Wait() }

// Endpoints returns the addresses other devices can try to reach this one on.
func (e *Engine) Endpoints() []netip.AddrPort {
	out := e.net.Public()
	for _, p := range LocalPrefixes() {
		if a := netip.AddrPortFrom(p.Addr(), e.port); !slices.Contains(out, a) {
			out = append(out, a)
		}
	}
	return out[:min(len(out), proto.MaxEndpoints)]
}

// each walks WireGuard's status as (peer public key, field, value).
func (e *Engine) each(f func(key, field, value string)) error {
	s, err := e.dev.IpcGet()
	if err != nil {
		return err
	}
	var key string
	for sc := bufio.NewScanner(strings.NewReader(s)); sc.Scan(); {
		k, v, _ := strings.Cut(sc.Text(), "=")
		if k == "public_key" {
			key = v
		}
		f(key, k, v)
	}
	return nil
}

// Apply makes the tunnel's peers match the server's list. The server is not trusted with
// routing: each peer gets one address inside the network, and private networks only if this
// device accepts routes.
func (e *Engine) Apply(r proto.SyncResponse, s Settings) error {
	if err := e.filter.set(r.Access, e.forwarded(r.Routes, s), r.Limits...); err != nil {
		return err
	}
	want := map[transport.Key]proto.Peer{}
	addrs := map[transport.Key][]netip.AddrPort{}
	used := map[netip.Addr]bool{e.self: true}
	for _, p := range r.Peers {
		raw, err := proto.ParsePublicKey(p.PublicKey)
		if err != nil || used[p.Address] || !e.network.Contains(p.Address) || addrs[transport.Key(raw)] != nil {
			log.Printf("ignoring peer %q: invalid key or address", p.Name)
			continue
		}
		used[p.Address] = true
		want[transport.Key(raw)] = p
		addrs[transport.Key(raw)] = usable(p.Endpoints, e.network)
	}

	routes := e.accepted(want, s)
	e.dropRoutes(routes)
	// Peers must not be contacted at addresses that lead back into the tunnel.
	e.net.SetAvoid(slices.Collect(maps.Keys(routes)))

	var cfg strings.Builder
	// Removals go first, so an address can move from one key to another.
	for key, old := range e.peers {
		if n, ok := want[key]; !ok || n.Address != old.address {
			fmt.Fprintf(&cfg, "public_key=%x\nremove=true\n", key[:])
			delete(e.peers, key)
			log.Printf("%s removed", old.name)
		}
	}
	for key, n := range want {
		if p := e.peers[key]; p != nil {
			p.name = n.Name
			if allowed := allowedIPs(n.Address, key, routes); allowed != allowedIPs(n.Address, key, e.routes) {
				fmt.Fprintf(&cfg, "public_key=%x\nupdate_only=true\n%s", key[:], allowed)
			}
			continue
		}
		e.peers[key] = &peer{name: n.Name, address: n.Address}
		fmt.Fprintf(&cfg, "public_key=%x\nendpoint=%x\npersistent_keepalive_interval=%d\n%s",
			key[:], key[:], keepalive, allowedIPs(n.Address, key, routes))
	}
	// Tell the transport first: WireGuard sends to new peers at once.
	if err := e.net.SetPeers(addrs); err != nil {
		log.Printf("ignoring peer: %v", err)
	}
	if cfg.Len() > 0 {
		if err := e.dev.IpcSet(cfg.String()); err != nil {
			return err
		}
	}
	e.routes = routes
	e.addRoutes(routes)
	e.setNames(s)
	return e.report()
}

// setNames runs on every sync, so it also repairs the names if something else removed them.
func (e *Engine) setNames(s Settings) {
	if e.opts.Names == nil {
		return
	}
	list := map[string]netip.Addr{}
	if !s.NoNames {
		for _, p := range e.peers {
			list[p.name] = p.address
		}
	}
	text := ""
	if err := e.opts.Names(list); err != nil {
		text = err.Error()
	}
	if text != "" && text != e.nameError {
		log.Printf("cannot set device names: %s", text)
	}
	e.nameError = text
}

// report logs changes in how each peer is reached, and calls peers that do not answer.
func (e *Engine) report() error {
	shaken := map[string]time.Time{}
	err := e.each(func(key, k, v string) {
		if k == "last_handshake_time_sec" {
			if n, _ := strconv.ParseInt(v, 10, 64); n > 0 {
				shaken[key] = time.Unix(n, 0)
			}
		}
	})
	if err != nil {
		return err
	}
	for key, p := range e.peers {
		state := "disconnected"
		if time.Since(shaken[hex.EncodeToString(key[:])]) < handshakeFresh {
			switch path := e.net.Path(key); path {
			case "":
			case "relay":
				state = "connected through the relay"
			default:
				state = "connected directly to " + path
			}
		}
		if state != p.state && (p.state != "" || state != "disconnected") {
			log.Printf("%s (%s) %s", p.name, p.address, state)
		}
		p.state = state
		// WireGuard gives up on silent peers after a while; keep trying until they answer.
		if state == "disconnected" && e.net.Path(key) != "" {
			if d := e.dev.LookupPeer(device.NoisePublicKey(key)); d != nil {
				d.SendHandshakeInitiation(false)
			}
		}
	}
	return nil
}
