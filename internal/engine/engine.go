// Package engine runs the WireGuard tunnel and decides which peers it accepts.
package engine

import (
	"bufio"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"

	"github.com/fujiezee/knotwire/internal/proto"
)

const (
	// MTU leaves room for WireGuard's overhead on common networks.
	MTU = 1280

	keepalive = 25
	// A live session renews its handshake well within this time.
	handshakeFresh = 3 * time.Minute
	// How long one address is tried before the next.
	endpointTry = 10 * time.Second
)

type peer struct {
	name      string
	address   netip.Addr
	endpoints []netip.AddrPort
	current   int
	since     time.Time
	connected bool
}

type Engine struct {
	dev     *device.Device
	network netip.Prefix
	self    netip.Addr
	port    uint16
	peers   map[string]*peer // by hex public key
	local   func() []netip.Prefix
}

// New starts a tunnel on t. Port 0 picks a free one. The engine owns t from here on.
func New(t tun.Device, privateKey string, port uint16, network netip.Prefix, self netip.Addr) (*Engine, error) {
	key, err := base64.StdEncoding.DecodeString(privateKey)
	if err != nil || len(key) != 32 {
		t.Close()
		return nil, errors.New("invalid private key")
	}
	e := &Engine{
		dev:     device.NewDevice(t, conn.NewDefaultBind(), device.NewLogger(device.LogLevelError, "wireguard: ")),
		network: network, self: self, peers: map[string]*peer{}, local: LocalPrefixes,
	}
	if err := e.dev.IpcSet(fmt.Sprintf("private_key=%s\nlisten_port=%d\n", hex.EncodeToString(key), port)); err != nil {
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
	return e, nil
}

func (e *Engine) Close()       { e.dev.Close() }
func (e *Engine) Port() uint16 { return e.port }

// Wait is closed when the tunnel stops by itself, for example if its interface disappears.
func (e *Engine) Wait() <-chan struct{} { return e.dev.Wait() }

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
// routing: each peer gets exactly one address, inside the network.
func (e *Engine) Apply(list []proto.Peer) error {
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

	want := map[string]*peer{}
	used := map[netip.Addr]bool{e.self: true}
	var local []netip.Prefix
	for _, p := range list {
		raw, err := proto.ParsePublicKey(p.PublicKey)
		key := hex.EncodeToString(raw)
		if err != nil || want[key] != nil || used[p.Address] || !e.network.Contains(p.Address) {
			log.Printf("ignoring peer %q: invalid key or address", p.Name)
			continue
		}
		used[p.Address] = true
		if local == nil {
			local = e.local()
		}
		want[key] = &peer{name: p.Name, address: p.Address, endpoints: order(p.Endpoints, e.network, local)}
	}

	var cfg strings.Builder
	// Removals go first, so an address can move from one key to another.
	for key, old := range e.peers {
		if n := want[key]; n == nil || n.address != old.address {
			fmt.Fprintf(&cfg, "public_key=%s\nremove=true\n", key)
			delete(e.peers, key)
			log.Printf("%s removed", old.name)
		}
	}
	now := time.Now()
	var stale []string
	for key, n := range want {
		p := e.peers[key]
		if p == nil {
			n.since = now
			e.peers[key] = n
			fmt.Fprintf(&cfg, "public_key=%s\nreplace_allowed_ips=true\nallowed_ip=%s/32\n", key, n.address)
			// Without an endpoint, keepalives would only fill the log with errors.
			if len(n.endpoints) > 0 {
				fmt.Fprintf(&cfg, "endpoint=%s\npersistent_keepalive_interval=%d\n", n.endpoints[0], keepalive)
			}
			continue
		}
		p.name = n.name
		connected := now.Sub(shaken[key]) < handshakeFresh
		if connected != p.connected {
			p.connected = connected
			log.Printf("%s (%s) %s", p.name, p.address, map[bool]string{true: "connected", false: "disconnected"}[connected])
			if connected {
				fmt.Fprintf(&cfg, "public_key=%s\nupdate_only=true\npersistent_keepalive_interval=%d\n", key, keepalive)
			}
		}
		if connected {
			p.since = now
			p.endpoints, p.current = n.endpoints, 0
			continue
		}
		next := p.current
		if !slices.Equal(p.endpoints, n.endpoints) {
			p.endpoints, next = n.endpoints, 0
			p.since = time.Time{}
		} else if len(p.endpoints) > 0 && now.Sub(p.since) >= endpointTry {
			next = (p.current + 1) % len(p.endpoints)
		}
		if len(p.endpoints) > 0 && now.Sub(p.since) >= endpointTry {
			p.current, p.since = next, now
			fmt.Fprintf(&cfg, "public_key=%s\nupdate_only=true\nendpoint=%s\npersistent_keepalive_interval=%d\n",
				key, p.endpoints[next], keepalive)
		}
		stale = append(stale, key)
	}
	if cfg.Len() > 0 {
		if err := e.dev.IpcSet(cfg.String()); err != nil {
			return err
		}
	}
	// WireGuard gives up on silent peers after a while; keep trying until they answer.
	for _, key := range stale {
		var pk device.NoisePublicKey
		if pk.FromHex(key) == nil {
			if p := e.dev.LookupPeer(pk); p != nil && len(e.peers[key].endpoints) > 0 {
				p.SendHandshakeInitiation(false)
			}
		}
	}
	return nil
}
