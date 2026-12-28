// Package relay forwards encrypted packets between devices that cannot connect directly.
//
// A client upgrades an authenticated HTTPS request, then both sides exchange frames: a 2-byte
// length, a 32-byte device key and the packet. The key names the destination on the way in and
// the sender on the way out. A frame of length zero is a keepalive and has no key.
package relay

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"sync"
	"time"
)

const (
	Path     = "/v1/relay"
	Protocol = "knotwire-relay"

	// MaxPacket is larger than any packet WireGuard produces with our MTU.
	MaxPacket = 2048

	frameHeader = 2 + 32

	queueLen     = 256
	keepalive    = 15 * time.Second
	silence      = 50 * time.Second
	writeTimeout = 10 * time.Second
)

type Key [32]byte

type packet struct {
	key  Key
	data []byte
}

// link is one framed connection. Packets that do not fit in the queue are dropped, as on any
// network; TCP inside the tunnel then slows down.
type link struct {
	c     net.Conn
	r     *bufio.Reader
	queue chan packet
	done  chan struct{}
	once  sync.Once
}

func newLink(c net.Conn, r *bufio.Reader) *link {
	return &link{c: c, r: r, queue: make(chan packet, queueLen), done: make(chan struct{})}
}

func (l *link) close() {
	l.once.Do(func() { close(l.done); l.c.Close() })
}

func (l *link) send(k Key, data []byte) bool {
	select {
	case l.queue <- packet{k, data}:
		return true
	default:
		return false
	}
}

func (l *link) write() {
	defer l.close()
	w := bufio.NewWriterSize(l.c, 32<<10)
	t := time.NewTicker(keepalive)
	defer t.Stop()
	var n [2]byte
	for {
		select {
		case <-l.done:
			return
		case <-t.C:
			w.Write([]byte{0, 0})
		case p := <-l.queue:
			binary.BigEndian.PutUint16(n[:], uint16(len(p.data)))
			w.Write(n[:])
			w.Write(p.key[:])
			w.Write(p.data)
			if len(l.queue) > 0 && w.Buffered() < 16<<10 {
				continue
			}
		}
		l.c.SetWriteDeadline(time.Now().Add(writeTimeout))
		if w.Flush() != nil {
			return
		}
	}
}

func (l *link) read(f func(Key, []byte)) error {
	var n [2]byte
	for {
		l.c.SetReadDeadline(time.Now().Add(silence))
		if _, err := io.ReadFull(l.r, n[:]); err != nil {
			return err
		}
		size := int(binary.BigEndian.Uint16(n[:]))
		if size == 0 {
			continue
		}
		if size > MaxPacket {
			return errors.New("relay: packet too large")
		}
		p := packet{data: make([]byte, size)}
		if _, err := io.ReadFull(l.r, p.key[:]); err != nil {
			return err
		}
		if _, err := io.ReadFull(l.r, p.data); err != nil {
			return err
		}
		f(p.key, p.data)
	}
}

// Meter counts what a server sends. Once Over reports true, the server drops packets.
type Meter interface {
	Over() bool
	Add(bytes int)
}

// Server connects the devices that auth accepts.
type Server struct {
	Meter Meter // may be nil

	auth    func(*http.Request) (Key, error)
	recheck time.Duration

	mu    sync.RWMutex
	links map[Key]*link
}

func NewServer(auth func(*http.Request) (Key, error)) *Server {
	return &Server{auth: auth, recheck: keepalive, links: map[Key]*link{}}
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	key, err := s.auth(r)
	if err != nil {
		http.Error(w, "device not found", http.StatusUnauthorized)
		return
	}
	if r.Header.Get("Upgrade") != Protocol {
		http.Error(w, "upgrade required", http.StatusUpgradeRequired)
		return
	}
	c, rw, err := http.NewResponseController(w).Hijack()
	if err != nil {
		http.Error(w, "HTTP/1.1 required", http.StatusHTTPVersionNotSupported)
		return
	}
	c.SetDeadline(time.Time{})
	l := newLink(c, rw.Reader)
	defer l.close()
	fmt.Fprintf(rw, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: %s\r\n\r\n", Protocol)
	c.SetWriteDeadline(time.Now().Add(writeTimeout))
	if rw.Flush() != nil {
		return
	}

	s.mu.Lock()
	if old := s.links[key]; old != nil {
		old.close() // the device reconnected
	}
	s.links[key] = l
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		if s.links[key] == l {
			delete(s.links, key)
		}
		s.mu.Unlock()
	}()

	go l.write()
	go func() { // a device removed from the network loses the relay too
		t := time.NewTicker(s.recheck)
		defer t.Stop()
		for {
			select {
			case <-l.done:
				return
			case <-t.C:
				if k, err := s.auth(r); err != nil || k != key {
					l.close()
					return
				}
			}
		}
	}()
	l.read(func(to Key, data []byte) {
		s.mu.RLock()
		dst := s.links[to]
		s.mu.RUnlock()
		if dst == nil || s.Meter != nil && s.Meter.Over() {
			return
		}
		if dst.send(key, data) && s.Meter != nil {
			s.Meter.Add(len(data) + frameHeader)
		}
	})
}

// Client keeps one relay connection open.
type Client struct {
	dial    func(context.Context) (net.Conn, *bufio.Reader, error)
	receive func(from Key, data []byte)

	mu   sync.RWMutex
	link *link
}

func NewClient(dial func(context.Context) (net.Conn, *bufio.Reader, error), receive func(Key, []byte)) *Client {
	return &Client{dial: dial, receive: receive}
}

// Run connects and reconnects until ctx ends.
func (c *Client) Run(ctx context.Context) {
	wait := time.Second
	for ctx.Err() == nil {
		conn, r, err := c.dial(ctx)
		if err == nil {
			wait = time.Second
			l := newLink(conn, r)
			stop := context.AfterFunc(ctx, l.close)
			c.set(l)
			go l.write()
			l.read(c.receive)
			c.set(nil)
			stop()
			l.close()
		}
		select {
		case <-ctx.Done():
		case <-time.After(wait):
		}
		wait = min(2*wait, 30*time.Second)
	}
}

func (c *Client) set(l *link) {
	c.mu.Lock()
	c.link = l
	c.mu.Unlock()
}

func (c *Client) Connected() bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.link != nil
}

// Send queues a copy of data, or drops it when the relay is unreachable.
func (c *Client) Send(to Key, data []byte) {
	c.mu.RLock()
	l := c.link
	c.mu.RUnlock()
	if l != nil && len(data) > 0 && len(data) <= MaxPacket {
		l.send(to, append([]byte(nil), data...))
	}
}
