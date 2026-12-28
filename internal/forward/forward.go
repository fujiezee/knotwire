// Package forward carries connections from the tunnel to the local network. It ends each one
// here and opens a new one from this device, so neither the system's routing nor its firewall
// changes, and machines on the local network need no route back.
package forward

import (
	"context"
	"io"
	"log"
	"net"
	"net/netip"
	"sync"
	"time"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"
)

const (
	maxConns    = 4096
	maxOpening  = 256
	dialTimeout = 10 * time.Second
	udpIdle     = 3 * time.Minute
	udpBuffer   = 64 << 10
)

// Dial opens a connection on the local network. network is "tcp", "udp" or "icmp". With "icmp"
// the port is 0, and the connection carries ICMP messages.
type Dial func(ctx context.Context, network string, to netip.AddrPort) (net.Conn, error)

// System is the Dial that uses this device's own connections. "icmp" needs root.
func System(ctx context.Context, network string, to netip.AddrPort) (net.Conn, error) {
	if network == "icmp" {
		c, err := (&net.Dialer{}).DialContext(ctx, "ip4:icmp", to.Addr().String())
		if err != nil {
			return nil, err
		}
		return icmpConn{c.(*net.IPConn)}, nil
	}
	return (&net.Dialer{}).DialContext(ctx, network, to.String())
}

// icmpConn reads messages without the IP header, which IPConn.Read leaves in place.
type icmpConn struct{ *net.IPConn }

func (c icmpConn) Read(b []byte) (int, error) {
	n, _, err := c.ReadFromIP(b)
	return n, err
}

type Forwarder struct {
	stack *stack.Stack
	link  *channel.Endpoint
	dial  Dial
	ctx   context.Context
	stop  context.CancelFunc
	slots chan struct{}
	pings chan struct{}
}

func New(mtu int, dial Dial) (*Forwarder, error) {
	if dial == nil {
		dial = System
	}
	f := &Forwarder{
		stack: stack.New(stack.Options{
			NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
			TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol},
		}),
		link:  channel.New(1024, uint32(mtu), ""),
		dial:  dial,
		slots: make(chan struct{}, maxConns),
		pings: make(chan struct{}, maxPings),
	}
	f.ctx, f.stop = context.WithCancel(context.Background())
	sack := tcpip.TCPSACKEnabled(true)
	f.stack.SetTransportProtocolOption(tcp.ProtocolNumber, &sack)
	err := f.stack.CreateNIC(1, f.link)
	if err == nil {
		// Accept packets for, and answer from, any address on the local network.
		err = f.stack.SetPromiscuousMode(1, true)
	}
	if err == nil {
		err = f.stack.SetSpoofing(1, true)
	}
	if err != nil {
		f.Close()
		return nil, &net.OpError{Op: "forward", Err: errText(err.String())}
	}
	f.stack.AddRoute(tcpip.Route{Destination: header.IPv4EmptySubnet, NIC: 1})
	f.stack.SetTransportProtocolHandler(tcp.ProtocolNumber, tcp.NewForwarder(f.stack, 0, maxOpening, f.tcp).HandlePacket)
	f.stack.SetTransportProtocolHandler(udp.ProtocolNumber, udp.NewForwarder(f.stack, f.udp).HandlePacket)
	return f, nil
}

type errText string

func (e errText) Error() string { return string(e) }

func (f *Forwarder) Close() {
	f.stop()
	f.link.Close()
	f.stack.Close()
}

// In takes an IPv4 packet without options from the tunnel. It copies b.
func (f *Forwarder) In(b []byte) {
	if b[9] == icmpProtocol {
		f.ping(b)
		return
	}
	p := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(b)})
	f.link.InjectInbound(header.IPv4ProtocolNumber, p)
	p.DecRef()
}

// Out waits for the next packet for the tunnel and copies it to b. It returns 0 when closed.
func (f *Forwarder) Out(b []byte) int {
	p := f.link.ReadContext(f.ctx)
	if p == nil {
		return 0
	}
	defer p.DecRef()
	v := p.ToView()
	defer v.Release()
	n, _ := v.Read(b)
	return n
}

func (f *Forwarder) take() bool {
	select {
	case f.slots <- struct{}{}:
		return true
	default:
		log.Print("too many forwarded connections; refusing a new one")
		return false
	}
}

func (f *Forwarder) free() { <-f.slots }

func target(id stack.TransportEndpointID) netip.AddrPort {
	return netip.AddrPortFrom(netip.AddrFrom4(id.LocalAddress.As4()), id.LocalPort)
}

// tcp runs in its own goroutine for each connection.
func (f *Forwarder) tcp(r *tcp.ForwarderRequest) {
	if !f.take() {
		r.Complete(true)
		return
	}
	defer f.free()
	ctx, cancel := context.WithTimeout(f.ctx, dialTimeout)
	out, err := f.dial(ctx, "tcp", target(r.ID()))
	cancel()
	if err != nil {
		r.Complete(true) // refused, as the machine itself would
		return
	}
	defer out.Close()
	var wq waiter.Queue
	ep, terr := r.CreateEndpoint(&wq)
	if terr != nil {
		r.Complete(true)
		return
	}
	r.Complete(false)
	// Notices peers that vanish or lose their permission.
	ep.SocketOptions().SetKeepAlive(true)
	idle, interval := tcpip.KeepaliveIdleOption(time.Minute), tcpip.KeepaliveIntervalOption(15*time.Second)
	ep.SetSockOpt(&idle)
	ep.SetSockOpt(&interval)
	ep.SetSockOptInt(tcpip.KeepaliveCountOption, 4)
	in := gonet.NewTCPConn(&wq, ep)
	defer in.Close()
	defer context.AfterFunc(f.ctx, func() { in.Close(); out.Close() })()

	var wg sync.WaitGroup
	wg.Go(func() { pipe(in, out) })
	wg.Go(func() { pipe(out, in) })
	wg.Wait()
}

// pipe passes on the end of the stream, so half-closed connections keep working.
func pipe(dst, src net.Conn) {
	_, err := io.Copy(dst, src)
	if w, ok := dst.(interface{ CloseWrite() error }); ok && err == nil {
		w.CloseWrite()
		return
	}
	dst.Close()
	src.Close()
}

func (f *Forwarder) udp(r *udp.ForwarderRequest) {
	if !f.take() {
		return
	}
	// The endpoint must exist before this returns, or the first packet is lost.
	var wq waiter.Queue
	ep, terr := r.CreateEndpoint(&wq)
	if terr != nil {
		f.free()
		return
	}
	in, to := gonet.NewUDPConn(&wq, ep), target(r.ID())
	go func() {
		defer f.free()
		defer in.Close()
		ctx, cancel := context.WithTimeout(f.ctx, dialTimeout)
		out, err := f.dial(ctx, "udp", to)
		cancel()
		if err != nil {
			return
		}
		defer out.Close()
		defer context.AfterFunc(f.ctx, func() { in.Close(); out.Close() })()
		// Closing one side ends both copies. Traffic in either direction keeps both open.
		idle := time.AfterFunc(udpIdle, func() { in.Close(); out.Close() })
		defer idle.Stop()
		var wg sync.WaitGroup
		for _, d := range [][2]net.Conn{{in, out}, {out, in}} {
			wg.Go(func() {
				defer d[0].Close()
				defer d[1].Close()
				b := make([]byte, udpBuffer)
				for {
					n, err := d[1].Read(b)
					if err != nil {
						return
					}
					idle.Reset(udpIdle)
					if _, err := d[0].Write(b[:n]); err != nil {
						return
					}
				}
			})
		}
		wg.Wait()
	}()
}
