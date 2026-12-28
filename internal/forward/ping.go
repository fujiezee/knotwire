package forward

import (
	"bytes"
	"context"
	"encoding/binary"
	"log"
	"math/rand/v2"
	"net/netip"
	"time"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

const (
	icmpProtocol = 1
	maxPings     = 64
	pingTimeout  = 5 * time.Second

	ipHeader    = 20
	icmpHeader  = 8
	echoReply   = 0
	echoRequest = 8
)

// ping sends an echo request on to the machine, and answers only once the machine did.
func (f *Forwarder) ping(b []byte) {
	total := int(binary.BigEndian.Uint16(b[2:]))
	fragment := binary.BigEndian.Uint16(b[6:])&0x3fff != 0
	if total < ipHeader+icmpHeader || total > len(b) || fragment || b[ipHeader] != echoRequest {
		return
	}
	select {
	case f.pings <- struct{}{}:
	default:
		return // like a busy router
	}
	b = bytes.Clone(b[:total])
	go func() {
		defer func() { <-f.pings }()
		if f.echo(netip.AddrFrom4([4]byte(b[16:20])), b[ipHeader+icmpHeader:]) {
			f.out(answer(b))
		}
	}()
}

// echo reports whether the machine answers.
func (f *Forwarder) echo(to netip.Addr, data []byte) bool {
	ctx, cancel := context.WithTimeout(f.ctx, pingTimeout)
	defer cancel()
	c, err := f.dial(ctx, "icmp", netip.AddrPortFrom(to, 0))
	if err != nil {
		log.Printf("cannot ping %s: %v", to, err)
		return false
	}
	defer c.Close()
	defer context.AfterFunc(ctx, func() { c.Close() })()

	m := make([]byte, icmpHeader, icmpHeader+len(data))
	m[0] = echoRequest
	binary.BigEndian.PutUint32(m[4:], rand.Uint32()) // tells our answer from those to others
	m = append(m, data...)
	binary.BigEndian.PutUint16(m[2:], checksum(m))
	if _, err := c.Write(m); err != nil {
		return false
	}
	got := make([]byte, 64<<10)
	for {
		n, err := c.Read(got)
		if err != nil {
			return false
		}
		if n >= icmpHeader && got[0] == echoReply && bytes.Equal(got[4:n], m[4:]) {
			return true
		}
	}
}

// answer turns an echo request into its reply.
func answer(b []byte) []byte {
	src, dst := [4]byte(b[12:16]), [4]byte(b[16:20])
	copy(b[12:], dst[:])
	copy(b[16:], src[:])
	b[8] = 64 // hops
	b[10], b[11] = 0, 0
	binary.BigEndian.PutUint16(b[10:], checksum(b[:ipHeader]))
	m := b[ipHeader:]
	m[0], m[2], m[3] = echoReply, 0, 0
	binary.BigEndian.PutUint16(m[2:], checksum(m))
	return b
}

func checksum(b []byte) uint16 {
	var sum uint32
	for i, v := range b {
		if i%2 == 0 {
			sum += uint32(v) << 8
		} else {
			sum += uint32(v)
		}
	}
	for sum > 0xffff {
		sum = sum>>16 + sum&0xffff
	}
	return ^uint16(sum)
}

// out queues a packet for the tunnel.
func (f *Forwarder) out(b []byte) {
	p := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(b)})
	defer p.DecRef()
	var l stack.PacketBufferList
	l.PushBack(p)
	f.link.WritePackets(l)
}
