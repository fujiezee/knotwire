package engine

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"syscall"
	"time"

	"github.com/fujiezee/knotwire/internal/forward"
	"github.com/fujiezee/knotwire/internal/proto"
)

const probeTimeout = 5 * time.Second

// Probe tries a TCP connection to a machine on a network that this device forwards to.
func (e *Engine) Probe(ctx context.Context, p proto.Probe) proto.ProbeResult {
	r := proto.ProbeResult{ID: p.ID}
	if !e.filter.forwardsTo(p.To.Addr()) {
		r.Error = "not on a network that this device forwards to"
		return r
	}
	dial := e.opts.Dial
	if dial == nil {
		dial = forward.System
	}
	ctx, cancel := context.WithTimeout(ctx, probeTimeout)
	defer cancel()
	start := time.Now()
	c, err := dial(ctx, "tcp", p.To)
	r.Millis = time.Since(start).Milliseconds()
	if err != nil {
		r.Error = Explain(err)
		return r
	}
	defer c.Close()
	if a, err := netip.ParseAddrPort(c.LocalAddr().String()); err == nil {
		r.Source = a.Addr().Unmap()
		r.Interface = interfaceOf(r.Source)
	}
	return r
}

// Explain puts the usual connection errors in plain words.
func Explain(err error) string {
	var n net.Error
	switch {
	case errors.Is(err, syscall.ECONNREFUSED):
		return "the connection was refused"
	case errors.Is(err, syscall.EHOSTUNREACH), errors.Is(err, syscall.ENETUNREACH):
		return "the machine cannot be reached"
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &n) && n.Timeout():
		return "no answer"
	}
	return err.Error()
}

func interfaceOf(a netip.Addr) string {
	ifs, _ := net.Interfaces()
	for _, i := range ifs {
		addrs, _ := i.Addrs()
		for _, b := range addrs {
			if p, err := netip.ParsePrefix(b.String()); err == nil && p.Addr().Unmap() == a {
				return i.Name
			}
		}
	}
	return ""
}
